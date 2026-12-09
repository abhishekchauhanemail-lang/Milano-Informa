import express from 'express';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';

const SERVER_DATA_DIR = path.join(__dirname, 'server_data');
const QUOTE_FILES_DIR = path.join(SERVER_DATA_DIR, 'quote_files');
const QUOTES_STORAGE_DIR = path.join(SERVER_DATA_DIR, 'quotes');
const STORE_PATH = path.join(SERVER_DATA_DIR, 'store.json');
const SECRET_PATH = path.join(SERVER_DATA_DIR, '.session_secret');
const BOOTSTRAPPED_ADMIN_EMAIL = 'abhishekchauhanemail@gmail.com';
const MAX_QUOTE_FILE_BYTES = 8 * 1024 * 1024;

function ensureServerDataDir() {
  if (!fs.existsSync(SERVER_DATA_DIR)) {
    fs.mkdirSync(SERVER_DATA_DIR, { recursive: true });
  }
}

function ensureQuoteFilesDir() {
  ensureServerDataDir();
  if (!fs.existsSync(QUOTE_FILES_DIR)) {
    fs.mkdirSync(QUOTE_FILES_DIR, { recursive: true });
  }
}

function ensureQuotesUserProcDir(uid, procId) {
  ensureServerDataDir();
  if (!fs.existsSync(QUOTES_STORAGE_DIR)) {
    fs.mkdirSync(QUOTES_STORAGE_DIR, { recursive: true });
  }
  const safeUid = String(uid || 'client').replace(/[^a-zA-Z0-9_\-]/g, '_').slice(0, 128) || 'client';
  const procSlug = String(procId || '#01').replace(/[^a-zA-Z0-9_\-]/g, '') || '01';
  const dirPath = path.resolve(QUOTES_STORAGE_DIR, safeUid, procSlug);
  const baseResolved = path.resolve(QUOTES_STORAGE_DIR);
  if (!dirPath.startsWith(baseResolved + path.sep)) {
    throw new Error('Invalid quote storage directory');
  }
  if (!fs.existsSync(dirPath)) {
    fs.mkdirSync(dirPath, { recursive: true });
  }
  return { dirPath, safeUid, procSlug };
}

function getFirebaseProjectId() {
  try {
    const raw = fs.readFileSync(path.join(__dirname, 'firebase-applet-config.json'), 'utf8');
    const cfg = JSON.parse(raw);
    if (cfg && typeof cfg.projectId === 'string' && cfg.projectId.trim()) {
      return cfg.projectId.trim();
    }
  } catch (_) {}
  return 'cosatiserve-milano';
}

const FIREBASE_PROJECT_ID = getFirebaseProjectId();

function getSessionSecret() {
  if (process.env.SESSION_SECRET && process.env.SESSION_SECRET.trim()) {
    return process.env.SESSION_SECRET.trim();
  }
  ensureServerDataDir();
  try {
    if (fs.existsSync(SECRET_PATH)) {
      const existing = fs.readFileSync(SECRET_PATH, 'utf8').trim();
      if (existing.length >= 32) return existing;
    }
  } catch (_) {}
  const generated = crypto.randomBytes(32).toString('hex');
  try {
    fs.writeFileSync(SECRET_PATH, generated, { mode: 0o600 });
  } catch (_) {}
  return generated;
}

const SESSION_SECRET = getSessionSecret();

function safeCompare(a, b) {
  const bufA = Buffer.from(String(a ?? ''), 'utf8');
  const bufB = Buffer.from(String(b ?? ''), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function signAdminToken(operator = 'Andrea') {
  const payloadObj = {
    operator: String(operator || 'Andrea').slice(0, 64),
    iat: Date.now(),
    exp: Date.now() + 24 * 60 * 60 * 1000
  };
  const payloadB64 = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payloadB64)
    .digest('base64url');
  return `${payloadB64}.${sig}`;
}

function verifyAdminToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payloadB64, sig] = parts;
  if (!payloadB64 || !sig) return null;
  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payloadB64)
    .digest('base64url');
  if (!safeCompare(sig, expectedSig)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    if (!parsed || typeof parsed.exp !== 'number' || parsed.exp <= Date.now()) {
      return null;
    }
    return parsed;
  } catch (_) {
    return null;
  }
}

function parseCookies(cookieHeader) {
  const map = {};
  if (!cookieHeader || typeof cookieHeader !== 'string') return map;
  cookieHeader.split(';').forEach((pair) => {
    const idx = pair.indexOf('=');
    if (idx <= 0) return;
    const k = pair.slice(0, idx).trim();
    const v = pair.slice(idx + 1).trim();
    if (k) {
      try {
        map[k] = decodeURIComponent(v);
      } catch (_) {
        map[k] = v;
      }
    }
  });
  return map;
}

function extractAdminToken(req) {
  const authHeader = req.headers.authorization || '';
  if (authHeader.startsWith('Bearer ')) {
    return authHeader.slice(7).trim();
  }
  const cookies = parseCookies(req.headers.cookie);
  return cookies.admin_session || '';
}

async function requireAdminSession(req, res, next) {
  const token = extractAdminToken(req);
  const session = verifyAdminToken(token);
  if (session) {
    req.adminSession = session;
    return next();
  }
  if (token && token.split('.').length === 3) {
    try {
      const decoded = await verifyFirebaseIdToken(token);
      if (decoded.email === BOOTSTRAPPED_ADMIN_EMAIL) {
        req.adminSession = { operator: decoded.email, via: 'firebase' };
        return next();
      }
    } catch (_) {}
  }
  return res.status(401).json({ ok: false, error: 'Admin authentication required.' });
}

let certCache = { certs: null, expiresAt: 0 };

async function getGoogleFirebaseCerts() {
  if (certCache.certs && Date.now() < certCache.expiresAt) {
    return certCache.certs;
  }
  const resp = await fetch('https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com');
  if (!resp.ok) {
    throw new Error(`Unable to fetch Google public certificates (${resp.status})`);
  }
  const certs = await resp.json();
  const cc = resp.headers.get('cache-control') || '';
  const match = cc.match(/max-age=(\d+)/i);
  const maxAgeSec = match ? Math.max(60, Number(match[1])) : 3600;
  certCache = {
    certs,
    expiresAt: Date.now() + maxAgeSec * 1000
  };
  return certs;
}

async function verifyFirebaseIdToken(idToken) {
  if (!idToken || typeof idToken !== 'string') {
    throw new Error('Missing Firebase ID token');
  }
  const segments = idToken.split('.');
  if (segments.length !== 3) {
    throw new Error('Malformed Firebase ID token');
  }
  const [headerB64, payloadB64, sigB64] = segments;
  const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
  const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));

  if (header.alg !== 'RS256' || typeof header.kid !== 'string' || !header.kid) {
    throw new Error('Invalid token header');
  }

  const certs = await getGoogleFirebaseCerts();
  const pem = certs[header.kid];
  if (!pem) {
    throw new Error('Unknown token signing key');
  }

  const verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(`${headerB64}.${payloadB64}`);
  verifier.end();
  const sigBuf = Buffer.from(sigB64, 'base64url');
  if (!verifier.verify(pem, sigBuf)) {
    throw new Error('Invalid Firebase ID token signature');
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (payload.aud !== FIREBASE_PROJECT_ID) {
    throw new Error('Token audience mismatch');
  }
  if (payload.iss !== `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`) {
    throw new Error('Token issuer mismatch');
  }
  if (typeof payload.exp !== 'number' || payload.exp <= nowSec) {
    throw new Error('Firebase ID token expired');
  }
  if (typeof payload.iat !== 'number' || payload.iat > nowSec + 300) {
    throw new Error('Invalid token issued-at timestamp');
  }
  if (typeof payload.sub !== 'string' || !/^[a-zA-Z0-9_\-]{1,128}$/.test(payload.sub)) {
    throw new Error('Invalid token subject');
  }
  if (!payload.email_verified) {
    throw new Error('Verified email required');
  }
  return payload;
}

function readStore() {
  ensureServerDataDir();
  try {
    if (fs.existsSync(STORE_PATH)) {
      const parsed = JSON.parse(fs.readFileSync(STORE_PATH, 'utf8'));
      return {
        users: (parsed && parsed.users && typeof parsed.users === 'object') ? parsed.users : {},
        quotes: (parsed && parsed.quotes && typeof parsed.quotes === 'object') ? parsed.quotes : {},
        quoteFiles: (parsed && parsed.quoteFiles && typeof parsed.quoteFiles === 'object') ? parsed.quoteFiles : {},
        tariffs: (parsed && parsed.tariffs && typeof parsed.tariffs === 'object') ? parsed.tariffs : {}
      };
    }
  } catch (_) {}
  return { users: {}, quotes: {}, quoteFiles: {}, tariffs: {} };
}

function writeStore(store) {
  ensureServerDataDir();
  const tmpPath = `${STORE_PATH}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(store, null, 2), 'utf8');
  fs.renameSync(tmpPath, STORE_PATH);
}

function normalizeProcedureStatus(raw) {
  const s = String(raw || '').trim().toLowerCase().replace(/\s+/g, '_');
  if (s === 'in_progress') return 'in_progress';
  if (s === 'blocked') return 'blocked';
  if (s === 'completed') return 'completed';
  return 'not_started';
}

function normalizeProcedureStage(rawStage, legacyStatus) {
  const n = Math.trunc(Number(rawStage));
  if (Number.isFinite(n) && n >= 1 && n <= 5) return n;
  if (legacyStatus === 'completed') return 5;
  return 1;
}

function sanitizeUploadedDocuments(list) {
  if (!Array.isArray(list)) return [];
  return [...new Set(list.map((x) => String(x || '').trim().slice(0, 180)).filter(Boolean))].slice(0, 20);
}

function sanitizeFilingDate(raw) {
  const s = String(raw || '').trim().slice(0, 20);
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) return s;
  return '';
}

function sanitizeStepLabels(list) {
  if (!Array.isArray(list)) return [];
  return [...new Set(list.map((x) => String(x || '').trim().slice(0, 180)).filter(Boolean))].slice(0, 40);
}

function sanitizeQuoteFileMeta(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const fileId = String(raw.fileId || '').replace(/[^a-zA-Z0-9_\-]/g, '').slice(0, 80);
  const fileName = String(raw.fileName || '').replace(/[\r\n"\\]/g, '').trim().slice(0, 180);
  if (!fileId || !fileName) return null;
  const mimeType = String(raw.mimeType || 'application/octet-stream').trim().slice(0, 120);
  const sizeBytes = Math.max(0, Math.min(MAX_QUOTE_FILE_BYTES, Math.trunc(Number(raw.sizeBytes) || 0)));
  const uploadedAt = String(raw.uploadedAt || '').trim().slice(0, 40) || new Date().toISOString();
  const downloadUrl = `/api/quotes/file/${encodeURIComponent(fileId)}`;
  const rawStoragePath = String(raw.storagePath || '').replace(/\.\./g, '').replace(/[\r\n"\\]/g, '').replace(/^\/+/, '').trim().slice(0, 260);
  const rawFbUrl = String(raw.firebaseDownloadUrl || '').trim().slice(0, 1024);
  const firebaseDownloadUrl = /^https:\/\/firebasestorage\.googleapis\.com\//i.test(rawFbUrl) ? rawFbUrl : '';
  return {
    fileId,
    fileName,
    mimeType,
    sizeBytes,
    uploadedAt,
    downloadUrl,
    ...(rawStoragePath ? { storagePath: rawStoragePath } : {}),
    ...(firebaseDownloadUrl ? { firebaseDownloadUrl } : {})
  };
}

const VALID_QUOTE_STATUSES = [
  'Quote Requested',
  'Under Review',
  'Quote Sent',
  'Revision Requested',
  'Quote Declined',
  'Quote Accepted',
  'Call Completed'
];

const VALID_WORKFLOW_STATUSES = [
  'REQUESTED',
  'UNDER_REVIEW',
  'QUOTE_SENT',
  'REVISION_REQUESTED',
  'REJECTED',
  'APPROVED',
  'CALL_COMPLETED'
];

function normalizeQuoteStatusValue(raw) {
  const s = String(raw || '').trim();
  const up = s.toUpperCase();
  if (up === 'REQUESTED' || s === 'Quote Requested') return 'Quote Requested';
  if (up === 'UNDER_REVIEW' || s === 'Under Review') return 'Under Review';
  if (up === 'QUOTE_SENT' || s === 'Quote Sent') return 'Quote Sent';
  if (up === 'REVISION_REQUESTED' || s === 'Revision Requested') return 'Revision Requested';
  if (up === 'REJECTED' || s === 'Quote Declined') return 'Quote Declined';
  if (up === 'APPROVED' || s === 'Quote Accepted') return 'Quote Accepted';
  if (up === 'CALL_COMPLETED' || s === 'Call Completed') return 'Call Completed';
  return '';
}

function toCanonicalWorkflowStatus(quoteStatus, fallbackWorkflow = '') {
  const qs = normalizeQuoteStatusValue(quoteStatus);
  if (qs === 'Call Completed') return 'CALL_COMPLETED';
  if (qs === 'Quote Accepted') return 'APPROVED';
  if (qs === 'Quote Declined') return 'REJECTED';
  if (qs === 'Revision Requested') return 'REVISION_REQUESTED';
  if (qs === 'Quote Sent') return 'QUOTE_SENT';
  if (qs === 'Under Review') return 'UNDER_REVIEW';
  if (qs === 'Quote Requested') return 'REQUESTED';
  const fb = String(fallbackWorkflow || '').trim().toUpperCase();
  return VALID_WORKFLOW_STATUSES.includes(fb) ? fb : 'REQUESTED';
}

function isPendingAdminRevertQuoteStatus(rawStatus) {
  const qs = normalizeQuoteStatusValue(rawStatus);
  return qs === 'Quote Requested' || qs === 'Under Review' || qs === 'Revision Requested';
}

function getQuoteStatusRank(status) {
  const s = normalizeQuoteStatusValue(status);
  if (s === 'Call Completed') return 6;
  if (s === 'Quote Accepted' || s === 'Quote Declined') return 5;
  if (s === 'Revision Requested') return 4;
  if (s === 'Quote Sent') return 3;
  if (s === 'Under Review') return 2;
  if (s === 'Quote Requested') return 1;
  return 0;
}

const VALID_PRECHECK_STATUSES = [
  'Pending Review',
  'Docs Verified / Approved',
  'Revisions Needed'
];

function sanitizeLevel2Precheck(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const requested = Boolean(raw.requested);
  const mode = ['Pro', 'Single', 'On-Demand'].includes(raw.mode) ? raw.mode : 'On-Demand';
  const status = VALID_PRECHECK_STATUSES.includes(raw.status)
    ? raw.status
    : (requested ? 'Pending Review' : '');
  const requestedAt = String(raw.requestedAt || '').trim().slice(0, 40);
  const userNotes = String(raw.userNotes || '').trim().slice(0, 1000);
  const submittedDocuments = sanitizeUploadedDocuments(raw.submittedDocuments);
  const checklistPercent = Math.max(0, Math.min(100, Math.trunc(Number(raw.checklistPercent) || 0)));
  const adminFeedback = String(raw.adminFeedback || '').trim().slice(0, 1500);
  const reviewedAt = String(raw.reviewedAt || '').trim().slice(0, 40);
  const reviewedBy = String(raw.reviewedBy || '').trim().slice(0, 120);
  const updatedAt = String(raw.updatedAt || '').trim().slice(0, 40) || new Date().toISOString();
  if (!requested && !adminFeedback && !submittedDocuments.length) return null;
  return {
    requested: requested || Boolean(status),
    mode,
    status: status || 'Pending Review',
    requestedAt,
    userNotes,
    submittedDocuments,
    checklistPercent,
    adminFeedback,
    reviewedAt,
    reviewedBy,
    updatedAt
  };
}

function mergeLevel2Precheck(existingRaw, incomingRaw, opts = {}) {
  const ex = sanitizeLevel2Precheck(existingRaw);
  const inc = sanitizeLevel2Precheck(incomingRaw);
  if (!ex) return inc;
  if (!inc) return ex;
  const mergedDocs = sanitizeUploadedDocuments([
    ...(ex.submittedDocuments || []),
    ...(inc.submittedDocuments || [])
  ]);
  if (opts.allowAdminFields) {
    return sanitizeLevel2Precheck({
      ...ex,
      ...inc,
      submittedDocuments: inc.submittedDocuments.length ? inc.submittedDocuments : mergedDocs,
      requested: Boolean(ex.requested || inc.requested),
      updatedAt: new Date().toISOString()
    });
  }
  const incReqMs = Date.parse(inc.requestedAt || '') || 0;
  const exRevMs = Date.parse(ex.reviewedAt || '') || 0;
  const exReqMs = Date.parse(ex.requestedAt || '') || 0;
  const isNewClientSubmission = incReqMs > Math.max(exRevMs, exReqMs);
  return sanitizeLevel2Precheck({
    requested: Boolean(ex.requested || inc.requested),
    mode: inc.mode || ex.mode,
    status: isNewClientSubmission ? 'Pending Review' : (ex.status || inc.status || 'Pending Review'),
    requestedAt: inc.requestedAt || ex.requestedAt,
    userNotes: inc.userNotes || ex.userNotes,
    submittedDocuments: mergedDocs,
    checklistPercent: Math.max(ex.checklistPercent || 0, inc.checklistPercent || 0),
    adminFeedback: ex.adminFeedback,
    reviewedAt: ex.reviewedAt,
    reviewedBy: ex.reviewedBy,
    updatedAt: new Date().toISOString()
  });
}

function sanitizeLevel1Context(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const nomenclatura_ufficiale = String(raw.nomenclatura_ufficiale || '').trim().slice(0, 300);
  const cos_e = String(raw.cos_e || '').trim().slice(0, 1500);
  const ordine_cronologico = Array.isArray(raw.ordine_cronologico)
    ? raw.ordine_cronologico.map((x) => String(x || '').trim().slice(0, 240)).filter(Boolean).slice(0, 25)
    : [];
  const documenti_necessari = Array.isArray(raw.documenti_necessari)
    ? raw.documenti_necessari.map((x) => String(x || '').trim().slice(0, 240)).filter(Boolean).slice(0, 25)
    : [];
  if (!nomenclatura_ufficiale && !cos_e && !ordine_cronologico.length && !documenti_necessari.length) return null;
  return { nomenclatura_ufficiale, cos_e, ordine_cronologico, documenti_necessari };
}

function sanitizeLevel2Progress(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const totalCount = Math.max(0, Math.min(60, Math.trunc(Number(raw.totalCount ?? raw.level2TotalCount) || 0)));
  const completedCount = Math.max(0, Math.min(totalCount || 60, Math.trunc(Number(raw.completedCount ?? raw.level2CompletedCount) || 0)));
  const completedSteps = sanitizeStepLabels(raw.completedSteps);
  const remainingSteps = sanitizeStepLabels(raw.remainingSteps);
  const effTotal = totalCount || (completedSteps.length + remainingSteps.length);
  const effDone = completedCount || completedSteps.length;
  const percent = effTotal > 0 ? Math.min(100, Math.max(0, Math.round((effDone / effTotal) * 100))) : 0;
  if (!effTotal && !completedSteps.length && !remainingSteps.length) return null;
  return {
    completedCount: effDone,
    totalCount: effTotal,
    percent,
    completedSteps,
    remainingSteps,
    updatedAt: String(raw.updatedAt || '').trim().slice(0, 40) || new Date().toISOString()
  };
}

function sanitizeUserDetailsSnapshot(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const uid = String(raw.uid || '').replace(/[^a-zA-Z0-9_\-]/g, '_').slice(0, 128);
  const displayName = String(raw.displayName || '').trim().slice(0, 120);
  const email = String(raw.email || '').trim().slice(0, 254);
  const plan = ['free', 'base', 'pro'].includes(raw.plan) ? raw.plan : '';
  if (!uid && !displayName && !email && !plan) return null;
  return { uid, displayName, email, plan: plan || 'free' };
}

function sanitizeLevel3Escalation(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const requested = Boolean(raw.requested);
  const normalizedQs = normalizeQuoteStatusValue(raw.quoteStatus || raw.workflowStatus);
  const quoteStatus = normalizedQs || (requested ? 'Quote Requested' : '');
  const workflowStatus = quoteStatus ? toCanonicalWorkflowStatus(quoteStatus, raw.workflowStatus) : '';
  const quoteFile = sanitizeQuoteFileMeta(raw.quoteFile);
  const hasAmt = raw.quoteAmountEur !== null && raw.quoteAmountEur !== undefined && raw.quoteAmountEur !== '';
  const numAmt = hasAmt ? Number(raw.quoteAmountEur) : null;
  const quoteAmountEur = (numAmt !== null && Number.isFinite(numAmt) && numAmt >= 0)
    ? Math.round(numAmt * 100) / 100
    : null;
  const hasThirdParty = raw.thirdPartyChargesEur !== null && raw.thirdPartyChargesEur !== undefined && raw.thirdPartyChargesEur !== '';
  const numThirdParty = hasThirdParty ? Number(raw.thirdPartyChargesEur) : null;
  const thirdPartyChargesEur = (numThirdParty !== null && Number.isFinite(numThirdParty) && numThirdParty >= 0)
    ? Math.round(numThirdParty * 100) / 100
    : null;
  const docId = String(raw.docId || '').replace(/[^a-zA-Z0-9_\-]/g, '_').slice(0, 128);
  const ref = /^PREV-[0-9]{6}$/.test(String(raw.ref || '')) ? String(raw.ref) : '';
  const procId = /^#[0-9]{2}$/.test(String(raw.procId || '')) ? String(raw.procId) : '';
  const procTitle = String(raw.procTitle || '').trim().slice(0, 200);
  const rawReg = String(raw.regimeType || '').trim().toUpperCase();
  const regimeType = ['SCIA', 'AUTORIZZAZIONE', 'COMUNICAZIONE'].includes(rawReg) ? rawReg : '';
  const userDetails = sanitizeUserDetailsSnapshot(raw.userDetails);
  const isLocked = Boolean(raw.isLocked);
  const lockedAt = String(raw.lockedAt || '').trim().slice(0, 40);
  const level2TotalCount = Math.max(0, Math.min(60, Math.trunc(Number(raw.level2TotalCount) || 0)));
  const level2CompletedCount = Math.max(0, Math.min(level2TotalCount || 60, Math.trunc(Number(raw.level2CompletedCount) || 0)));
  const level2CompletionStatus = String(raw.level2CompletionStatus || '').trim().slice(0, 120);
  const templateDownloaded = Boolean(raw.templateDownloaded);
  const completedSteps = sanitizeStepLabels(raw.completedSteps);
  const remainingSteps = sanitizeStepLabels(raw.remainingSteps);
  const uploadedDocuments = sanitizeUploadedDocuments(raw.uploadedDocuments);
  const level2Precheck = sanitizeLevel2Precheck(raw.level2Precheck);
  const escalationNote = String(raw.escalationNote || '').trim().slice(0, 2000);
  const adminScopeMessage = String(raw.adminScopeMessage || '').trim().slice(0, 2000);
  const userFeedback = String(raw.userFeedback || '').trim().slice(0, 2000);
  const rejectionReason = String(raw.rejectionReason || (quoteStatus === 'Quote Declined' ? userFeedback : '') || '').trim().slice(0, 2000);
  const revisionReason = String(raw.revisionReason || (quoteStatus === 'Revision Requested' ? userFeedback : '') || '').trim().slice(0, 2000);
  const callRequested = (quoteStatus === 'Quote Declined' || quoteStatus === 'Revision Requested')
    ? false
    : Boolean(raw.callRequested || quoteStatus === 'Quote Accepted' || quoteStatus === 'Call Completed');
  const quoteVersion = Math.max(0, Math.min(999, Math.trunc(Number(raw.quoteVersion) || 0)));
  const requestedAt = String(raw.requestedAt || '').trim().slice(0, 40);
  const sentAt = String(raw.sentAt || '').trim().slice(0, 40);
  const quoteUpdatedAt = String(raw.quoteUpdatedAt || (sentAt || '')).trim().slice(0, 40);
  const respondedAt = String(raw.respondedAt || '').trim().slice(0, 40);
  const acceptedAt = String(raw.acceptedAt || raw.approvedAt || '').trim().slice(0, 40);
  const approvedAt = acceptedAt || String(raw.approvedAt || '').trim().slice(0, 40);
  const rejectedAt = String(raw.rejectedAt || (quoteStatus === 'Quote Declined' ? respondedAt : '') || '').trim().slice(0, 40);
  const revisionRequestedAt = String(raw.revisionRequestedAt || (quoteStatus === 'Revision Requested' ? respondedAt : '') || '').trim().slice(0, 40);
  const consultantCalledAt = String(raw.consultantCalledAt || '').trim().slice(0, 40);
  const updatedAt = String(raw.updatedAt || '').trim().slice(0, 40) || new Date().toISOString();

  if (!requested && !quoteStatus && !quoteFile && !docId && !escalationNote && !adminScopeMessage) {
    return null;
  }
  return {
    requested: requested || Boolean(quoteStatus),
    isLocked,
    lockedAt: isLocked ? (lockedAt || requestedAt || updatedAt) : lockedAt,
    docId,
    ref,
    procId,
    procTitle,
    regimeType,
    userDetails,
    level2CompletionStatus,
    level2CompletedCount,
    level2TotalCount,
    templateDownloaded,
    completedSteps,
    remainingSteps,
    uploadedDocuments,
    ...(level2Precheck ? { level2Precheck } : {}),
    escalationNote,
    requestedAt,
    quoteStatus: quoteStatus || 'Quote Requested',
    workflowStatus: workflowStatus || 'REQUESTED',
    quoteVersion,
    quoteAmountEur,
    thirdPartyChargesEur,
    adminScopeMessage,
    userFeedback,
    rejectionReason,
    rejectedAt,
    revisionReason,
    revisionRequestedAt,
    callRequested,
    quoteFile,
    sentAt,
    quoteUpdatedAt,
    respondedAt,
    acceptedAt,
    approvedAt,
    consultantCalledAt,
    updatedAt
  };
}

function mergeLevel3Escalation(existingRaw, incomingRaw) {
  const ex = sanitizeLevel3Escalation(existingRaw);
  const inc = sanitizeLevel3Escalation(incomingRaw);
  if (!ex) return inc;
  if (!inc) return ex;

  // If client creates a brand-new locked quote request with a different docId, surface the latest request on user case summary
  if (inc.isLocked && inc.docId && ex.docId && inc.docId !== ex.docId) {
    const incMs = Date.parse(inc.requestedAt || inc.lockedAt || inc.updatedAt || '') || 0;
    const exMs = Date.parse(ex.requestedAt || ex.lockedAt || ex.updatedAt || '') || 0;
    if (incMs >= exMs) {
      return inc;
    }
  }

  const exRank = getQuoteStatusRank(ex.quoteStatus);
  const incRank = getQuoteStatusRank(inc.quoteStatus);
  const exTerm = exRank >= 5;
  const incTerm = incRank >= 5;
  const exVer = ex.quoteVersion || 0;
  const incVer = inc.quoteVersion || 0;
  const revisionRequoted = ex.quoteStatus === 'Revision Requested' && inc.quoteStatus === 'Quote Sent';
  let pickPrimary = inc;
  if (exTerm !== incTerm) {
    pickPrimary = exTerm ? ex : inc;
  } else if (exTerm && incTerm) {
    pickPrimary = exRank > incRank ? ex : inc;
  } else if (exVer !== incVer) {
    pickPrimary = exVer > incVer ? ex : inc;
  } else if (revisionRequoted) {
    pickPrimary = inc;
  } else if (exRank !== incRank) {
    pickPrimary = exRank > incRank ? ex : inc;
  } else {
    const exTs = Date.parse(ex.quoteUpdatedAt || ex.sentAt || ex.updatedAt || '') || 0;
    const incTs = Date.parse(inc.quoteUpdatedAt || inc.sentAt || inc.updatedAt || '') || 0;
    pickPrimary = exTs > incTs ? ex : inc;
  }
  const pickSecondary = pickPrimary === inc ? ex : inc;
  const nextQuoteStatus = pickPrimary.quoteStatus || pickSecondary.quoteStatus;
  const primaryVerNewer = (pickPrimary.quoteVersion || 0) > (pickSecondary.quoteVersion || 0);

  if (ex.isLocked && (!inc.docId || !ex.docId || inc.docId === ex.docId)) {
    return sanitizeLevel3Escalation({
      requested: true,
      isLocked: true,
      lockedAt: ex.lockedAt || ex.requestedAt,
      docId: ex.docId || inc.docId,
      ref: ex.ref || inc.ref,
      procId: ex.procId || inc.procId,
      procTitle: ex.procTitle || inc.procTitle,
      regimeType: ex.regimeType || inc.regimeType,
      userDetails: ex.userDetails || inc.userDetails,
      level2CompletionStatus: ex.level2CompletionStatus,
      level2CompletedCount: ex.level2CompletedCount,
      level2TotalCount: ex.level2TotalCount,
      templateDownloaded: ex.templateDownloaded,
      completedSteps: ex.completedSteps,
      remainingSteps: ex.remainingSteps,
      uploadedDocuments: ex.uploadedDocuments,
      ...(ex.level2Precheck ? { level2Precheck: ex.level2Precheck } : {}),
      escalationNote: ex.escalationNote,
      requestedAt: ex.requestedAt,
      quoteStatus: nextQuoteStatus,
      workflowStatus: toCanonicalWorkflowStatus(nextQuoteStatus),
      quoteVersion: Math.max(ex.quoteVersion || 0, inc.quoteVersion || 0),
      quoteAmountEur: primaryVerNewer
        ? pickPrimary.quoteAmountEur
        : (pickPrimary.quoteAmountEur !== null ? pickPrimary.quoteAmountEur : pickSecondary.quoteAmountEur),
      thirdPartyChargesEur: primaryVerNewer
        ? pickPrimary.thirdPartyChargesEur
        : (pickPrimary.thirdPartyChargesEur !== null ? pickPrimary.thirdPartyChargesEur : pickSecondary.thirdPartyChargesEur),
      adminScopeMessage: primaryVerNewer
        ? pickPrimary.adminScopeMessage
        : (pickPrimary.adminScopeMessage || pickSecondary.adminScopeMessage),
      userFeedback: inc.userFeedback || ex.userFeedback,
      rejectionReason: inc.rejectionReason || ex.rejectionReason,
      rejectedAt: inc.rejectedAt || ex.rejectedAt,
      revisionReason: inc.revisionReason || ex.revisionReason,
      revisionRequestedAt: inc.revisionRequestedAt || ex.revisionRequestedAt,
      callRequested: (nextQuoteStatus === 'Quote Declined' || nextQuoteStatus === 'Revision Requested' || revisionRequoted)
        ? false
        : Boolean(inc.callRequested || ex.callRequested),
      quoteFile: inc.quoteFile || ex.quoteFile,
      sentAt: inc.sentAt || ex.sentAt,
      quoteUpdatedAt: inc.quoteUpdatedAt || ex.quoteUpdatedAt || inc.sentAt || ex.sentAt,
      respondedAt: inc.respondedAt || ex.respondedAt,
      acceptedAt: inc.acceptedAt || ex.acceptedAt,
      approvedAt: inc.approvedAt || ex.approvedAt || inc.acceptedAt || ex.acceptedAt,
      consultantCalledAt: inc.consultantCalledAt || ex.consultantCalledAt,
      updatedAt: new Date().toISOString()
    });
  }

  return sanitizeLevel3Escalation({
    requested: Boolean(ex.requested || inc.requested),
    isLocked: Boolean(ex.isLocked || inc.isLocked),
    lockedAt: ex.lockedAt || inc.lockedAt,
    docId: inc.docId || ex.docId,
    ref: inc.ref || ex.ref,
    procId: inc.procId || ex.procId,
    procTitle: inc.procTitle || ex.procTitle,
    regimeType: inc.regimeType || ex.regimeType,
    userDetails: inc.userDetails || ex.userDetails,
    level2CompletionStatus: inc.level2CompletionStatus || ex.level2CompletionStatus,
    level2CompletedCount: inc.level2TotalCount ? inc.level2CompletedCount : ex.level2CompletedCount,
    level2TotalCount: inc.level2TotalCount || ex.level2TotalCount,
    templateDownloaded: Boolean(inc.templateDownloaded || ex.templateDownloaded),
    completedSteps: inc.completedSteps.length ? inc.completedSteps : ex.completedSteps,
    remainingSteps: (inc.completedSteps.length || inc.remainingSteps.length) ? inc.remainingSteps : ex.remainingSteps,
    uploadedDocuments: inc.uploadedDocuments.length ? inc.uploadedDocuments : ex.uploadedDocuments,
    ...(inc.level2Precheck || ex.level2Precheck ? { level2Precheck: inc.level2Precheck || ex.level2Precheck } : {}),
    escalationNote: inc.escalationNote || ex.escalationNote,
    requestedAt: ex.requestedAt || inc.requestedAt,
    quoteStatus: nextQuoteStatus,
    workflowStatus: toCanonicalWorkflowStatus(nextQuoteStatus),
    quoteVersion: Math.max(ex.quoteVersion || 0, inc.quoteVersion || 0),
    quoteAmountEur: primaryVerNewer
      ? pickPrimary.quoteAmountEur
      : (pickPrimary.quoteAmountEur !== null ? pickPrimary.quoteAmountEur : pickSecondary.quoteAmountEur),
    thirdPartyChargesEur: primaryVerNewer
      ? pickPrimary.thirdPartyChargesEur
      : (pickPrimary.thirdPartyChargesEur !== null ? pickPrimary.thirdPartyChargesEur : pickSecondary.thirdPartyChargesEur),
    adminScopeMessage: primaryVerNewer
      ? pickPrimary.adminScopeMessage
      : (pickPrimary.adminScopeMessage || pickSecondary.adminScopeMessage),
    userFeedback: inc.userFeedback || ex.userFeedback,
    rejectionReason: inc.rejectionReason || ex.rejectionReason,
    rejectedAt: inc.rejectedAt || ex.rejectedAt,
    revisionReason: inc.revisionReason || ex.revisionReason,
    revisionRequestedAt: inc.revisionRequestedAt || ex.revisionRequestedAt,
    callRequested: (nextQuoteStatus === 'Quote Declined' || nextQuoteStatus === 'Revision Requested' || revisionRequoted)
      ? false
      : Boolean(inc.callRequested || ex.callRequested),
    quoteFile: inc.quoteFile || ex.quoteFile,
    sentAt: inc.sentAt || ex.sentAt,
    quoteUpdatedAt: inc.quoteUpdatedAt || ex.quoteUpdatedAt || inc.sentAt || ex.sentAt,
    respondedAt: inc.respondedAt || ex.respondedAt,
    acceptedAt: inc.acceptedAt || ex.acceptedAt,
    approvedAt: inc.approvedAt || ex.approvedAt || inc.acceptedAt || ex.acceptedAt,
    consultantCalledAt: inc.consultantCalledAt || ex.consultantCalledAt,
    updatedAt: new Date().toISOString()
  });
}

function buildAll54Procedures(existingMap = {}, opts = {}) {
  const clean = {};
  const src = (existingMap && typeof existingMap === 'object' && !Array.isArray(existingMap)) ? existingMap : {};
  const downloadedSet = new Set(Array.isArray(opts.downloadedTemplates) ? opts.downloadedTemplates : []);
  const levelsSet = new Set(Array.isArray(opts.activatedLevels) ? opts.activatedLevels : []);

  for (let i = 1; i <= 54; i++) {
    const procId = '#' + String(i).padStart(2, '0');
    const entry = (src[procId] && typeof src[procId] === 'object') ? src[procId] : {};
    const legacyStatus = normalizeProcedureStatus(entry.status);
    const note = String(entry.note || '').trim().slice(0, 500);
    const protocolloNumber = String(entry.protocolloNumber || '').trim().slice(0, 120);
    const filingDate = sanitizeFilingDate(entry.filingDate);
    const decreeRef = String(entry.decreeRef || '').trim().slice(0, 300);
    const uploadedDocuments = sanitizeUploadedDocuments(entry.uploadedDocuments);
    const level2Progress = sanitizeLevel2Progress(entry.level2Progress);
    const level2Precheck = sanitizeLevel2Precheck(entry.level2Precheck);
    const level3Escalation = sanitizeLevel3Escalation(entry.level3Escalation);
    const hasLegacyActivity =
      legacyStatus !== 'not_started' ||
      Boolean(note) ||
      Boolean(protocolloNumber) ||
      Boolean(filingDate) ||
      Boolean(decreeRef) ||
      uploadedDocuments.length > 0 ||
      Boolean(level2Progress && level2Progress.completedCount > 0) ||
      Boolean(level2Precheck && level2Precheck.requested) ||
      Boolean(level3Escalation && level3Escalation.requested) ||
      downloadedSet.has(procId) ||
      levelsSet.has(`level2_single:${procId}`);
    const enrolled = typeof entry.enrolled === 'boolean' ? entry.enrolled : hasLegacyActivity;
    const rawFlag = ['Active', 'Blocked', 'Completed'].includes(entry.statusFlag) ? entry.statusFlag : '';
    const blocked = typeof entry.blocked === 'boolean'
      ? entry.blocked
      : (enrolled && (rawFlag === 'Blocked' || legacyStatus === 'blocked'));
    const stage = enrolled ? normalizeProcedureStage(entry.stage, legacyStatus) : 1;
    const status = !enrolled
      ? 'not_started'
      : (blocked ? 'blocked' : (stage >= 5 ? 'completed' : 'in_progress'));
    const statusFlag = !enrolled
      ? 'Active'
      : (blocked ? 'Blocked' : (stage >= 5 || rawFlag === 'Completed' ? 'Completed' : 'Active'));

    clean[procId] = {
      enrolled,
      stage,
      statusFlag,
      blocked,
      status,
      protocolloNumber,
      filingDate,
      decreeRef,
      uploadedDocuments,
      note,
      level2Progress,
      level2Precheck,
      level3Escalation
    };
  }
  return clean;
}

function sanitizeProcIds(list) {
  if (!Array.isArray(list)) return [];
  return [...new Set(list.map((x) => String(x || '').trim()).filter((x) => /^#[0-9]{2}$/.test(x)))].slice(0, 54);
}

function sanitizeActivatedLevels(list) {
  if (!Array.isArray(list)) return [];
  return [...new Set(list.map((x) => String(x || '').trim().slice(0, 32)).filter(Boolean))].slice(0, 60);
}

function getPhaseFromProcId(procId) {
  const num = Number.parseInt(String(procId || '').replace('#', ''), 10);
  if (!Number.isFinite(num) || num < 1) return 1;
  return Math.max(1, Math.min(6, Math.ceil(num / 9)));
}

function sanitizeUserRecord(raw, opts = {}) {
  const src = (raw && typeof raw === 'object') ? raw : {};
  const existing = (opts.existing && typeof opts.existing === 'object') ? opts.existing : null;
  const uid = String(opts.forcedUid || src.uid || existing?.uid || '').trim().replace(/[^a-zA-Z0-9_\-]/g, '_').slice(0, 128);
  const email = String(opts.forcedEmail ?? src.email ?? existing?.email ?? '').trim().slice(0, 254);
  const displayName = (String(src.displayName || src.name || existing?.displayName || email || 'User').trim() || 'User').slice(0, 120);
  const photoURL = String(src.photoURL ?? existing?.photoURL ?? '').trim().slice(0, 512);

  let role = existing?.role === 'admin' ? 'admin' : 'client';
  if (opts.allowRoleEdit) {
    role = String(src.role || role).trim().toLowerCase() === 'admin' ? 'admin' : 'client';
  } else if (email === BOOTSTRAPPED_ADMIN_EMAIL) {
    role = 'admin';
  }

  const downloadedTemplates = sanitizeProcIds([
    ...(Array.isArray(existing?.downloadedTemplates) ? existing.downloadedTemplates : []),
    ...(Array.isArray(src.downloadedTemplates) ? src.downloadedTemplates : [])
  ]);

  const incomingLevels = sanitizeActivatedLevels(src.activatedLevels);
  const activatedLevels = opts.replaceActivatedLevels
    ? incomingLevels
    : sanitizeActivatedLevels([
        ...(Array.isArray(existing?.activatedLevels) ? existing.activatedLevels : []),
        ...incomingLevels
      ]);

  let procedures;
  if (opts.replaceProcedures) {
    procedures = buildAll54Procedures(src.procedures, { downloadedTemplates, activatedLevels });
  } else {
    const baseProcs = buildAll54Procedures(existing?.procedures || {}, {
      downloadedTemplates: existing?.downloadedTemplates || [],
      activatedLevels: existing?.activatedLevels || []
    });
    const incProcs = (src.procedures && typeof src.procedures === 'object') ? src.procedures : {};
    for (let i = 1; i <= 54; i++) {
      const pid = '#' + String(i).padStart(2, '0');
      const inc = incProcs[pid];
      if (!inc || typeof inc !== 'object') continue;
      const incStatus = normalizeProcedureStatus(inc.status);
      const incL2Prog = sanitizeLevel2Progress(inc.level2Progress);
      const incPrecheck = sanitizeLevel2Precheck(inc.level2Precheck);
      const incEsc = sanitizeLevel3Escalation(inc.level3Escalation);
      const shouldEnroll =
        inc.enrolled === true ||
        Boolean(incEsc && incEsc.requested) ||
        Boolean(incPrecheck && incPrecheck.requested) ||
        Boolean(incL2Prog && incL2Prog.completedCount > 0) ||
        (inc.enrolled !== false && (incStatus !== 'not_started' || downloadedTemplates.includes(pid) || activatedLevels.includes(`level2_single:${pid}`)));
      if (!shouldEnroll) continue;

      const cur = baseProcs[pid];
      const incStage = normalizeProcedureStage(inc.stage, incStatus);
      cur.enrolled = true;
      cur.stage = Math.max(cur.stage || 1, incStage);
      if (inc.note && !cur.note) {
        cur.note = String(inc.note).trim().slice(0, 500);
      }
      if (inc.protocolloNumber && !cur.protocolloNumber) {
        cur.protocolloNumber = String(inc.protocolloNumber).trim().slice(0, 120);
      }
      if (inc.filingDate && !cur.filingDate) {
        cur.filingDate = sanitizeFilingDate(inc.filingDate);
      }
      if (inc.decreeRef && !cur.decreeRef) {
        cur.decreeRef = String(inc.decreeRef).trim().slice(0, 300);
      }
      if (Array.isArray(inc.uploadedDocuments) && inc.uploadedDocuments.length) {
        cur.uploadedDocuments = sanitizeUploadedDocuments([
          ...(cur.uploadedDocuments || []),
          ...inc.uploadedDocuments
        ]);
      }
      if (incL2Prog) {
        cur.level2Progress = incL2Prog;
      }
      if (incPrecheck) {
        cur.level2Precheck = mergeLevel2Precheck(cur.level2Precheck, incPrecheck, {
          allowAdminFields: Boolean(opts.allowAdminPrecheck)
        });
      }
      if (incEsc) {
        cur.level3Escalation = mergeLevel3Escalation(cur.level3Escalation, incEsc);
      }
      cur.status = cur.blocked ? 'blocked' : (cur.stage >= 5 ? 'completed' : 'in_progress');
      cur.statusFlag = cur.blocked ? 'Blocked' : (cur.stage >= 5 ? 'Completed' : 'Active');
    }
    procedures = baseProcs;
  }

  const enrolledEntries = Object.entries(procedures).filter(([, v]) => v.enrolled);
  const completedCount = enrolledEntries.filter(([, v]) => v.stage >= 5 || v.statusFlag === 'Completed').length;
  const hasBlocked = enrolledEntries.some(([, v]) => v.blocked || v.statusFlag === 'Blocked');

  const fallbackPhase = enrolledEntries.length
    ? getPhaseFromProcId(enrolledEntries[0][0])
    : 1;
  const requestedPhase = Number(src.currentPhase || existing?.currentPhase || fallbackPhase);
  const currentPhase = Math.max(1, Math.min(6, Math.trunc(Number.isFinite(requestedPhase) ? requestedPhase : fallbackPhase)));

  let statusFlag = hasBlocked
    ? 'Blocked'
    : (enrolledEntries.length > 0 && completedCount === enrolledEntries.length ? 'Completed' : 'Active');
  if (opts.allowStatusFlagEdit && ['Active', 'Blocked', 'Completed'].includes(src.statusFlag)) {
    statusFlag = src.statusFlag;
  }

  const nowIso = new Date().toISOString();
  return {
    uid,
    docId: uid,
    email,
    displayName,
    photoURL,
    role,
    currentPhase,
    completedCount,
    statusFlag,
    downloadedTemplates,
    activatedLevels,
    procedures,
    createdAt: existing?.createdAt || nowIso,
    lastUpdated: nowIso,
    updatedBy: String(opts.actor || uid).slice(0, 128)
  };
}

function ensureAdminOperatorRecord(store, operatorName) {
  const safeOp = String(operatorName || 'Andrea').trim() || 'Andrea';
  const opUid = `admin_${safeOp.toLowerCase().replace(/[^a-z0-9]+/g, '_')}`.slice(0, 64);
  if (!store.users[opUid]) {
    store.users[opUid] = sanitizeUserRecord(
      {
        uid: opUid,
        displayName: safeOp,
        email: '',
        role: 'admin',
        statusFlag: 'Active',
        activatedLevels: [],
        downloadedTemplates: [],
        procedures: {}
      },
      {
        forcedUid: opUid,
        actor: safeOp,
        allowRoleEdit: true,
        allowStatusFlagEdit: true,
        replaceProcedures: true
      }
    );
    return true;
  }
  return false;
}

app.use(express.json({ limit: '12mb' }));

app.post('/api/admin/login', (req, res) => {
  const rawEnvUser = String(process.env.ADMIN_USERNAME || '').trim();
  const expectedUser = (!rawEnvUser || rawEnvUser.toLowerCase() === 'andera') ? 'Andrea' : rawEnvUser;
  const expectedPass = process.env.ADMIN_PASSWORD || 'Villa';
  const username = String(req.body?.username || '').trim();
  const password = String(req.body?.password || '');

  if (!safeCompare(username.toLowerCase(), expectedUser.toLowerCase()) || !safeCompare(password, expectedPass)) {
    return res.status(401).json({ ok: false, error: 'Invalid admin credentials.' });
  }

  const store = readStore();
  if (ensureAdminOperatorRecord(store, expectedUser)) {
    writeStore(store);
  }

  const token = signAdminToken(expectedUser);
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  res.cookie('admin_session', token, {
    httpOnly: true,
    sameSite: isHttps ? 'none' : 'lax',
    secure: Boolean(isHttps),
    maxAge: 24 * 60 * 60 * 1000,
    path: '/'
  });
  return res.json({ ok: true, token, operator: expectedUser });
});

app.get('/api/admin/session', (req, res) => {
  const session = verifyAdminToken(extractAdminToken(req));
  if (!session) {
    return res.json({ ok: true, authenticated: false });
  }
  return res.json({ ok: true, authenticated: true, operator: session.operator });
});

app.post('/api/admin/logout', (req, res) => {
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  res.clearCookie('admin_session', {
    httpOnly: true,
    sameSite: isHttps ? 'none' : 'lax',
    secure: Boolean(isHttps),
    path: '/'
  });
  return res.json({ ok: true });
});

function backfillMissingQuotesFromUsers(store) {
  let changed = false;
  if (!store || typeof store !== 'object') return false;
  if (!store.quotes || typeof store.quotes !== 'object') store.quotes = {};
  const existingQuotes = Object.values(store.quotes);
  Object.values(store.users || {}).forEach((u) => {
    if (!u || !u.uid || !u.procedures) return;
    Object.entries(u.procedures).forEach(([procId, entry]) => {
      const esc = entry?.level3Escalation;
      if (!esc || !esc.requested) return;
      const alreadyExists = existingQuotes.some((q) => (
        q && (
          (esc.docId && q.docId === esc.docId) ||
          (esc.ref && q.ref === esc.ref) ||
          (!esc.docId && !esc.ref && q.uid === u.uid && q.procId === procId)
        )
      ));
      if (alreadyExists) return;
      const docId = String(esc.docId || `qt_${Date.now()}_${procId.replace('#', '')}_${Math.random().toString(36).slice(2, 6)}`)
        .replace(/[^a-zA-Z0-9_\-]/g, '_')
        .slice(0, 128);
      const ref = /^PREV-[0-9]{6}$/.test(String(esc.ref || ''))
        ? esc.ref
        : `PREV-${Math.floor(100000 + Math.random() * 900000)}`;
      const nowIso = esc.requestedAt || esc.lockedAt || u.lastUpdated || new Date().toISOString();
      const procTitle = esc.procTitle || procId;
      const uPlan = esc.userDetails?.plan || (
        (u.activatedLevels || []).includes('level2_pro')
          ? 'pro'
          : ((u.activatedLevels || []).includes('level2_base') ? 'base' : 'free')
      );
      const syncedEsc = sanitizeLevel3Escalation({
        ...esc,
        docId,
        ref,
        procId,
        procTitle,
        uploadedDocuments: esc.uploadedDocuments?.length ? esc.uploadedDocuments : (entry.uploadedDocuments || []),
        level2Precheck: esc.level2Precheck || entry.level2Precheck || null
      });
      store.quotes[docId] = {
        docId,
        uid: u.uid,
        ref,
        procId,
        titolo: procTitle,
        procTitle,
        regimeType: esc.regimeType || 'SCIA',
        userDetails: syncedEsc.userDetails || {
          uid: u.uid,
          displayName: u.displayName || u.email || 'Client',
          email: u.email || '',
          plan: uPlan
        },
        isLocked: true,
        lockedAt: esc.lockedAt || nowIso,
        name: syncedEsc.userDetails?.displayName || u.displayName || 'Client',
        contact: syncedEsc.userDetails?.email || u.email || u.uid,
        address: 'Milano',
        metrics: syncedEsc.level2CompletionStatus || '',
        readiness: syncedEsc.level2CompletionStatus || 'Standard',
        notes: syncedEsc.escalationNote || 'Custom quote request',
        plan: uPlan,
        forbice: '-',
        status: (syncedEsc.quoteStatus === 'Call Completed' || syncedEsc.quoteStatus === 'Quote Declined')
          ? 'closed'
          : ((syncedEsc.quoteStatus === 'Quote Sent' || syncedEsc.quoteStatus === 'Quote Accepted')
            ? 'quoted'
            : ((syncedEsc.quoteStatus === 'Under Review' || syncedEsc.quoteStatus === 'Revision Requested') ? 'reviewed' : 'submitted')),
        quoteStatus: syncedEsc.quoteStatus || 'Quote Requested',
        workflowStatus: syncedEsc.workflowStatus || 'REQUESTED',
        quoteVersion: syncedEsc.quoteVersion || 0,
        quoteAmountEur: syncedEsc.quoteAmountEur ?? null,
        thirdPartyChargesEur: syncedEsc.thirdPartyChargesEur ?? null,
        adminScopeMessage: syncedEsc.adminScopeMessage || '',
        userFeedback: syncedEsc.userFeedback || '',
        rejectionReason: syncedEsc.rejectionReason || '',
        rejectedAt: syncedEsc.rejectedAt || '',
        revisionReason: syncedEsc.revisionReason || '',
        revisionRequestedAt: syncedEsc.revisionRequestedAt || '',
        callRequested: Boolean(syncedEsc.callRequested),
        quoteFile: syncedEsc.quoteFile || null,
        sentAt: syncedEsc.sentAt || '',
        quoteUpdatedAt: syncedEsc.quoteUpdatedAt || syncedEsc.sentAt || '',
        respondedAt: syncedEsc.respondedAt || '',
        acceptedAt: syncedEsc.acceptedAt || '',
        approvedAt: syncedEsc.approvedAt || syncedEsc.acceptedAt || '',
        consultantCalledAt: syncedEsc.consultantCalledAt || '',
        level1Context: null,
        level2Snapshot: syncedEsc,
        createdAt: nowIso,
        updatedAt: syncedEsc.updatedAt || nowIso
      };
      existingQuotes.push(store.quotes[docId]);
      changed = true;
    });
  });
  return changed;
}

app.post('/api/tracking/sync', async (req, res) => {
  let decoded;
  try {
    const authHeader = req.headers.authorization || '';
    if (!authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ ok: false, error: 'Missing Firebase authorization token.' });
    }
    decoded = await verifyFirebaseIdToken(authHeader.slice(7).trim());
  } catch (err) {
    return res.status(401).json({ ok: false, error: err?.message || 'Unauthorized tracking sync.' });
  }
  try {
    const store = readStore();
    const existing = store.users[decoded.sub] || null;
    const saved = sanitizeUserRecord(req.body || {}, {
      existing,
      forcedUid: decoded.sub,
      forcedEmail: String(decoded.email || ''),
      actor: decoded.sub,
      allowRoleEdit: false,
      allowStatusFlagEdit: false,
      allowAdminPrecheck: false,
      replaceProcedures: false
    });
    store.users[decoded.sub] = saved;
    backfillMissingQuotesFromUsers(store);
    writeStore(store);
    return res.json({ ok: true, user: saved });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err?.message || 'Internal error saving tracking.' });
  }
});

app.get('/api/user/tracking', async (req, res) => {
  let decoded;
  try {
    const authHeader = req.headers.authorization || '';
    if (!authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ ok: false, error: 'Missing Firebase authorization token.' });
    }
    decoded = await verifyFirebaseIdToken(authHeader.slice(7).trim());
  } catch (err) {
    return res.status(401).json({ ok: false, error: err?.message || 'Unauthorized tracking read.' });
  }
  try {
    const store = readStore();
    const u = store.users[decoded.sub] || null;
    if (!u) return res.json({ ok: true, user: null });
    const procedures = buildAll54Procedures(u.procedures || {}, {
      downloadedTemplates: u.downloadedTemplates || [],
      activatedLevels: u.activatedLevels || []
    });
    return res.json({ ok: true, user: { ...u, procedures } });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err?.message || 'Internal error reading tracking.' });
  }
});

app.get('/api/user/quotes', async (req, res) => {
  let decoded;
  try {
    const authHeader = req.headers.authorization || '';
    if (!authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ ok: false, error: 'Missing Firebase authorization token.' });
    }
    decoded = await verifyFirebaseIdToken(authHeader.slice(7).trim());
  } catch (err) {
    return res.status(401).json({ ok: false, error: err?.message || 'Unauthorized quote read.' });
  }
  try {
    const store = readStore();
    if (backfillMissingQuotesFromUsers(store)) {
      writeStore(store);
    }
    const rows = Object.values(store.quotes || {})
      .filter((q) => q && q.uid === decoded.sub)
      .sort((a, b) => (new Date(b.createdAt || 0).getTime() || 0) - (new Date(a.createdAt || 0).getTime() || 0));
    return res.json({ ok: true, quotes: rows });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err?.message || 'Internal error reading quotes.' });
  }
});

app.post('/api/quotes/sync', async (req, res) => {
  let decoded;
  try {
    const authHeader = req.headers.authorization || '';
    if (!authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ ok: false, error: 'Missing Firebase authorization token.' });
    }
    decoded = await verifyFirebaseIdToken(authHeader.slice(7).trim());
  } catch (err) {
    return res.status(401).json({ ok: false, error: err?.message || 'Unauthorized quote sync.' });
  }

  try {
    const raw = req.body || {};
    const reconcileFromCloud = Boolean(raw.reconcileFromCloud);
    const docId = String(raw.docId || `qt_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`)
      .replace(/[^a-zA-Z0-9_\-]/g, '_')
      .slice(0, 128);
    const ref = /^PREV-[0-9]{6}$/.test(String(raw.ref || '')) ? raw.ref : `PREV-${Math.floor(100000 + Math.random() * 900000)}`;
    const procId = /^#[0-9]{2}$/.test(String(raw.procId || '')) ? raw.procId : '#01';
    const store = readStore();
    const nowIso = new Date().toISOString();
    const existingQuote = store.quotes[docId] || null;
    const existingUser = store.users[decoded.sub] || null;
    if (existingQuote && existingQuote.isLocked) {
      if (reconcileFromCloud && existingQuote.uid === decoded.sub) {
        return res.json({ ok: true, quote: existingQuote, user: existingUser });
      }
      return res.status(409).json({
        ok: false,
        error: 'Locked quote snapshot cannot be overwritten. Please submit a new quote request.'
      });
    }

    const existingProc = existingUser?.procedures?.[procId] || {};
    const activeProcQuotes = Object.values(store.quotes || {}).filter((q) => q && q.uid === decoded.sub && q.procId === procId);
    const userCaseEsc = existingProc?.level3Escalation || null;

    if (!reconcileFromCloud) {
      // Enforce submission lock while pending admin revert (REQUESTED / UNDER_REVIEW / REVISION_REQUESTED) or awaiting client decision (QUOTE_SENT)
      const pendingRevertQ = activeProcQuotes.find((q) => isPendingAdminRevertQuoteStatus(q.quoteStatus || q.workflowStatus));
      const hasPendingCaseEsc = Boolean(userCaseEsc && userCaseEsc.requested && isPendingAdminRevertQuoteStatus(userCaseEsc.quoteStatus || userCaseEsc.workflowStatus));
      if (pendingRevertQ || hasPendingCaseEsc) {
        return res.status(409).json({
          ok: false,
          code: 'PENDING_ADMIN_REVERT',
          error: 'A custom quote request for this procedure is already pending admin revert. Please wait until the admin responds.'
        });
      }
      const awaitingDecisionQ = activeProcQuotes.find((q) => normalizeQuoteStatusValue(q.quoteStatus || q.workflowStatus) === 'Quote Sent');
      const hasSentCaseEsc = Boolean(userCaseEsc && userCaseEsc.requested && normalizeQuoteStatusValue(userCaseEsc.quoteStatus || userCaseEsc.workflowStatus) === 'Quote Sent');
      if (awaitingDecisionQ || hasSentCaseEsc) {
        return res.status(409).json({
          ok: false,
          code: 'AWAITING_USER_DECISION',
          error: 'A quote proposal has already been sent for this procedure. Please Accept, Reject, or Request Revision on that quote first.'
        });
      }
    }

    const snapIn = (raw.level2Snapshot && typeof raw.level2Snapshot === 'object') ? raw.level2Snapshot : null;
    const level1Context = sanitizeLevel1Context(raw.level1Context);
    const procTitle = String(snapIn?.procTitle || raw.titolo || raw.procTitle || 'Procedure').trim().slice(0, 200) || 'Procedure';
    const rawReg = String(snapIn?.regimeType || raw.regimeType || '').trim().toUpperCase();
    const regimeType = ['SCIA', 'AUTORIZZAZIONE', 'COMUNICAZIONE'].includes(rawReg) ? rawReg : 'SCIA';
    const plan = ['free', 'base', 'pro'].includes(raw.plan) ? raw.plan : 'free';
    const userName = String(raw.name || existingUser?.displayName || decoded.displayName || decoded.email || 'Client').trim().slice(0, 140) || 'Client';
    const userEmail = String(decoded.email || existingUser?.email || raw.contact || '').trim().slice(0, 254);
    const userDetails = sanitizeUserDetailsSnapshot({
      uid: decoded.sub,
      displayName: userName,
      email: userEmail,
      plan
    });
    const toIsoSafe = (val, fb = '') => {
      if (!val) return fb;
      if (typeof val === 'string') return val.trim().slice(0, 40) || fb;
      if (typeof val.seconds === 'number') return new Date(val.seconds * 1000).toISOString();
      if (typeof val === 'number') return new Date(val).toISOString();
      return fb;
    };
    const requestedAt = toIsoSafe(snapIn?.requestedAt || raw.createdAt, nowIso);

    const uploadedDocuments = sanitizeUploadedDocuments([
      ...(Array.isArray(snapIn?.uploadedDocuments) ? snapIn.uploadedDocuments : []),
      ...(Array.isArray(existingProc?.uploadedDocuments) ? existingProc.uploadedDocuments : [])
    ]);
    const mergedPrecheck = sanitizeLevel2Precheck(snapIn?.level2Precheck || existingProc?.level2Precheck);

    const cloudQs = reconcileFromCloud
      ? (normalizeQuoteStatusValue(raw.quoteStatus || raw.workflowStatus || snapIn?.quoteStatus || snapIn?.workflowStatus) || 'Quote Requested')
      : 'Quote Requested';
    const cloudWf = reconcileFromCloud ? toCanonicalWorkflowStatus(cloudQs, raw.workflowStatus) : 'REQUESTED';
    const cloudDocStatus = reconcileFromCloud
      ? (cloudQs === 'Call Completed' || cloudQs === 'Quote Declined'
        ? 'closed'
        : ((cloudQs === 'Quote Sent' || cloudQs === 'Quote Accepted')
          ? 'quoted'
          : ((cloudQs === 'Under Review' || cloudQs === 'Revision Requested') ? 'reviewed' : 'submitted')))
      : 'submitted';

    const level2Escalation = sanitizeLevel3Escalation({
      ...(snapIn || {}),
      requested: true,
      isLocked: true,
      lockedAt: toIsoSafe(raw.lockedAt || snapIn?.lockedAt, requestedAt),
      docId,
      ref,
      procId,
      procTitle,
      regimeType,
      userDetails,
      uploadedDocuments,
      ...(mergedPrecheck ? { level2Precheck: mergedPrecheck } : {}),
      escalationNote: snapIn?.escalationNote ?? raw.escalationNote ?? raw.notes ?? '',
      requestedAt,
      quoteStatus: cloudQs,
      workflowStatus: cloudWf,
      quoteVersion: reconcileFromCloud ? Math.max(0, Math.trunc(Number(raw.quoteVersion ?? snapIn?.quoteVersion) || 0)) : 0,
      quoteAmountEur: reconcileFromCloud ? (raw.quoteAmountEur ?? snapIn?.quoteAmountEur ?? null) : null,
      thirdPartyChargesEur: reconcileFromCloud ? (raw.thirdPartyChargesEur ?? snapIn?.thirdPartyChargesEur ?? null) : null,
      adminScopeMessage: reconcileFromCloud ? (raw.adminScopeMessage || snapIn?.adminScopeMessage || '') : '',
      userFeedback: reconcileFromCloud ? (raw.userFeedback || snapIn?.userFeedback || '') : '',
      rejectionReason: reconcileFromCloud ? (raw.rejectionReason || snapIn?.rejectionReason || '') : '',
      rejectedAt: reconcileFromCloud ? toIsoSafe(raw.rejectedAt || snapIn?.rejectedAt, '') : '',
      revisionReason: reconcileFromCloud ? (raw.revisionReason || snapIn?.revisionReason || '') : '',
      revisionRequestedAt: reconcileFromCloud ? toIsoSafe(raw.revisionRequestedAt || snapIn?.revisionRequestedAt, '') : '',
      acceptedAt: reconcileFromCloud ? toIsoSafe(raw.acceptedAt || snapIn?.acceptedAt, '') : '',
      approvedAt: reconcileFromCloud ? toIsoSafe(raw.approvedAt || raw.acceptedAt || snapIn?.approvedAt || snapIn?.acceptedAt, '') : '',
      respondedAt: reconcileFromCloud ? toIsoSafe(raw.respondedAt || snapIn?.respondedAt, '') : '',
      consultantCalledAt: reconcileFromCloud ? toIsoSafe(raw.consultantCalledAt || snapIn?.consultantCalledAt, '') : '',
      callRequested: reconcileFromCloud ? Boolean(raw.callRequested || snapIn?.callRequested) : false,
      quoteFile: reconcileFromCloud ? (raw.quoteFile || snapIn?.quoteFile || null) : null,
      sentAt: reconcileFromCloud ? toIsoSafe(raw.sentAt || snapIn?.sentAt, '') : '',
      quoteUpdatedAt: reconcileFromCloud ? toIsoSafe(raw.quoteUpdatedAt || snapIn?.quoteUpdatedAt, '') : '',
      updatedAt: toIsoSafe(raw.updatedAt || snapIn?.updatedAt, nowIso)
    });

    store.quotes[docId] = {
      docId,
      uid: decoded.sub,
      ref,
      procId,
      titolo: procTitle,
      procTitle,
      regimeType,
      userDetails,
      isLocked: true,
      lockedAt: level2Escalation.lockedAt || requestedAt,
      name: userName,
      contact: String(raw.contact || userEmail || '').trim().slice(0, 160),
      address: String(raw.address || '').trim().slice(0, 200),
      metrics: String(raw.metrics || '').trim().slice(0, 200),
      readiness: String(raw.readiness || 'Standard').trim().slice(0, 140) || 'Standard',
      notes: String(raw.notes || '').trim().slice(0, 2000),
      plan,
      forbice: String(raw.forbice || '-').trim().slice(0, 80) || '-',
      status: cloudDocStatus,
      quoteStatus: level2Escalation.quoteStatus,
      workflowStatus: level2Escalation.workflowStatus,
      quoteVersion: level2Escalation.quoteVersion || 0,
      quoteAmountEur: level2Escalation.quoteAmountEur,
      thirdPartyChargesEur: level2Escalation.thirdPartyChargesEur,
      adminScopeMessage: level2Escalation.adminScopeMessage || '',
      userFeedback: level2Escalation.userFeedback || '',
      rejectionReason: level2Escalation.rejectionReason || '',
      rejectedAt: level2Escalation.rejectedAt || '',
      revisionReason: level2Escalation.revisionReason || '',
      revisionRequestedAt: level2Escalation.revisionRequestedAt || '',
      callRequested: Boolean(level2Escalation.callRequested),
      quoteFile: level2Escalation.quoteFile || null,
      sentAt: level2Escalation.sentAt || '',
      quoteUpdatedAt: level2Escalation.quoteUpdatedAt || '',
      respondedAt: level2Escalation.respondedAt || '',
      acceptedAt: level2Escalation.acceptedAt || '',
      approvedAt: level2Escalation.approvedAt || '',
      consultantCalledAt: level2Escalation.consultantCalledAt || '',
      level1Context,
      level2Snapshot: level2Escalation,
      createdAt: requestedAt,
      updatedAt: level2Escalation.updatedAt || nowIso
    };

    const syncL2Prog = level2Escalation.level2TotalCount > 0 ? {
      completedCount: level2Escalation.level2CompletedCount,
      totalCount: level2Escalation.level2TotalCount,
      completedSteps: level2Escalation.completedSteps,
      remainingSteps: level2Escalation.remainingSteps,
      updatedAt: nowIso
    } : undefined;

    const patchUser = sanitizeUserRecord(
      {
        uid: decoded.sub,
        email: userEmail,
        displayName: userName,
        procedures: {
          [procId]: {
            enrolled: true,
            stage: existingUser?.procedures?.[procId]?.stage || 1,
            uploadedDocuments,
            ...(syncL2Prog ? { level2Progress: syncL2Prog } : {}),
            ...(mergedPrecheck ? { level2Precheck: mergedPrecheck } : {}),
            level3Escalation: level2Escalation
          }
        }
      },
      {
        existing: existingUser,
        forcedUid: decoded.sub,
        forcedEmail: String(decoded.email || ''),
        actor: decoded.sub,
        allowRoleEdit: false,
        allowStatusFlagEdit: false,
        allowAdminPrecheck: false,
        replaceProcedures: false
      }
    );
    store.users[decoded.sub] = patchUser;

    writeStore(store);
    return res.json({ ok: true, quote: store.quotes[docId], user: patchUser });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err?.message || 'Internal error syncing quote.' });
  }
});

async function handleUserQuoteResponse(req, res, forcedAction = '') {
  let decoded;
  try {
    const authHeader = req.headers.authorization || '';
    if (!authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ ok: false, error: 'Missing Firebase authorization token.' });
    }
    decoded = await verifyFirebaseIdToken(authHeader.slice(7).trim());
  } catch (err) {
    return res.status(401).json({ ok: false, error: err?.message || 'Unauthorized quote response.' });
  }
  try {
    const docId = String(req.params.docId || '').replace(/[^a-zA-Z0-9_\-]/g, '_').slice(0, 128);
    const reqProcId = /^#[0-9]{2}$/.test(String(req.body?.procId || '')) ? String(req.body.procId) : '';
    const rawAction = String(forcedAction || req.body?.action || 'approve').trim().toLowerCase();
    const action = (rawAction === 'accept' || rawAction === 'approve')
      ? 'approve'
      : ((rawAction === 'reject' || rawAction === 'decline') ? 'decline' : (rawAction === 'revision' ? 'revision' : 'approve'));
    const feedback = String(req.body?.rejectionReason ?? req.body?.revisionReason ?? req.body?.feedback ?? '').trim().slice(0, 2000);
    const store = readStore();
    const nowIso = new Date().toISOString();

    let quote = store.quotes[docId] || null;
    if (!quote && reqProcId) {
      quote = Object.values(store.quotes || {}).find((q) => q && q.uid === decoded.sub && q.procId === reqProcId && normalizeQuoteStatusValue(q.quoteStatus || q.workflowStatus) === 'Quote Sent')
        || Object.values(store.quotes || {}).find((q) => q && q.uid === decoded.sub && q.procId === reqProcId)
        || null;
    }
    if (quote && quote.uid !== decoded.sub) {
      return res.status(403).json({ ok: false, error: 'Forbidden.' });
    }

    const procId = quote?.procId || reqProcId;
    if (!quote && (!procId || !store.users[decoded.sub]?.procedures?.[procId]?.level3Escalation)) {
      return res.status(404).json({ ok: false, error: 'Quote not found.' });
    }

    const curStatus = normalizeQuoteStatusValue(quote?.quoteStatus || quote?.workflowStatus || store.users[decoded.sub]?.procedures?.[procId]?.level3Escalation?.quoteStatus);
    if (['Quote Accepted', 'Call Completed', 'Quote Declined'].includes(curStatus)) {
      return res.status(409).json({ ok: false, error: 'This quote request thread has already been finalized.' });
    }

    const nextQuoteStatus = action === 'revision'
      ? 'Revision Requested'
      : (action === 'decline' ? 'Quote Declined' : 'Quote Accepted');
    const nextWorkflowStatus = toCanonicalWorkflowStatus(nextQuoteStatus);
    const escPatch = {
      requested: true,
      docId: quote?.docId || docId,
      ref: quote?.ref || '',
      quoteStatus: nextQuoteStatus,
      workflowStatus: nextWorkflowStatus,
      ...(quote?.quoteVersion ? { quoteVersion: quote.quoteVersion } : {}),
      ...(quote?.quoteUpdatedAt ? { quoteUpdatedAt: quote.quoteUpdatedAt } : {}),
      ...(feedback ? { userFeedback: feedback } : {}),
      ...(action === 'decline' ? { rejectionReason: feedback, rejectedAt: nowIso, callRequested: false } : {}),
      ...(action === 'revision' ? { revisionReason: feedback, revisionRequestedAt: nowIso, callRequested: false } : {}),
      ...(action === 'approve' ? { acceptedAt: nowIso, approvedAt: nowIso, callRequested: true } : {}),
      respondedAt: nowIso,
      updatedAt: nowIso
    };

    if (quote) {
      quote.quoteStatus = nextQuoteStatus;
      quote.workflowStatus = nextWorkflowStatus;
      quote.respondedAt = nowIso;
      if (feedback) quote.userFeedback = feedback;
      if (action === 'approve') {
        quote.status = 'quoted';
        quote.acceptedAt = nowIso;
        quote.approvedAt = nowIso;
        quote.callRequested = true;
      } else if (action === 'decline') {
        quote.status = 'closed';
        quote.callRequested = false;
        quote.rejectionReason = feedback;
        quote.rejectedAt = nowIso;
      } else if (action === 'revision') {
        quote.status = 'reviewed';
        quote.callRequested = false;
        quote.revisionReason = feedback;
        quote.revisionRequestedAt = nowIso;
      }
      quote.updatedAt = nowIso;
      if (quote.level2Snapshot) {
        quote.level2Snapshot = mergeLevel3Escalation(quote.level2Snapshot, escPatch);
      }
      store.quotes[quote.docId] = quote;
    }

    let updatedUser = store.users[decoded.sub] || null;
    if (updatedUser && procId) {
      const existingUser = updatedUser;
      const existingEsc = existingUser.procedures?.[procId]?.level3Escalation || null;
      const targetDocId = quote?.docId || docId;
      const matchesUserLatest = !existingEsc || !existingEsc.docId || existingEsc.docId === targetDocId;
      if (matchesUserLatest) {
        updatedUser = sanitizeUserRecord(
          {
            procedures: {
              [procId]: {
                enrolled: true,
                stage: existingUser.procedures?.[procId]?.stage || 1,
                level3Escalation: mergeLevel3Escalation(existingEsc || quote?.level2Snapshot || { requested: true }, {
                  ...escPatch,
                  docId: targetDocId
                })
              }
            }
          },
          {
            existing: existingUser,
            forcedUid: decoded.sub,
            forcedEmail: String(decoded.email || existingUser.email || ''),
            actor: decoded.sub,
            allowRoleEdit: false,
            allowStatusFlagEdit: false,
            replaceProcedures: false
          }
        );
        store.users[decoded.sub] = updatedUser;
      }
    }

    writeStore(store);
    return res.json({ ok: true, quote, user: updatedUser });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err?.message || 'Internal error updating quote response.' });
  }
}

app.post('/api/user/quotes/:docId/accept', (req, res) => handleUserQuoteResponse(req, res, 'approve'));
app.post('/api/user/quotes/:docId/respond', (req, res) => handleUserQuoteResponse(req, res, ''));

app.post('/api/user/reset-all', async (req, res) => {
  const authHeader = req.headers.authorization || '';
  const idToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  let decoded;
  try {
    decoded = await verifyFirebaseIdToken(idToken);
  } catch (err) {
    return res.status(401).json({ ok: false, error: err?.message || 'Unauthorized' });
  }
  try {
    const store = readStore();
    let deletedQuotes = 0;
    const removedFileIds = new Set();
    Object.keys(store.quotes || {}).forEach((docId) => {
      const q = store.quotes[docId];
      if (q && q.uid === decoded.sub) {
        if (q.quoteFile?.fileId) removedFileIds.add(q.quoteFile.fileId);
        delete store.quotes[docId];
        deletedQuotes++;
      }
    });
    Object.keys(store.quoteFiles || {}).forEach((fid) => {
      const meta = store.quoteFiles[fid];
      if (removedFileIds.has(fid) || meta?.uid === decoded.sub) {
        delete store.quoteFiles[fid];
      }
    });
    const safeUid = String(decoded.sub || '').replace(/[^a-zA-Z0-9_\-]/g, '_').slice(0, 128);
    if (safeUid) {
      const userDir = path.resolve(QUOTES_STORAGE_DIR, safeUid);
      const baseResolved = path.resolve(QUOTES_STORAGE_DIR);
      if (userDir.startsWith(baseResolved + path.sep) && fs.existsSync(userDir)) {
        fs.rmSync(userDir, { recursive: true, force: true });
      }
    }
    if (store.users && store.users[decoded.sub]) {
      delete store.users[decoded.sub];
    }
    writeStore(store);
    return res.json({ ok: true, deletedQuotes });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err?.message || 'Failed to reset user data.' });
  }
});

app.get('/api/public/tariffs', (req, res) => {
  const store = readStore();
  return res.json({ ok: true, overrides: store.tariffs || {} });
});

app.get('/api/admin/users', requireAdminSession, (req, res) => {
  const store = readStore();
  if (ensureAdminOperatorRecord(store, req.adminSession?.operator || 'Andrea')) {
    writeStore(store);
  }
  const rows = Object.values(store.users || {})
    .map((u) => {
      const procedures = buildAll54Procedures(u.procedures || {}, {
        downloadedTemplates: u.downloadedTemplates || [],
        activatedLevels: u.activatedLevels || []
      });
      const enrolledEntries = Object.entries(procedures).filter(([, v]) => v.enrolled);
      const completedCount = enrolledEntries.filter(([, v]) => v.stage >= 5 || v.statusFlag === 'Completed').length;
      const hasBlocked = enrolledEntries.some(([, v]) => v.blocked || v.statusFlag === 'Blocked');
      const derivedFlag = hasBlocked
        ? 'Blocked'
        : (enrolledEntries.length > 0 && completedCount === enrolledEntries.length ? 'Completed' : 'Active');
      const statusFlag = ['Active', 'Blocked', 'Completed'].includes(u.statusFlag) ? u.statusFlag : derivedFlag;
      const fallbackPhase = enrolledEntries.length ? getPhaseFromProcId(enrolledEntries[0][0]) : 1;
      const currentPhase = Math.max(1, Math.min(6, Math.trunc(Number(u.currentPhase) || fallbackPhase)));
      return {
        ...u,
        procedures,
        completedCount,
        currentPhase,
        statusFlag
      };
    })
    .sort((a, b) => {
      const tA = new Date(a.lastUpdated || 0).getTime() || 0;
      const tB = new Date(b.lastUpdated || 0).getTime() || 0;
      return tB - tA;
    });
  return res.json({ ok: true, users: rows });
});

app.post('/api/admin/users', requireAdminSession, (req, res) => {
  const rawUid = String(req.body?.uid || `manual_client_${Date.now()}`).trim().replace(/[^a-zA-Z0-9_\-]/g, '_').slice(0, 128);
  if (!rawUid) {
    return res.status(400).json({ ok: false, error: 'Invalid user ID.' });
  }
  const store = readStore();
  const existing = store.users[rawUid] || null;
  const saved = sanitizeUserRecord(req.body || {}, {
    existing,
    forcedUid: rawUid,
    actor: req.adminSession.operator || 'Andrea',
    allowRoleEdit: true,
    allowStatusFlagEdit: true,
    allowAdminPrecheck: true,
    replaceProcedures: Boolean(existing)
  });
  store.users[rawUid] = saved;
  writeStore(store);
  return res.json({ ok: true, user: saved });
});

app.put('/api/admin/users/:uid', requireAdminSession, (req, res) => {
  const rawUid = String(req.params.uid || '').trim().replace(/[^a-zA-Z0-9_\-]/g, '_').slice(0, 128);
  if (!rawUid) {
    return res.status(400).json({ ok: false, error: 'Invalid user ID.' });
  }
  const store = readStore();
  const existing = store.users[rawUid] || null;
  const saved = sanitizeUserRecord(req.body || {}, {
    existing,
    forcedUid: rawUid,
    actor: req.adminSession.operator || 'Andrea',
    allowRoleEdit: true,
    allowStatusFlagEdit: true,
    allowAdminPrecheck: true,
    replaceProcedures: true,
    replaceActivatedLevels: Array.isArray(req.body?.activatedLevels)
  });
  store.users[rawUid] = saved;
  writeStore(store);
  return res.json({ ok: true, user: saved });
});

app.get('/api/admin/quotes', requireAdminSession, (req, res) => {
  const store = readStore();
  if (backfillMissingQuotesFromUsers(store)) {
    writeStore(store);
  }
  const rows = Object.values(store.quotes || {}).sort((a, b) => {
    const tA = new Date(a.createdAt || 0).getTime() || 0;
    const tB = new Date(b.createdAt || 0).getTime() || 0;
    return tB - tA;
  });
  return res.json({ ok: true, quotes: rows });
});

app.post('/api/admin/users/sync-batch', requireAdminSession, (req, res) => {
  const incoming = Array.isArray(req.body?.users) ? req.body.users.slice(0, 100) : [];
  const store = readStore();
  let count = 0;
  incoming.forEach((raw) => {
    const uid = String(raw?.uid || raw?.docId || '').trim().replace(/[^a-zA-Z0-9_\-]/g, '_').slice(0, 128);
    if (!uid) return;
    const existing = store.users[uid] || null;
    const saved = sanitizeUserRecord(raw, {
      existing,
      forcedUid: uid,
      actor: req.adminSession?.operator || 'admin',
      allowRoleEdit: true,
      allowStatusFlagEdit: true,
      allowAdminPrecheck: true,
      replaceProcedures: false
    });
    store.users[uid] = saved;
    count++;
  });
  backfillMissingQuotesFromUsers(store);
  if (count > 0) writeStore(store);
  return res.json({ ok: true, count });
});

app.post('/api/admin/quotes/sync-batch', requireAdminSession, (req, res) => {
  const incoming = Array.isArray(req.body?.quotes) ? req.body.quotes.slice(0, 200) : [];
  const store = readStore();
  const toIsoVal = (v, fb = '') => {
    if (!v) return fb;
    if (typeof v === 'string') return v.trim().slice(0, 40) || fb;
    if (typeof v.seconds === 'number') return new Date(v.seconds * 1000).toISOString();
    if (typeof v === 'number') return new Date(v).toISOString();
    return fb;
  };
  let count = 0;
  incoming.forEach((raw) => {
    if (!raw || typeof raw !== 'object') return;
    const docId = String(raw.docId || raw.id || '').trim().replace(/[^a-zA-Z0-9_\-]/g, '_').slice(0, 128);
    const uid = String(raw.uid || raw.level2Snapshot?.userDetails?.uid || '').trim().replace(/[^a-zA-Z0-9_\-]/g, '_').slice(0, 128);
    const procId = /^#[0-9]{2}$/.test(String(raw.procId || raw.level2Snapshot?.procId || '')) ? String(raw.procId || raw.level2Snapshot?.procId) : '#01';
    if (!docId || !uid) return;
    const existingQ = store.quotes[docId] || null;
    const nowIso = new Date().toISOString();
    const rawCreated = toIsoVal(raw.createdAt || raw.level2Snapshot?.requestedAt, nowIso);
    const rawUpdated = toIsoVal(raw.updatedAt || raw.level2Snapshot?.updatedAt, rawCreated);
    const rawQs = normalizeQuoteStatusValue(raw.quoteStatus || raw.workflowStatus || raw.level2Snapshot?.quoteStatus || '') || 'Quote Requested';
    const rawVer = Math.max(0, Math.min(999, Math.trunc(Number(raw.quoteVersion ?? raw.level2Snapshot?.quoteVersion) || 0)));

    if (!existingQ) {
      const ref = /^PREV-[0-9]{6}$/.test(String(raw.ref || '')) ? raw.ref : `PREV-${Math.floor(100000 + Math.random() * 900000)}`;
      const procTitle = String(raw.titolo || raw.procTitle || raw.level2Snapshot?.procTitle || procId).trim().slice(0, 200) || procId;
      const rawReg = String(raw.regimeType || raw.level2Snapshot?.regimeType || 'SCIA').trim().toUpperCase();
      const regimeType = ['SCIA', 'AUTORIZZAZIONE', 'COMUNICAZIONE'].includes(rawReg) ? rawReg : 'SCIA';
      const snap = sanitizeLevel3Escalation({
        ...(raw.level2Snapshot || {}),
        requested: true,
        isLocked: Boolean(raw.isLocked ?? true),
        lockedAt: toIsoVal(raw.lockedAt || raw.level2Snapshot?.lockedAt, rawCreated),
        docId,
        ref,
        procId,
        procTitle,
        regimeType,
        quoteStatus: rawQs,
        workflowStatus: toCanonicalWorkflowStatus(rawQs, raw.workflowStatus),
        quoteVersion: rawVer,
        quoteAmountEur: raw.quoteAmountEur ?? raw.level2Snapshot?.quoteAmountEur ?? null,
        thirdPartyChargesEur: raw.thirdPartyChargesEur ?? raw.level2Snapshot?.thirdPartyChargesEur ?? null,
        adminScopeMessage: raw.adminScopeMessage ?? raw.level2Snapshot?.adminScopeMessage ?? '',
        userFeedback: raw.userFeedback ?? raw.level2Snapshot?.userFeedback ?? '',
        rejectionReason: raw.rejectionReason ?? raw.level2Snapshot?.rejectionReason ?? '',
        rejectedAt: toIsoVal(raw.rejectedAt || raw.level2Snapshot?.rejectedAt, ''),
        revisionReason: raw.revisionReason ?? raw.level2Snapshot?.revisionReason ?? '',
        revisionRequestedAt: toIsoVal(raw.revisionRequestedAt || raw.level2Snapshot?.revisionRequestedAt, ''),
        callRequested: Boolean(raw.callRequested || raw.level2Snapshot?.callRequested),
        quoteFile: raw.quoteFile || raw.level2Snapshot?.quoteFile || null,
        requestedAt: toIsoVal(raw.level2Snapshot?.requestedAt, rawCreated),
        sentAt: toIsoVal(raw.sentAt || raw.level2Snapshot?.sentAt, ''),
        quoteUpdatedAt: toIsoVal(raw.quoteUpdatedAt || raw.level2Snapshot?.quoteUpdatedAt, ''),
        respondedAt: toIsoVal(raw.respondedAt || raw.level2Snapshot?.respondedAt, ''),
        acceptedAt: toIsoVal(raw.acceptedAt || raw.approvedAt || raw.level2Snapshot?.acceptedAt, ''),
        approvedAt: toIsoVal(raw.approvedAt || raw.acceptedAt || raw.level2Snapshot?.approvedAt, ''),
        consultantCalledAt: toIsoVal(raw.consultantCalledAt || raw.level2Snapshot?.consultantCalledAt, ''),
        updatedAt: rawUpdated
      });
      const mappedDocStatus = (rawQs === 'Call Completed' || rawQs === 'Quote Declined')
        ? 'closed'
        : ((rawQs === 'Quote Sent' || rawQs === 'Quote Accepted')
          ? 'quoted'
          : ((rawQs === 'Under Review' || rawQs === 'Revision Requested') ? 'reviewed' : 'submitted'));
      store.quotes[docId] = {
        docId,
        uid,
        ref,
        procId,
        titolo: procTitle,
        procTitle,
        regimeType,
        userDetails: snap?.userDetails || {
          uid,
          displayName: String(raw.name || 'Client').slice(0, 120),
          email: String(raw.contact || '').slice(0, 254),
          plan: ['free', 'base', 'pro'].includes(raw.plan) ? raw.plan : 'free'
        },
        isLocked: Boolean(raw.isLocked ?? true),
        lockedAt: snap?.lockedAt || rawCreated,
        name: String(raw.name || snap?.userDetails?.displayName || 'Client').slice(0, 140),
        contact: String(raw.contact || snap?.userDetails?.email || uid).slice(0, 160),
        address: String(raw.address || 'Milano').slice(0, 200),
        metrics: String(raw.metrics || '').slice(0, 200),
        readiness: String(raw.readiness || 'Standard').slice(0, 140) || 'Standard',
        notes: String(raw.notes || snap?.escalationNote || 'Custom quote request').slice(0, 2000),
        plan: ['free', 'base', 'pro'].includes(raw.plan) ? raw.plan : 'free',
        forbice: String(raw.forbice || '-').slice(0, 80) || '-',
        status: mappedDocStatus,
        quoteStatus: snap.quoteStatus,
        workflowStatus: snap.workflowStatus,
        quoteVersion: snap.quoteVersion || 0,
        quoteAmountEur: snap.quoteAmountEur,
        thirdPartyChargesEur: snap.thirdPartyChargesEur,
        adminScopeMessage: snap.adminScopeMessage || '',
        userFeedback: snap.userFeedback || '',
        rejectionReason: snap.rejectionReason || '',
        rejectedAt: snap.rejectedAt || '',
        revisionReason: snap.revisionReason || '',
        revisionRequestedAt: snap.revisionRequestedAt || '',
        callRequested: Boolean(snap.callRequested),
        quoteFile: snap.quoteFile || null,
        sentAt: snap.sentAt || '',
        quoteUpdatedAt: snap.quoteUpdatedAt || '',
        respondedAt: snap.respondedAt || '',
        acceptedAt: snap.acceptedAt || '',
        approvedAt: snap.approvedAt || '',
        consultantCalledAt: snap.consultantCalledAt || '',
        level1Context: sanitizeLevel1Context(raw.level1Context),
        level2Snapshot: snap,
        createdAt: rawCreated,
        updatedAt: rawUpdated
      };
      count++;
    } else {
      const exQs = normalizeQuoteStatusValue(existingQ.quoteStatus || existingQ.workflowStatus || '') || 'Quote Requested';
      const exVer = Math.max(0, Math.trunc(Number(existingQ.quoteVersion) || 0));
      const exRank = getQuoteStatusRank(exQs);
      const rawRank = getQuoteStatusRank(rawQs);
      const rawIsNewer = (rawVer > exVer) || (rawVer === exVer && ((rawRank > exRank) || (Date.parse(rawUpdated) > (Date.parse(existingQ.updatedAt || '') || 0))));
      if (rawIsNewer && existingQ.level2Snapshot) {
        const mergedSnap = mergeLevel3Escalation(existingQ.level2Snapshot, {
          ...(raw.level2Snapshot || {}),
          docId,
          ref: existingQ.ref,
          procId: existingQ.procId,
          quoteStatus: rawQs,
          workflowStatus: toCanonicalWorkflowStatus(rawQs, raw.workflowStatus),
          quoteVersion: rawVer,
          quoteAmountEur: raw.quoteAmountEur ?? raw.level2Snapshot?.quoteAmountEur ?? existingQ.quoteAmountEur,
          thirdPartyChargesEur: raw.thirdPartyChargesEur ?? raw.level2Snapshot?.thirdPartyChargesEur ?? existingQ.thirdPartyChargesEur,
          adminScopeMessage: raw.adminScopeMessage ?? raw.level2Snapshot?.adminScopeMessage ?? existingQ.adminScopeMessage,
          userFeedback: raw.userFeedback || raw.level2Snapshot?.userFeedback || existingQ.userFeedback,
          rejectionReason: raw.rejectionReason || raw.level2Snapshot?.rejectionReason || existingQ.rejectionReason,
          rejectedAt: toIsoVal(raw.rejectedAt || raw.level2Snapshot?.rejectedAt, existingQ.rejectedAt),
          revisionReason: raw.revisionReason || raw.level2Snapshot?.revisionReason || existingQ.revisionReason,
          revisionRequestedAt: toIsoVal(raw.revisionRequestedAt || raw.level2Snapshot?.revisionRequestedAt, existingQ.revisionRequestedAt),
          acceptedAt: toIsoVal(raw.acceptedAt || raw.approvedAt || raw.level2Snapshot?.acceptedAt, existingQ.acceptedAt),
          approvedAt: toIsoVal(raw.approvedAt || raw.acceptedAt || raw.level2Snapshot?.approvedAt, existingQ.approvedAt),
          respondedAt: toIsoVal(raw.respondedAt || raw.level2Snapshot?.respondedAt, existingQ.respondedAt),
          sentAt: toIsoVal(raw.sentAt || raw.level2Snapshot?.sentAt, existingQ.sentAt),
          quoteUpdatedAt: toIsoVal(raw.quoteUpdatedAt || raw.level2Snapshot?.quoteUpdatedAt, existingQ.quoteUpdatedAt),
          consultantCalledAt: toIsoVal(raw.consultantCalledAt || raw.level2Snapshot?.consultantCalledAt, existingQ.consultantCalledAt),
          callRequested: Boolean(raw.callRequested || raw.level2Snapshot?.callRequested),
          quoteFile: raw.quoteFile || raw.level2Snapshot?.quoteFile || existingQ.quoteFile
        });
        existingQ.level2Snapshot = mergedSnap;
        existingQ.quoteStatus = mergedSnap.quoteStatus;
        existingQ.workflowStatus = mergedSnap.workflowStatus;
        existingQ.quoteVersion = mergedSnap.quoteVersion;
        existingQ.quoteAmountEur = mergedSnap.quoteAmountEur;
        existingQ.thirdPartyChargesEur = mergedSnap.thirdPartyChargesEur;
        existingQ.adminScopeMessage = mergedSnap.adminScopeMessage;
        existingQ.userFeedback = mergedSnap.userFeedback;
        existingQ.rejectionReason = mergedSnap.rejectionReason;
        existingQ.rejectedAt = mergedSnap.rejectedAt;
        existingQ.revisionReason = mergedSnap.revisionReason;
        existingQ.revisionRequestedAt = mergedSnap.revisionRequestedAt;
        existingQ.acceptedAt = mergedSnap.acceptedAt;
        existingQ.approvedAt = mergedSnap.approvedAt;
        existingQ.respondedAt = mergedSnap.respondedAt;
        existingQ.sentAt = mergedSnap.sentAt;
        existingQ.quoteUpdatedAt = mergedSnap.quoteUpdatedAt;
        existingQ.consultantCalledAt = mergedSnap.consultantCalledAt;
        existingQ.callRequested = mergedSnap.callRequested;
        existingQ.quoteFile = mergedSnap.quoteFile;
        existingQ.status = (mergedSnap.quoteStatus === 'Call Completed' || mergedSnap.quoteStatus === 'Quote Declined')
          ? 'closed'
          : ((mergedSnap.quoteStatus === 'Quote Sent' || mergedSnap.quoteStatus === 'Quote Accepted')
            ? 'quoted'
            : ((mergedSnap.quoteStatus === 'Under Review' || mergedSnap.quoteStatus === 'Revision Requested') ? 'reviewed' : 'submitted'));
        existingQ.updatedAt = rawUpdated;
        count++;
      }
    }

    const qSaved = store.quotes[docId];
    if (qSaved && !store.users[uid]) {
      store.users[uid] = sanitizeUserRecord(
        {
          uid,
          email: qSaved.userDetails?.email || qSaved.contact || '',
          displayName: qSaved.userDetails?.displayName || qSaved.name || 'Client',
          procedures: {
            [procId]: {
              enrolled: true,
              stage: 1,
              level3Escalation: qSaved.level2Snapshot
            }
          }
        },
        {
          forcedUid: uid,
          actor: req.adminSession?.operator || 'admin',
          allowRoleEdit: false,
          allowStatusFlagEdit: false,
          replaceProcedures: false
        }
      );
    }
  });
  if (count > 0) writeStore(store);
  return res.json({ ok: true, count });
});

app.put('/api/admin/quotes/:docId', requireAdminSession, (req, res) => {
  const docId = String(req.params.docId || '').replace(/[^a-zA-Z0-9_\-]/g, '_').slice(0, 128);
  const store = readStore();
  const q = store.quotes[docId];
  if (!q) {
    return res.status(404).json({ ok: false, error: 'Quote not found.' });
  }
  const nowIso = new Date().toISOString();
  const curStatus = normalizeQuoteStatusValue(q.quoteStatus || q.workflowStatus || '', 'Quote Requested');
  const explicitQs = normalizeQuoteStatusValue(req.body?.quoteStatus || req.body?.workflowStatus || '', '');
  const markCallCompleted = Boolean(req.body?.markCallCompleted || explicitQs === 'Call Completed');

  if (['Quote Accepted', 'Call Completed', 'Quote Declined'].includes(curStatus) && !markCallCompleted) {
    return res.status(409).json({
      ok: false,
      code: 'QUOTE_LOCKED',
      error: 'Accepted or closed quotes are locked against editing.'
    });
  }

  if (markCallCompleted) {
    q.status = 'closed';
    q.quoteStatus = 'Call Completed';
    q.workflowStatus = 'CALL_COMPLETED';
    q.callRequested = true;
    if (!q.consultantCalledAt) q.consultantCalledAt = nowIso;
    if (!q.acceptedAt) q.acceptedAt = nowIso;
    if (!q.approvedAt) q.approvedAt = q.acceptedAt;
  } else if (explicitQs) {
    q.quoteStatus = explicitQs;
    q.workflowStatus = toCanonicalWorkflowStatus(explicitQs);
    if (explicitQs === 'Quote Declined') {
      q.status = 'closed';
      q.callRequested = false;
      if (!q.rejectedAt) q.rejectedAt = nowIso;
      if (!q.respondedAt) q.respondedAt = nowIso;
      if (req.body?.rejectionReason !== undefined) {
        q.rejectionReason = String(req.body.rejectionReason || '').trim().slice(0, 2000);
        if (q.rejectionReason && !q.userFeedback) q.userFeedback = q.rejectionReason;
      }
    } else if (explicitQs === 'Quote Accepted') {
      q.status = 'closed';
      q.callRequested = true;
      if (!q.acceptedAt) q.acceptedAt = nowIso;
      if (!q.approvedAt) q.approvedAt = q.acceptedAt;
      if (!q.respondedAt) q.respondedAt = nowIso;
    } else if (explicitQs === 'Quote Sent') {
      q.status = 'quoted';
      q.quoteVersion = Math.max(1, Math.trunc(Number(q.quoteVersion) || 0));
      if (!q.sentAt) q.sentAt = nowIso;
      if (!q.quoteUpdatedAt) q.quoteUpdatedAt = nowIso;
    } else if (explicitQs === 'Under Review') {
      q.status = 'reviewed';
    } else if (explicitQs === 'Revision Requested') {
      q.status = 'reviewed';
      q.callRequested = false;
      if (!q.revisionRequestedAt) q.revisionRequestedAt = nowIso;
      if (!q.respondedAt) q.respondedAt = nowIso;
      if (req.body?.revisionReason !== undefined) {
        q.revisionReason = String(req.body.revisionReason || '').trim().slice(0, 2000);
        if (q.revisionReason) q.userFeedback = q.revisionReason;
      }
    } else {
      q.status = ['submitted', 'reviewed', 'quoted', 'closed'].includes(req.body?.status) ? req.body.status : (q.status || 'submitted');
    }
  } else {
    const safeStatus = ['submitted', 'reviewed', 'quoted', 'closed'].includes(req.body?.status)
      ? req.body.status
      : (q.status || 'reviewed');
    q.status = safeStatus;
    if (safeStatus === 'reviewed' && (!q.quoteStatus || q.quoteStatus === 'Quote Requested')) {
      q.quoteStatus = 'Under Review';
    } else if (safeStatus === 'quoted' && !['Quote Accepted', 'Call Completed', 'Quote Declined'].includes(q.quoteStatus)) {
      q.quoteStatus = 'Quote Sent';
      q.quoteVersion = Math.max(1, Math.trunc(Number(q.quoteVersion) || 0));
      if (!q.sentAt) q.sentAt = nowIso;
      if (!q.quoteUpdatedAt) q.quoteUpdatedAt = nowIso;
    }
    q.workflowStatus = toCanonicalWorkflowStatus(q.quoteStatus, q.workflowStatus);
  }
  q.updatedAt = nowIso;
  const escPatch = {
    requested: true,
    docId: q.docId,
    ref: q.ref,
    quoteStatus: q.quoteStatus || 'Quote Requested',
    workflowStatus: q.workflowStatus || 'REQUESTED',
    quoteVersion: Math.max(0, Math.trunc(Number(q.quoteVersion ?? q.level2Snapshot?.quoteVersion) || 0)),
    callRequested: (q.quoteStatus === 'Quote Declined' || q.quoteStatus === 'Revision Requested') ? false : Boolean(q.callRequested),
    rejectionReason: q.rejectionReason || '',
    revisionReason: q.revisionReason || '',
    userFeedback: q.userFeedback || '',
    sentAt: q.sentAt || '',
    quoteUpdatedAt: q.quoteUpdatedAt || '',
    respondedAt: q.respondedAt || '',
    acceptedAt: q.acceptedAt || '',
    approvedAt: q.approvedAt || q.acceptedAt || '',
    rejectedAt: q.rejectedAt || '',
    revisionRequestedAt: q.revisionRequestedAt || '',
    consultantCalledAt: q.consultantCalledAt || '',
    updatedAt: nowIso
  };
  if (q.level2Snapshot) {
    q.level2Snapshot = mergeLevel3Escalation(q.level2Snapshot, escPatch);
  }
  const userEsc = (q.uid && store.users[q.uid] && q.procId) ? store.users[q.uid].procedures?.[q.procId]?.level3Escalation : null;
  if (userEsc && (!userEsc.docId || userEsc.docId === q.docId)) {
    store.users[q.uid].procedures[q.procId].level3Escalation = mergeLevel3Escalation(userEsc, escPatch);
  }
  writeStore(store);
  return res.json({ ok: true, quote: q, user: q.uid ? (store.users[q.uid] || null) : null });
});

const ALLOWED_QUOTE_EXTS = Object.freeze({
  '.pdf': 'application/pdf',
  '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  '.xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
});

function validateUploadedFileMagic(ext, buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 4) return false;
  if (ext === '.pdf') {
    return buf.subarray(0, 5).toString('ascii') === '%PDF-';
  }
  if (ext === '.docx' || ext === '.xlsx') {
    return buf[0] === 0x50 && buf[1] === 0x4b && (buf[2] === 0x03 || buf[2] === 0x05);
  }
  return false;
}

app.post('/api/admin/quotes/upload', requireAdminSession, (req, res) => {
  const uid = String(req.body?.uid || '').trim().replace(/[^a-zA-Z0-9_\-]/g, '_').slice(0, 128);
  const procId = /^#[0-9]{2}$/.test(String(req.body?.procId || '')) ? String(req.body.procId) : '#01';
  const rawName = path.basename(String(req.body?.fileName || 'custom_quote.pdf').trim()).replace(/[\r\n"\\]/g, '_').slice(0, 160);
  const ext = path.extname(rawName).toLowerCase();
  if (!ALLOWED_QUOTE_EXTS[ext]) {
    return res.status(400).json({ ok: false, error: 'Only .pdf, .docx, or .xlsx files are supported.' });
  }
  let b64 = String(req.body?.contentBase64 || '').trim();
  const dataPrefixMatch = b64.match(/^data:[^;]+;base64,(.*)$/i);
  if (dataPrefixMatch) b64 = dataPrefixMatch[1];
  if (!b64) {
    return res.status(400).json({ ok: false, error: 'Empty file payload.' });
  }
  const buf = Buffer.from(b64, 'base64');
  if (!buf.length || buf.length > MAX_QUOTE_FILE_BYTES) {
    return res.status(400).json({ ok: false, error: 'File must be between 1 byte and 8 MB.' });
  }
  if (!validateUploadedFileMagic(ext, buf)) {
    return res.status(400).json({ ok: false, error: `File contents do not match ${ext} format.` });
  }

  const { dirPath, safeUid, procSlug } = ensureQuotesUserProcDir(uid || 'client', procId);
  const fileId = `qf_${Date.now()}_${crypto.randomBytes(6).toString('hex')}`;
  const diskName = `${fileId}${ext}`;
  const targetPath = path.resolve(dirPath, diskName);
  if (!targetPath.startsWith(dirPath + path.sep)) {
    return res.status(400).json({ ok: false, error: 'Invalid file destination.' });
  }
  fs.writeFileSync(targetPath, buf);

  const safeDisplayFileName = rawName || diskName;
  const storagePath = `quotes/${uid || 'client'}/${procId}/${safeDisplayFileName}`;
  const diskRelPath = path.posix.join(safeUid, procSlug, diskName);
  const uploadedAt = new Date().toISOString();
  const fileMeta = {
    fileId,
    diskName,
    diskRelPath,
    storagePath,
    uid,
    procId,
    fileName: safeDisplayFileName,
    mimeType: ALLOWED_QUOTE_EXTS[ext],
    sizeBytes: buf.length,
    uploadedAt,
    uploadedBy: String(req.adminSession?.operator || 'Andrea').slice(0, 64),
    downloadUrl: `/api/quotes/file/${encodeURIComponent(fileId)}`
  };

  const store = readStore();
  store.quoteFiles[fileId] = fileMeta;
  writeStore(store);

  const { diskName: _omit1, diskRelPath: _omit2, ...publicMeta } = fileMeta;
  return res.json({ ok: true, file: publicMeta });
});

app.post('/api/admin/quotes/proposal', requireAdminSession, (req, res) => {
  const uid = String(req.body?.uid || '').trim().replace(/[^a-zA-Z0-9_\-]/g, '_').slice(0, 128);
  const procId = /^#[0-9]{2}$/.test(String(req.body?.procId || '')) ? String(req.body.procId) : '';
  const rawDocId = String(req.body?.docId || '').replace(/[^a-zA-Z0-9_\-]/g, '_').slice(0, 128);
  if (!uid || !procId) {
    return res.status(400).json({ ok: false, error: 'Valid uid and procId are required.' });
  }
  const hasAmt = req.body?.quoteAmountEur !== null && req.body?.quoteAmountEur !== undefined && req.body?.quoteAmountEur !== '';
  const parsedAmt = hasAmt ? Number(req.body.quoteAmountEur) : null;
  if (hasAmt && (!Number.isFinite(parsedAmt) || parsedAmt < 0)) {
    return res.status(400).json({ ok: false, error: 'Invalid quote amount.' });
  }
  const hasThirdParty = req.body?.thirdPartyChargesEur !== null && req.body?.thirdPartyChargesEur !== undefined && req.body?.thirdPartyChargesEur !== '';
  const parsedThirdParty = hasThirdParty ? Number(req.body.thirdPartyChargesEur) : null;
  if (hasThirdParty && (!Number.isFinite(parsedThirdParty) || parsedThirdParty < 0)) {
    return res.status(400).json({ ok: false, error: 'Invalid third-party charges amount.' });
  }
  const quoteAmountEur = parsedAmt !== null ? Math.round(parsedAmt * 100) / 100 : null;
  const thirdPartyChargesEur = parsedThirdParty !== null ? Math.round(parsedThirdParty * 100) / 100 : null;
  const adminScopeMessage = String(req.body?.adminScopeMessage || '').trim().slice(0, 2000);
  const quoteFile = sanitizeQuoteFileMeta(req.body?.quoteFile);

  const store = readStore();
  const nowIso = new Date().toISOString();
  let quote = (rawDocId && store.quotes[rawDocId]) ? store.quotes[rawDocId] : null;
  if (!quote && !rawDocId) {
    quote = Object.values(store.quotes || {}).find((q) => q && q.uid === uid && q.procId === procId) || null;
  }
  const docId = quote?.docId || rawDocId || `qt_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
  const targetUser = store.users[uid] || null;
  const ref = quote?.ref || targetUser?.procedures?.[procId]?.level3Escalation?.ref || `PREV-${Math.floor(100000 + Math.random() * 900000)}`;

  // Preserve locked snapshot fields verbatim when quote exists
  const existingUserEsc = targetUser?.procedures?.[procId]?.level3Escalation || null;
  const baseEsc = quote?.level2Snapshot || (existingUserEsc && (!existingUserEsc.docId || existingUserEsc.docId === docId) ? existingUserEsc : {});
  const curStatus = normalizeQuoteStatusValue(quote?.quoteStatus || baseEsc?.quoteStatus || '');
  if (curStatus === 'Quote Declined') {
    return res.status(409).json({
      ok: false,
      code: 'QUOTE_REJECTED',
      error: 'This quote request was rejected by the client and closed. Wait for a new request from the client.'
    });
  }
  if (['Quote Accepted', 'Call Completed'].includes(curStatus)) {
    return res.status(409).json({
      ok: false,
      code: 'QUOTE_ACCEPTED_LOCKED',
      error: 'This quote has already been accepted by the client and is locked against modifications.'
    });
  }
  const nextQuoteStatus = 'Quote Sent';
  const nextWorkflowStatus = toCanonicalWorkflowStatus(nextQuoteStatus);
  const prevVersion = Math.max(0, Math.min(998, Math.trunc(Number(quote?.quoteVersion ?? baseEsc?.quoteVersion) || 0)));
  const nextVersion = prevVersion > 0 ? prevVersion + 1 : 1;
  const hasThirdPartyField = Object.prototype.hasOwnProperty.call(req.body || {}, 'thirdPartyChargesEur');
  const nextThirdParty = hasThirdPartyField
    ? thirdPartyChargesEur
    : (quote?.thirdPartyChargesEur ?? baseEsc?.thirdPartyChargesEur ?? null);
  const hasScopeField = Object.prototype.hasOwnProperty.call(req.body || {}, 'adminScopeMessage');
  const nextScope = hasScopeField
    ? adminScopeMessage
    : (quote?.adminScopeMessage || baseEsc?.adminScopeMessage || '');
  const mergedEsc = mergeLevel3Escalation(
    {
      ...baseEsc,
      requested: true,
      docId,
      ref,
      procId,
      procTitle: quote?.procTitle || quote?.titolo || baseEsc?.procTitle || '',
      regimeType: quote?.regimeType || baseEsc?.regimeType || '',
      userDetails: quote?.userDetails || baseEsc?.userDetails || null
    },
    {
      requested: true,
      docId,
      ref,
      procId,
      quoteStatus: nextQuoteStatus,
      workflowStatus: nextWorkflowStatus,
      quoteVersion: nextVersion,
      quoteAmountEur: quoteAmountEur !== null ? quoteAmountEur : (quote?.quoteAmountEur ?? baseEsc?.quoteAmountEur ?? null),
      thirdPartyChargesEur: nextThirdParty,
      adminScopeMessage: nextScope,
      quoteFile: quoteFile || quote?.quoteFile || baseEsc?.quoteFile || null,
      sentAt: nowIso,
      quoteUpdatedAt: nowIso,
      updatedAt: nowIso
    }
  );

  store.quotes[docId] = {
    ...(quote || {}),
    docId,
    uid,
    ref,
    procId,
    titolo: quote?.titolo || quote?.procTitle || String(req.body?.titolo || procId).slice(0, 200),
    procTitle: quote?.procTitle || quote?.titolo || String(req.body?.titolo || procId).slice(0, 200),
    regimeType: quote?.regimeType || mergedEsc?.regimeType || 'SCIA',
    userDetails: quote?.userDetails || mergedEsc?.userDetails || {
      uid,
      displayName: targetUser?.displayName || quote?.name || 'Client',
      email: targetUser?.email || quote?.contact || '',
      plan: quote?.plan || 'free'
    },
    isLocked: Boolean(quote?.isLocked ?? true),
    lockedAt: quote?.lockedAt || quote?.createdAt || nowIso,
    name: quote?.name || targetUser?.displayName || 'Client',
    contact: quote?.contact || targetUser?.email || '',
    address: quote?.address || 'Milano',
    metrics: quote?.metrics || '',
    readiness: quote?.readiness || 'Level 2 Escalation',
    notes: quote?.notes || mergedEsc?.escalationNote || 'Custom quote proposal',
    plan: quote?.plan || 'free',
    forbice: quote?.forbice || '-',
    status: 'quoted',
    quoteStatus: mergedEsc.quoteStatus,
    workflowStatus: mergedEsc.workflowStatus,
    quoteVersion: mergedEsc.quoteVersion || nextVersion,
    quoteAmountEur: mergedEsc.quoteAmountEur,
    thirdPartyChargesEur: mergedEsc.thirdPartyChargesEur,
    adminScopeMessage: mergedEsc.adminScopeMessage,
    userFeedback: mergedEsc.userFeedback || quote?.userFeedback || '',
    rejectionReason: mergedEsc.rejectionReason || quote?.rejectionReason || '',
    rejectedAt: mergedEsc.rejectedAt || quote?.rejectedAt || '',
    revisionReason: mergedEsc.revisionReason || quote?.revisionReason || '',
    revisionRequestedAt: mergedEsc.revisionRequestedAt || quote?.revisionRequestedAt || '',
    callRequested: Boolean(mergedEsc.callRequested),
    quoteFile: mergedEsc.quoteFile,
    sentAt: mergedEsc.sentAt || nowIso,
    quoteUpdatedAt: mergedEsc.quoteUpdatedAt || nowIso,
    respondedAt: mergedEsc.respondedAt || quote?.respondedAt || '',
    acceptedAt: mergedEsc.acceptedAt || quote?.acceptedAt || '',
    approvedAt: mergedEsc.approvedAt || mergedEsc.acceptedAt || quote?.approvedAt || quote?.acceptedAt || '',
    consultantCalledAt: mergedEsc.consultantCalledAt || quote?.consultantCalledAt || '',
    level1Context: quote?.level1Context || null,
    level2Snapshot: mergedEsc,
    createdAt: quote?.createdAt || nowIso,
    updatedAt: nowIso
  };

  let savedUser = targetUser;
  const shouldSyncUserProc = !existingUserEsc || !existingUserEsc.docId || existingUserEsc.docId === docId;
  if (shouldSyncUserProc) {
    savedUser = sanitizeUserRecord(
      {
        uid,
        procedures: {
          [procId]: {
            enrolled: true,
            stage: targetUser?.procedures?.[procId]?.stage || 1,
            level3Escalation: mergedEsc
          }
        }
      },
      {
        existing: targetUser,
        forcedUid: uid,
        actor: req.adminSession?.operator || 'Andrea',
        allowRoleEdit: true,
        allowStatusFlagEdit: true,
        replaceProcedures: false
      }
    );
    store.users[uid] = savedUser;
  }
  writeStore(store);

  return res.json({ ok: true, quote: store.quotes[docId], user: savedUser });
});

app.get('/api/quotes/file/:fileId', async (req, res) => {
  const fileId = String(req.params.fileId || '').replace(/[^a-zA-Z0-9_\-]/g, '').slice(0, 80);
  if (!fileId) {
    return res.status(400).json({ ok: false, error: 'Invalid file ID.' });
  }
  const store = readStore();
  const fileMeta = store.quoteFiles?.[fileId];
  if (!fileMeta || (!fileMeta.diskRelPath && !fileMeta.diskName)) {
    return res.status(404).json({ ok: false, error: 'Quote file not found.' });
  }

  let authorized = false;
  const token = extractAdminToken(req);
  const adminSess = verifyAdminToken(token);
  if (adminSess) {
    authorized = true;
  } else {
    const authHeader = req.headers.authorization || '';
    const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    if (bearer) {
      try {
        const decoded = await verifyFirebaseIdToken(bearer);
        if (decoded.email === BOOTSTRAPPED_ADMIN_EMAIL || !fileMeta.uid || fileMeta.uid === decoded.sub) {
          authorized = true;
        }
      } catch (_) {}
    }
  }
  if (!authorized) {
    return res.status(401).json({ ok: false, error: 'Authorization required to download quote file.' });
  }

  let filePath = '';
  if (fileMeta.diskRelPath) {
    const quotesBase = path.resolve(QUOTES_STORAGE_DIR);
    const candidate = path.resolve(QUOTES_STORAGE_DIR, fileMeta.diskRelPath);
    if (candidate.startsWith(quotesBase + path.sep) && fs.existsSync(candidate)) {
      filePath = candidate;
    }
  }
  if (!filePath && fileMeta.diskName) {
    const legacyBase = path.resolve(QUOTE_FILES_DIR);
    const legacyCandidate = path.resolve(QUOTE_FILES_DIR, path.basename(fileMeta.diskName));
    if (legacyCandidate.startsWith(legacyBase + path.sep) && fs.existsSync(legacyCandidate)) {
      filePath = legacyCandidate;
    }
  }
  if (!filePath) {
    return res.status(404).json({ ok: false, error: 'File unavailable on server.' });
  }

  const safeDownloadName = String(fileMeta.fileName || 'custom_quote.pdf').replace(/[^a-zA-Z0-9._\- ]/g, '_');
  res.setHeader('Content-Type', fileMeta.mimeType || 'application/octet-stream');
  res.setHeader('Content-Disposition', `attachment; filename="${safeDownloadName}"`);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  return res.sendFile(filePath);
});

app.put('/api/admin/tariffs', requireAdminSession, (req, res) => {
  const overrides = req.body?.overrides;
  if (!overrides || typeof overrides !== 'object' || Array.isArray(overrides)) {
    return res.status(400).json({ ok: false, error: 'Invalid overrides object.' });
  }
  const cleanOverrides = {};
  Object.keys(overrides)
    .filter((k) => /^#[0-9]{2}$/.test(k))
    .slice(0, 54)
    .forEach((k) => {
      const ov = overrides[k] || {};
      cleanOverrides[k] = {
        complessita: ov.complessita === 'Complessa' ? 'Complessa' : 'Standard',
        dettaglio_singolo_eur: Math.max(0, Number(ov.dettaglio_singolo_eur) || 0),
        piano_consigliato: String(ov.piano_consigliato || '').slice(0, 80),
        incarico_min_eur: Math.max(0, Number(ov.incarico_min_eur) || 0),
        incarico_max_eur: Math.max(0, Number(ov.incarico_max_eur) || 0),
        incarico_plus: Boolean(ov.incarico_plus),
        attivo: Boolean(ov.attivo),
        ...(ov.nota_tariffaria !== undefined
          ? { nota_tariffaria: String(ov.nota_tariffaria).slice(0, 500) }
          : {})
      };
    });
  const store = readStore();
  store.tariffs = cleanOverrides;
  writeStore(store);
  return res.json({ ok: true, overrides: cleanOverrides });
});

app.post('/api/admin/reset-all', requireAdminSession, (req, res) => {
  try {
    const store = readStore();
    const clearedQuotes = Object.keys(store.quotes || {}).length;
    const clearedUsers = Object.keys(store.users || {}).filter((uid) => !uid.startsWith('admin_')).length;
    store.quotes = {};
    store.quoteFiles = {};
    store.users = {};
    ensureAdminOperatorRecord(store, req.adminSession?.operator || 'Andrea');
    if (fs.existsSync(QUOTES_STORAGE_DIR)) {
      fs.rmSync(QUOTES_STORAGE_DIR, { recursive: true, force: true });
    }
    if (fs.existsSync(QUOTE_FILES_DIR)) {
      fs.rmSync(QUOTE_FILES_DIR, { recursive: true, force: true });
    }
    writeStore(store);
    return res.json({ ok: true, clearedQuotes, clearedUsers });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err?.message || 'Failed to reset backend store.' });
  }
});

app.use('/web', express.static(path.join(__dirname, 'web')));
app.use('/admin', express.static(path.join(__dirname, 'admin')));
app.use('/data', express.static(path.join(__dirname, 'data')));
app.use('/assets', express.static(path.join(__dirname, 'assets')));

app.get('/firebase-applet-config.json', (req, res) => {
  res.sendFile(path.join(__dirname, 'firebase-applet-config.json'));
});

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'web', 'index.html'));
});

app.get('/admin', (req, res) => {
  res.redirect('/admin/admin_prezzi.html');
});

if (!process.env.VERCEL) {
  app.listen(PORT, HOST, () => {
    console.log(`Milano Informa server listening on http://${HOST}:${PORT}`);
  });
}

export default app;
