import { initializeApp, getApps } from 'https://www.gstatic.com/firebasejs/11.6.0/firebase-app.js';
import {
  getAuth,
  GoogleAuthProvider,
  OAuthProvider,
  signInWithPopup,
  signOut,
  onAuthStateChanged
} from 'https://www.gstatic.com/firebasejs/11.6.0/firebase-auth.js';
import {
  getFirestore,
  doc,
  getDoc,
  getDocFromServer,
  getDocs,
  setDoc,
  updateDoc,
  deleteDoc,
  collection,
  query,
  where,
  orderBy,
  limit,
  onSnapshot,
  serverTimestamp
} from 'https://www.gstatic.com/firebasejs/11.6.0/firebase-firestore.js';
import {
  getStorage,
  ref as storageRef,
  uploadBytes,
  getDownloadURL
} from 'https://www.gstatic.com/firebasejs/11.6.0/firebase-storage.js';

export const OperationType = Object.freeze({
  CREATE: 'create',
  UPDATE: 'update',
  DELETE: 'delete',
  LIST: 'list',
  GET: 'get',
  WRITE: 'write'
});

export const BOOTSTRAPPED_ADMIN_EMAIL = 'abhishekchauhanemail@gmail.com';
const ADMIN_API_TOKEN_KEY = 'adminApiToken';

let app = null;
let auth = null;
let db = null;
let storage = null;
let adminApp = null;
let adminAuth = null;
let adminDb = null;
let adminStorage = null;
let firebaseConfig = null;
let initPromise = null;
let adminInitPromise = null;

export function handleFirestoreError(error, operationType, path) {
  const user = auth?.currentUser || null;
  const errInfo = {
    error: error instanceof Error ? error.message : String(error),
    operationType,
    path,
    authInfo: {
      userId: user?.uid || null,
      email: user?.email || null,
      emailVerified: user?.emailVerified ?? null,
      isAnonymous: user?.isAnonymous ?? null,
      tenantId: user?.tenantId || null,
      providerInfo: user?.providerData?.map((p) => ({
        providerId: p.providerId || null,
        email: p.email || null
      })) || []
    }
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

async function testConnection() {
  if (!db) return;
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
  } catch (error) {
    if (error instanceof Error && error.message.includes('the client is offline')) {
      console.error('Please check your Firebase configuration.');
    }
  }
}

export async function initFirebase() {
  if (initPromise) return initPromise;
  initPromise = (async () => {
    try {
      const res = await fetch('/firebase-applet-config.json');
      if (!res.ok) throw new Error('Unable to load firebase-applet-config.json');
      firebaseConfig = await res.json();
      app = initializeApp(firebaseConfig);
      db = getFirestore(app, firebaseConfig.firestoreDatabaseId);
      auth = getAuth(app);
      try { storage = getStorage(app); } catch (_) { storage = null; }
      void testConnection();
      return { app, auth, db, storage, firebaseConfig };
    } catch (err) {
      initPromise = null;
      throw err;
    }
  })();
  return initPromise;
}

export async function initAdminPanelFirebase() {
  if (adminInitPromise) return adminInitPromise;
  adminInitPromise = (async () => {
    try {
      await initFirebase();
      const existing = getApps().find((a) => a.name === 'adminPanel');
      adminApp = existing || initializeApp(firebaseConfig, 'adminPanel');
      adminDb = getFirestore(adminApp, firebaseConfig.firestoreDatabaseId);
      adminAuth = getAuth(adminApp);
      try { adminStorage = getStorage(adminApp); } catch (_) { adminStorage = null; }
      return { app: adminApp, auth: adminAuth, db: adminDb, storage: adminStorage, firebaseConfig };
    } catch (err) {
      adminInitPromise = null;
      throw err;
    }
  })();
  return adminInitPromise;
}

export function getAuthInstance() {
  return auth;
}

export function getFirebaseProjectInfo() {
  return firebaseConfig;
}

export async function isCurrentUserAdmin(user, targetDb = db) {
  if (!user || !user.emailVerified) return false;
  if (user.email === BOOTSTRAPPED_ADMIN_EMAIL) return true;
  if (!targetDb) return false;
  try {
    const snap = await getDoc(doc(targetDb, 'admins', user.uid));
    return snap.exists();
  } catch (err) {
    return false;
  }
}

async function postTrackingSnapshotToServer(user, snapshot) {
  if (!user || typeof user.getIdToken !== 'function') return { ok: false };
  try {
    const idToken = await user.getIdToken();
    const res = await fetch('/api/tracking/sync', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${idToken}`
      },
      body: JSON.stringify(snapshot || {})
    });
    if (!res.ok) return { ok: false };
    return await res.json();
  } catch (_) {
    return { ok: false };
  }
}

async function postQuoteSnapshotToServer(user, quotePayload) {
  if (!user || typeof user.getIdToken !== 'function') return { ok: false };
  try {
    const idToken = await user.getIdToken();
    const res = await fetch('/api/quotes/sync', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${idToken}`
      },
      body: JSON.stringify(quotePayload || {})
    });
    const data = await res.json().catch(() => ({}));
    return {
      ok: res.ok && Boolean(data.ok),
      httpStatus: res.status,
      ...data
    };
  } catch (_) {
    return { ok: false };
  }
}

export async function syncPrivateProfile(user, explicitProviderId = '') {
  if (!db || !user) return;
  const providerIdRaw = explicitProviderId || user.providerData?.[0]?.providerId || 'google.com';
  const providerId = providerIdRaw === 'apple.com' ? 'apple.com' : 'google.com';
  const path = `users/${user.uid}/private/profile`;
  try {
    await setDoc(doc(db, 'users', user.uid, 'private', 'profile'), {
      uid: String(user.uid).slice(0, 128),
      email: String(user.email || '').slice(0, 254),
      displayName: String(user.displayName || user.email || 'User').slice(0, 120),
      providerId,
      updatedAt: serverTimestamp()
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, path);
  }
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
  const sizeBytes = Math.max(0, Math.min(8 * 1024 * 1024, Math.trunc(Number(raw.sizeBytes) || 0)));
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

function sanitizeUserDetailsSnapshot(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const uid = String(raw.uid || '').replace(/[^a-zA-Z0-9_\-]/g, '_').slice(0, 128);
  const displayName = String(raw.displayName || '').trim().slice(0, 120);
  const email = String(raw.email || '').trim().slice(0, 254);
  const plan = ['free', 'base', 'pro'].includes(raw.plan) ? raw.plan : '';
  if (!uid && !displayName && !email && !plan) return null;
  return { uid, displayName, email, plan: plan || 'free' };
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

const VALID_PRECHECK_STATUSES = [
  'Pending Review',
  'Docs Verified / Approved',
  'Revisions Needed'
];

export function sanitizeLevel2Precheck(raw) {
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

export function sanitizeLevel3Escalation(raw) {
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

export function buildAll54Procedures(existingMap = {}, opts = {}) {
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

function sanitizeDownloadedTemplates(list) {
  if (!Array.isArray(list)) return [];
  const valid = list
    .map((x) => String(x || '').trim())
    .filter((x) => /^#[0-9]{2}$/.test(x));
  return [...new Set(valid)].slice(0, 54);
}

function sanitizeActivatedLevels(list) {
  if (!Array.isArray(list)) return [];
  const valid = list
    .map((x) => String(x || '').trim().slice(0, 32))
    .filter(Boolean);
  return [...new Set(valid)].slice(0, 60);
}

function getPhaseFromProcId(procId) {
  const num = Number.parseInt(String(procId || '').replace('#', ''), 10);
  if (!Number.isFinite(num) || num < 1) return 1;
  return Math.max(1, Math.min(6, Math.ceil(num / 9)));
}

const trackingSyncInFlight = new Map();

export async function ensureUserTrackingSynced(user) {
  if (!db || !user || !user.uid) return { ok: false, error: 'Missing user' };
  const uid = String(user.uid).slice(0, 128);
  if (trackingSyncInFlight.has(uid)) {
    return trackingSyncInFlight.get(uid);
  }
  const path = `users/${uid}`;
  const run = (async () => {
    const email = String(user.email || '').slice(0, 254);
    const displayName = (String(user.displayName || user.email || 'User').trim() || 'User').slice(0, 120);
    const photoURL = String(user.photoURL || '').slice(0, 512);
    const admin = await isCurrentUserAdmin(user);
    let serverSnapshot = {
      uid,
      email,
      displayName,
      photoURL,
      role: admin ? 'admin' : 'client',
      currentPhase: 1,
      completedCount: 0,
      statusFlag: 'Active',
      downloadedTemplates: [],
      activatedLevels: [],
      procedures: buildAll54Procedures({})
    };

    try {
      const ref = doc(db, 'users', uid);
      const snap = await getDoc(ref);

      if (!snap.exists()) {
        await setDoc(ref, {
          ...serverSnapshot,
          createdAt: serverTimestamp(),
          lastUpdated: serverTimestamp(),
          updatedBy: uid
        });
      } else {
        const data = snap.data() || {};
        const patch = {
          email,
          displayName,
          photoURL,
          lastUpdated: serverTimestamp(),
          updatedBy: uid
        };
        if (admin && data.role !== 'admin') {
          patch.role = 'admin';
        }
        await updateDoc(ref, patch);
        const downloadedTemplates = sanitizeDownloadedTemplates(data.downloadedTemplates);
        const activatedLevels = sanitizeActivatedLevels(data.activatedLevels);
        const procedures = buildAll54Procedures(data.procedures, { downloadedTemplates, activatedLevels });
        const enrolledEntries = Object.entries(procedures).filter(([, v]) => v.enrolled);
        const completedCount = enrolledEntries.filter(([, v]) => v.stage >= 5).length;
        serverSnapshot = {
          uid,
          email,
          displayName,
          photoURL,
          role: admin ? 'admin' : (data.role === 'admin' ? 'admin' : 'client'),
          currentPhase: Math.max(1, Math.min(6, Math.trunc(Number(data.currentPhase) || 1))),
          completedCount,
          statusFlag: ['Active', 'Blocked', 'Completed'].includes(data.statusFlag) ? data.statusFlag : 'Active',
          downloadedTemplates,
          activatedLevels,
          procedures
        };
      }
      const srvRes = await postTrackingSnapshotToServer(user, serverSnapshot);
      return { ok: true, user: srvRes?.user || serverSnapshot };
    } catch (err) {
      const srvRes = await postTrackingSnapshotToServer(user, serverSnapshot);
      try {
        handleFirestoreError(err, OperationType.WRITE, path);
      } catch (wrapped) {
        return { ok: false, error: wrapped, user: srvRes?.user || serverSnapshot };
      }
    } finally {
      trackingSyncInFlight.delete(uid);
    }
  })();

  trackingSyncInFlight.set(uid, run);
  return run;
}

export async function recordUserLevelOrTemplateProgress(uid, opts = {}) {
  await initFirebase();
  if (!db || !uid) return { ok: false, error: 'Missing user' };
  const safeUid = String(uid).slice(0, 128);
  const path = `users/${safeUid}`;

  const unlockedProcId = /^#[0-9]{2}$/.test(String(opts.unlockedProcId || '')) ? String(opts.unlockedProcId) : '';
  const downloadedProcId = /^#[0-9]{2}$/.test(String(opts.downloadedProcId || '')) ? String(opts.downloadedProcId) : '';
  const selectedProcId = /^#[0-9]{2}$/.test(String(opts.selectedProcId || '')) ? String(opts.selectedProcId) : '';
  const quoteProcId = /^#[0-9]{2}$/.test(String(opts.quoteProcId || '')) ? String(opts.quoteProcId) : '';
  const activeProcId = /^#[0-9]{2}$/.test(String(opts.activeProcId || '')) ? String(opts.activeProcId) : '';
  const plan = String(opts.plan || '').trim().toLowerCase();

  try {
    const ref = doc(db, 'users', safeUid);
    let snap = await getDoc(ref);
    if (!snap.exists() && auth?.currentUser?.uid === safeUid) {
      await ensureUserTrackingSynced(auth.currentUser);
      snap = await getDoc(ref);
    }
    if (!snap.exists()) return { ok: false, error: 'User profile not found in Firestore' };

    const data = snap.data() || {};
    const downloadedTemplates = sanitizeDownloadedTemplates(data.downloadedTemplates);
    const activatedLevels = sanitizeActivatedLevels(data.activatedLevels);
    const procedures = buildAll54Procedures(data.procedures, { downloadedTemplates, activatedLevels });

    const enrollProcedure = (pid, minStage = 1) => {
      if (!pid || !procedures[pid]) return;
      const cur = procedures[pid];
      cur.enrolled = true;
      cur.stage = Math.max(cur.stage || 1, minStage);
      cur.status = cur.blocked ? 'blocked' : (cur.stage >= 5 ? 'completed' : 'in_progress');
      cur.statusFlag = cur.blocked ? 'Blocked' : (cur.stage >= 5 ? 'Completed' : 'Active');
    };

    if (plan === 'base' || plan === 'pro') {
      const levelKey = `level2_${plan}`;
      if (!activatedLevels.includes(levelKey)) activatedLevels.push(levelKey);
      if (activeProcId) {
        enrollProcedure(activeProcId, 1);
      }
    }
    if (unlockedProcId) {
      const singleKey = `level2_single:${unlockedProcId}`;
      if (!activatedLevels.includes(singleKey)) activatedLevels.push(singleKey);
      enrollProcedure(unlockedProcId, 1);
    }
    if (selectedProcId) {
      enrollProcedure(selectedProcId, 1);
    }
    if (quoteProcId) {
      enrollProcedure(quoteProcId, 1);
    }
    if (downloadedProcId) {
      if (!downloadedTemplates.includes(downloadedProcId)) {
        downloadedTemplates.push(downloadedProcId);
      }
      enrollProcedure(downloadedProcId, 1);
    }
    if (activeProcId && Number(opts.checklistTotalCount) > 0) {
      const done = Number(opts.checklistDoneCount) || 0;
      const total = Number(opts.checklistTotalCount) || 0;
      if (done > 0) {
        enrollProcedure(activeProcId, done >= total ? 2 : 1);
      }
    }
    const cleanL2Progress = sanitizeLevel2Progress(opts.level2Progress);
    const targetL2Pid = activeProcId || downloadedProcId || unlockedProcId || selectedProcId || quoteProcId;
    if (cleanL2Progress && targetL2Pid && procedures[targetL2Pid]) {
      enrollProcedure(targetL2Pid, cleanL2Progress.completedCount >= cleanL2Progress.totalCount && cleanL2Progress.totalCount > 0 ? 2 : 1);
      procedures[targetL2Pid].level2Progress = cleanL2Progress;
    }
    const targetDocPid = activeProcId || selectedProcId || quoteProcId;
    if (opts.uploadedDocName && targetDocPid && procedures[targetDocPid]) {
      enrollProcedure(targetDocPid, 2);
      procedures[targetDocPid].uploadedDocuments = sanitizeUploadedDocuments([
        ...(procedures[targetDocPid].uploadedDocuments || []),
        String(opts.uploadedDocName)
      ]);
    }
    if (Array.isArray(opts.uploadedDocuments) && opts.uploadedDocuments.length && targetDocPid && procedures[targetDocPid]) {
      enrollProcedure(targetDocPid, 2);
      procedures[targetDocPid].uploadedDocuments = sanitizeUploadedDocuments([
        ...(procedures[targetDocPid].uploadedDocuments || []),
        ...opts.uploadedDocuments
      ]);
    }
    const cleanPrecheck = sanitizeLevel2Precheck(opts.level2Precheck);
    if (cleanPrecheck && targetL2Pid && procedures[targetL2Pid]) {
      enrollProcedure(targetL2Pid, 2);
      const exPre = sanitizeLevel2Precheck(procedures[targetL2Pid].level2Precheck);
      procedures[targetL2Pid].level2Precheck = sanitizeLevel2Precheck({
        ...(exPre || {}),
        ...cleanPrecheck,
        submittedDocuments: sanitizeUploadedDocuments([
          ...(exPre?.submittedDocuments || []),
          ...(cleanPrecheck.submittedDocuments || []),
          ...(procedures[targetL2Pid].uploadedDocuments || [])
        ]),
        adminFeedback: exPre?.adminFeedback || '',
        reviewedAt: exPre?.reviewedAt || '',
        reviewedBy: exPre?.reviewedBy || ''
      });
      if (cleanPrecheck.submittedDocuments?.length) {
        procedures[targetL2Pid].uploadedDocuments = sanitizeUploadedDocuments([
          ...(procedures[targetL2Pid].uploadedDocuments || []),
          ...cleanPrecheck.submittedDocuments
        ]);
      }
    }
    if (opts.level3Escalation && (quoteProcId || activeProcId || selectedProcId)) {
      const targetEscPid = quoteProcId || activeProcId || selectedProcId;
      if (procedures[targetEscPid]) {
        enrollProcedure(targetEscPid, 1);
        const existingEsc = procedures[targetEscPid].level3Escalation || {};
        procedures[targetEscPid].level3Escalation = sanitizeLevel3Escalation({
          ...existingEsc,
          ...opts.level3Escalation,
          requested: true
        });
      }
    }

    const enrolledEntries = Object.entries(procedures).filter(([, v]) => v.enrolled);
    const completedCount = enrolledEntries.filter(([, v]) => v.stage >= 5 || v.statusFlag === 'Completed').length;
    const hasBlocked = enrolledEntries.some(([, v]) => v.blocked || v.statusFlag === 'Blocked');
    const statusFlag = hasBlocked
      ? 'Blocked'
      : (enrolledEntries.length > 0 && completedCount === enrolledEntries.length ? 'Completed' : 'Active');

    const focusProcId = downloadedProcId || unlockedProcId || selectedProcId || quoteProcId || activeProcId || (enrolledEntries[0]?.[0] || '');
    let currentPhase = Math.max(1, Math.min(6, Math.trunc(Number(data.currentPhase) || 1)));
    if (focusProcId) {
      currentPhase = getPhaseFromProcId(focusProcId);
    }

    const currentUser = auth?.currentUser;
    const email = String(currentUser?.email || data.email || '').slice(0, 254);
    const displayName = (String(currentUser?.displayName || data.displayName || data.name || email || 'User').trim() || 'User').slice(0, 120);
    const photoURL = String(currentUser?.photoURL || data.photoURL || '').slice(0, 512);

    await updateDoc(ref, {
      email,
      displayName,
      photoURL,
      currentPhase,
      completedCount,
      statusFlag,
      downloadedTemplates: sanitizeDownloadedTemplates(downloadedTemplates),
      activatedLevels: sanitizeActivatedLevels(activatedLevels),
      procedures,
      lastUpdated: serverTimestamp(),
      updatedBy: safeUid
    });
    let srvRes = null;
    if (currentUser && currentUser.uid === safeUid) {
      srvRes = await postTrackingSnapshotToServer(currentUser, {
        uid: safeUid,
        email,
        displayName,
        photoURL,
        currentPhase,
        completedCount,
        statusFlag,
        downloadedTemplates: sanitizeDownloadedTemplates(downloadedTemplates),
        activatedLevels: sanitizeActivatedLevels(activatedLevels),
        procedures
      });
    }
    return {
      ok: true,
      currentPhase,
      completedCount,
      statusFlag,
      downloadedTemplates,
      activatedLevels,
      procedures: srvRes?.user?.procedures || procedures,
      user: srvRes?.user || null
    };
  } catch (err) {
    const currentUser = auth?.currentUser;
    let srvRes = null;
    if (currentUser && currentUser.uid === safeUid) {
      const activatedLevels = [];
      if (plan === 'base' || plan === 'pro') activatedLevels.push(`level2_${plan}`);
      if (unlockedProcId) activatedLevels.push(`level2_single:${unlockedProcId}`);
      const downloadedTemplates = downloadedProcId ? [downloadedProcId] : [];
      const procedures = {};
      const markDelta = (pid, stage, extraEsc = null) => {
        if (!pid) return;
        const prevStage = procedures[pid]?.stage || 1;
        const nextStage = Math.max(prevStage, stage);
        procedures[pid] = {
          enrolled: true,
          stage: nextStage,
          statusFlag: nextStage >= 5 ? 'Completed' : 'Active',
          blocked: false,
          status: nextStage >= 5 ? 'completed' : 'in_progress',
          protocolloNumber: '',
          filingDate: '',
          decreeRef: '',
          uploadedDocuments: [],
          note: '',
          level3Escalation: extraEsc ? sanitizeLevel3Escalation(extraEsc) : (procedures[pid]?.level3Escalation || null)
        };
      };
      if (unlockedProcId) markDelta(unlockedProcId, 1);
      if (selectedProcId) markDelta(selectedProcId, 1);
      if (quoteProcId) markDelta(quoteProcId, 1, opts.level3Escalation || null);
      if (plan && activeProcId) markDelta(activeProcId, 1);
      if (downloadedProcId) markDelta(downloadedProcId, 1);
      if (activeProcId && opts.level3Escalation && !quoteProcId) markDelta(activeProcId, 1, opts.level3Escalation);
      if (activeProcId && Number(opts.checklistTotalCount) > 0) {
        const done = Number(opts.checklistDoneCount) || 0;
        const total = Number(opts.checklistTotalCount) || 0;
        if (done > 0) markDelta(activeProcId, done >= total ? 2 : 1);
      }
      const fallbackL2Prog = sanitizeLevel2Progress(opts.level2Progress);
      const targetFallbackL2Pid = activeProcId || downloadedProcId || unlockedProcId || selectedProcId || quoteProcId;
      if (fallbackL2Prog && targetFallbackL2Pid) {
        markDelta(targetFallbackL2Pid, fallbackL2Prog.completedCount >= fallbackL2Prog.totalCount && fallbackL2Prog.totalCount > 0 ? 2 : 1);
        procedures[targetFallbackL2Pid].level2Progress = fallbackL2Prog;
      }
      if (targetFallbackL2Pid && procedures[targetFallbackL2Pid]) {
        const upDocs = [
          ...(opts.uploadedDocName ? [String(opts.uploadedDocName)] : []),
          ...(Array.isArray(opts.uploadedDocuments) ? opts.uploadedDocuments : [])
        ];
        if (upDocs.length) {
          procedures[targetFallbackL2Pid].uploadedDocuments = sanitizeUploadedDocuments(upDocs);
        }
        const fallbackPrecheck = sanitizeLevel2Precheck(opts.level2Precheck);
        if (fallbackPrecheck) {
          procedures[targetFallbackL2Pid].level2Precheck = fallbackPrecheck;
        }
      }
      const focusProcId = downloadedProcId || unlockedProcId || selectedProcId || quoteProcId || activeProcId;
      srvRes = await postTrackingSnapshotToServer(currentUser, {
        uid: safeUid,
        email: String(currentUser.email || ''),
        displayName: String(currentUser.displayName || currentUser.email || 'User'),
        photoURL: String(currentUser.photoURL || ''),
        currentPhase: focusProcId ? getPhaseFromProcId(focusProcId) : 1,
        downloadedTemplates,
        activatedLevels,
        procedures
      });
    }
    try {
      handleFirestoreError(err, OperationType.UPDATE, path);
    } catch (wrapped) {
      return { ok: Boolean(srvRes?.ok), error: wrapped, user: srvRes?.user || null };
    }
  }
}

export async function signInWithGoogle() {
  if (!auth) {
    await initFirebase();
  }
  const provider = new GoogleAuthProvider();
  provider.setCustomParameters({ prompt: 'select_account' });
  const cred = await signInWithPopup(auth, provider);
  await syncPrivateProfile(cred.user, 'google.com');
  await ensureUserTrackingSynced(cred.user);
  return cred.user;
}

export async function signInWithApple() {
  if (!auth) {
    await initFirebase();
  }
  const provider = new OAuthProvider('apple.com');
  provider.addScope('email');
  provider.addScope('name');
  try {
    const cred = await signInWithPopup(auth, provider);
    await syncPrivateProfile(cred.user, 'apple.com');
    await ensureUserTrackingSynced(cred.user);
    return cred.user;
  } catch (err) {
    const code = err?.code || '';
    if (
      code === 'auth/operation-not-allowed' ||
      code === 'auth/invalid-credential' ||
      code === 'auth/missing-or-invalid-nonce'
    ) {
      const wrapped = new Error('APPLE_NOT_CONFIGURED');
      wrapped.code = 'APPLE_NOT_CONFIGURED';
      wrapped.originalCode = code;
      throw wrapped;
    }
    throw err;
  }
}

export async function signOutUser() {
  await initFirebase();
  await signOut(auth);
}

export async function subscribeAuthState(callback) {
  await initFirebase();
  return onAuthStateChanged(auth, async (user) => {
    const admin = await isCurrentUserAdmin(user);
    let userSyncResult = { ok: true };
    if (user) {
      userSyncResult = await ensureUserTrackingSynced(user);
    }
    callback({ authReady: true, user, isAdmin: admin, userSyncResult });
  });
}

function sanitizeProcIds(list) {
  if (!Array.isArray(list)) return [];
  const valid = list
    .map((x) => String(x || '').trim())
    .filter((x) => /^#[0-9]{2}$/.test(x));
  return [...new Set(valid)].slice(0, 54);
}

function sanitizeChecklist(mapObj) {
  if (!mapObj || typeof mapObj !== 'object' || Array.isArray(mapObj)) return {};
  const clean = {};
  Object.keys(mapObj)
    .filter((k) => /^#[0-9]{2}$/.test(k))
    .slice(0, 54)
    .forEach((procId) => {
      const entry = mapObj[procId];
      if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
        const sub = {};
        Object.keys(entry).slice(0, 40).forEach((stepKey) => {
          sub[String(stepKey).slice(0, 24)] = Boolean(entry[stepKey]);
        });
        clean[procId] = sub;
      }
    });
  return clean;
}

function sanitizeSinglePrechecks(mapObj) {
  if (!mapObj || typeof mapObj !== 'object' || Array.isArray(mapObj)) return {};
  const clean = {};
  Object.keys(mapObj)
    .filter((k) => /^#[0-9]{2}$/.test(k))
    .slice(0, 54)
    .forEach((procId) => {
      clean[procId] = Boolean(mapObj[procId]);
    });
  return clean;
}

export async function loadUserAccessState(uid) {
  await initFirebase();
  if (!uid) return null;
  const path = `users/${uid}/state/access`;
  try {
    const snap = await getDoc(doc(db, 'users', uid, 'state', 'access'));
    if (!snap.exists()) return null;
    return snap.data();
  } catch (err) {
    handleFirestoreError(err, OperationType.GET, path);
  }
}

export async function saveUserAccessState(uid, state) {
  await initFirebase();
  if (!uid) return;
  const path = `users/${uid}/state/access`;
  const plan = ['free', 'base', 'pro'].includes(state.plan) ? state.plan : 'free';
  const prechecksUsed = Math.max(0, Math.min(50, Math.trunc(Number(state.prechecksUsed) || 0)));
  const payload = {
    uid: String(uid).slice(0, 128),
    plan,
    unlocked: sanitizeProcIds(state.unlocked),
    alerts: sanitizeProcIds(state.alerts),
    prechecksUsed,
    checklist: sanitizeChecklist(state.checklist),
    singlePrechecksUsed: sanitizeSinglePrechecks(state.singlePrechecksUsed),
    updatedAt: serverTimestamp()
  };
  try {
    await setDoc(doc(db, 'users', uid, 'state', 'access'), payload);
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, path);
  }
}

export async function logUserPrecheck(uid, procId, mode) {
  await initFirebase();
  if (!uid || !/^#[0-9]{2}$/.test(procId)) return;
  const safeMode = ['Pro', 'Single', 'On-Demand'].includes(mode) ? mode : 'On-Demand';
  const docId = `pc_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
  const path = `users/${uid}/prechecks/${docId}`;
  try {
    await setDoc(doc(db, 'users', uid, 'prechecks', docId), {
      uid: String(uid).slice(0, 128),
      procId,
      mode: safeMode,
      createdAt: serverTimestamp()
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, path);
  }
}

export async function loadUserPrechecks(uid) {
  await initFirebase();
  if (!uid) return [];
  const path = `users/${uid}/prechecks`;
  try {
    const q = query(
      collection(db, 'users', uid, 'prechecks'),
      orderBy('createdAt', 'desc'),
      limit(25)
    );
    const snap = await getDocs(q);
    return snap.docs.map((d) => ({ docId: d.id, ...d.data() }));
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, path);
  }
}

export async function submitUserQuoteRequest(uid, raw) {
  await initFirebase();
  if (!uid) throw new Error('Authentication required');
  const safeRef = /^PREV-[0-9]{6}$/.test(raw.ref)
    ? raw.ref
    : `PREV-${Math.floor(100000 + Math.random() * 900000)}`;
  const docId = String(raw.docId || `qt_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`)
    .replace(/[^a-zA-Z0-9_\-]/g, '_')
    .slice(0, 128);
  const path = `quoteRequests/${docId}`;
  const rawName = String(raw.name || auth?.currentUser?.displayName || auth?.currentUser?.email || 'Client').trim().slice(0, 140) || 'Client';
  const rawContact = String(raw.contact || auth?.currentUser?.email || 'portal-user').trim().slice(0, 160) || 'portal-user';
  const rawAddr = String(raw.address || '').trim().slice(0, 200);
  const safeAddress = rawAddr.length >= 2 ? rawAddr : 'Milano (via Level 2 Escalation)';
  const rawNotes = String(raw.notes || '').trim().slice(0, 2000);
  const safeNotes = rawNotes.length >= 1 ? rawNotes : 'Requested custom quote directly from Level 2 self-service.';
  const procId = /^#[0-9]{2}$/.test(raw.procId) ? raw.procId : '#01';
  const procTitle = String(raw.titolo || raw.procTitle || 'Procedure').trim().slice(0, 200) || 'Procedure';
  const rawReg = String(raw.regimeType || raw.level2Snapshot?.regimeType || 'SCIA').trim().toUpperCase();
  const regimeType = ['SCIA', 'COMUNICAZIONE', 'AUTORIZZAZIONE'].includes(rawReg) ? rawReg : 'SCIA';
  const plan = ['free', 'base', 'pro'].includes(raw.plan) ? raw.plan : 'free';
  const nowIso = new Date().toISOString();
  const cleanL1 = sanitizeLevel1Context(raw.level1Context);
  const cleanSnap = sanitizeLevel3Escalation({
    ...(raw.level2Snapshot || {}),
    docId,
    ref: safeRef,
    procId,
    procTitle,
    regimeType,
    userDetails: raw.level2Snapshot?.userDetails || {
      uid: String(uid).slice(0, 128),
      displayName: rawName,
      email: String(auth?.currentUser?.email || rawContact || '').slice(0, 254),
      plan
    },
    isLocked: true,
    lockedAt: raw.level2Snapshot?.lockedAt || nowIso,
    requestedAt: raw.level2Snapshot?.requestedAt || raw.createdAt || nowIso,
    requested: true
  });

  const firestorePayload = {
    uid: String(uid).slice(0, 128),
    ref: safeRef,
    procId,
    titolo: procTitle,
    procTitle,
    regimeType,
    name: rawName,
    contact: rawContact.length >= 3 ? rawContact : `${rawContact}--`,
    address: safeAddress,
    metrics: String(raw.metrics || '').trim().slice(0, 200),
    readiness: String(raw.readiness || 'Standard').trim().slice(0, 140) || 'Standard',
    notes: safeNotes,
    plan,
    forbice: String(raw.forbice || '-').trim().slice(0, 80) || '-',
    status: 'submitted',
    quoteStatus: 'Quote Requested',
    workflowStatus: 'REQUESTED',
    quoteVersion: 0,
    quoteUpdatedAt: '',
    isLocked: true,
    lockedAt: cleanSnap?.lockedAt || nowIso,
    ...(cleanL1 ? { level1Context: cleanL1 } : {}),
    ...(cleanSnap ? { level2Snapshot: cleanSnap } : {}),
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp()
  };

  const serverPayload = {
    docId,
    uid: firestorePayload.uid,
    ref: safeRef,
    procId,
    titolo: procTitle,
    procTitle,
    regimeType,
    name: rawName,
    contact: firestorePayload.contact,
    address: safeAddress,
    metrics: firestorePayload.metrics,
    readiness: firestorePayload.readiness,
    notes: safeNotes,
    plan,
    forbice: firestorePayload.forbice,
    ...(cleanL1 ? { level1Context: cleanL1 } : {}),
    level2Snapshot: cleanSnap,
    createdAt: cleanSnap?.requestedAt || nowIso
  };

  let srvRes = null;
  if (auth?.currentUser && auth.currentUser.uid === firestorePayload.uid) {
    srvRes = await postQuoteSnapshotToServer(auth.currentUser, serverPayload);
    if (srvRes && srvRes.httpStatus === 409) {
      const lockErr = new Error(srvRes.error || 'Quote submission locked while pending admin revert.');
      lockErr.code = srvRes.code || 'PENDING_ADMIN_REVERT';
      throw lockErr;
    }
  }

  try {
    await setDoc(doc(db, 'quoteRequests', docId), firestorePayload);
    return {
      ok: true,
      docId,
      ...serverPayload,
      quoteStatus: 'Quote Requested',
      workflowStatus: 'REQUESTED',
      serverQuote: srvRes?.quote || null,
      user: srvRes?.user || null
    };
  } catch (err) {
    if (srvRes?.ok) {
      return {
        ok: true,
        docId,
        ...serverPayload,
        quoteStatus: 'Quote Requested',
        workflowStatus: 'REQUESTED',
        serverQuote: srvRes?.quote || null,
        user: srvRes?.user || null
      };
    }
    handleFirestoreError(err, OperationType.CREATE, path);
  }
}

export async function loadUserServerTracking() {
  await initFirebase();
  const user = auth?.currentUser;
  if (!user || typeof user.getIdToken !== 'function') return null;
  try {
    const idToken = await user.getIdToken();
    const res = await fetch('/api/user/tracking', {
      headers: { Authorization: `Bearer ${idToken}` }
    });
    if (!res.ok) return null;
    const data = await res.json();
    return data?.user || null;
  } catch (_) {
    return null;
  }
}

export async function loadUserServerQuotes() {
  await initFirebase();
  const user = auth?.currentUser;
  if (!user || typeof user.getIdToken !== 'function') return [];
  try {
    const idToken = await user.getIdToken();
    const res = await fetch('/api/user/quotes', {
      headers: { Authorization: `Bearer ${idToken}` }
    });
    if (!res.ok) return [];
    const data = await res.json();
    return Array.isArray(data?.quotes) ? data.quotes : [];
  } catch (_) {
    return [];
  }
}

export async function respondToUserQuoteProposal(docId, procId, action = 'approve', feedback = '', existingEsc = null) {
  await initFirebase();
  const user = auth?.currentUser;
  if (!user || typeof user.getIdToken !== 'function') {
    throw new Error('Authentication required');
  }
  const rawAct = String(action || 'approve').trim().toLowerCase();
  const safeAction = (rawAct === 'accept' || rawAct === 'approve')
    ? 'approve'
    : ((rawAct === 'reject' || rawAct === 'decline') ? 'decline' : (rawAct === 'revision' ? 'revision' : 'approve'));
  const safeFeedback = String(feedback || '').trim().slice(0, 2000);
  const idToken = await user.getIdToken();
  const res = await fetch(`/api/user/quotes/${encodeURIComponent(docId || 'by-proc')}/respond`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${idToken}`
    },
    body: JSON.stringify({
      procId,
      action: safeAction,
      feedback: safeFeedback,
      ...(safeAction === 'decline' ? { rejectionReason: safeFeedback } : {}),
      ...(safeAction === 'revision' ? { revisionReason: safeFeedback } : {})
    })
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.ok) {
    throw new Error(data.error || 'Unable to submit quote response');
  }
  const nextQuoteStatus = safeAction === 'revision'
    ? 'Revision Requested'
    : (safeAction === 'decline' ? 'Quote Declined' : 'Quote Accepted');
  const nextWorkflowStatus = toCanonicalWorkflowStatus(nextQuoteStatus);
  const nextDocStatus = safeAction === 'revision'
    ? 'reviewed'
    : (safeAction === 'decline' ? 'closed' : 'quoted');
  const nowIso = new Date().toISOString();
  const targetDocId = data.quote?.docId || docId;
  const updatedEsc = data.user?.procedures?.[procId]?.level3Escalation || sanitizeLevel3Escalation({
    ...(existingEsc || {}),
    requested: true,
    docId: targetDocId,
    quoteStatus: nextQuoteStatus,
    workflowStatus: nextWorkflowStatus,
    ...(safeFeedback ? { userFeedback: safeFeedback } : {}),
    ...(safeAction === 'decline' ? { rejectionReason: safeFeedback, rejectedAt: nowIso, callRequested: false } : {}),
    ...(safeAction === 'revision' ? { revisionReason: safeFeedback, revisionRequestedAt: nowIso, callRequested: false } : {}),
    ...(safeAction === 'approve' ? { acceptedAt: nowIso, approvedAt: nowIso, callRequested: true } : {}),
    respondedAt: nowIso,
    updatedAt: nowIso
  });

  let firestoreSynced = true;
  if (db && targetDocId && targetDocId !== 'by-proc') {
    try {
      await updateDoc(doc(db, 'quoteRequests', targetDocId), {
        status: nextDocStatus,
        quoteStatus: nextQuoteStatus,
        workflowStatus: nextWorkflowStatus,
        userFeedback: safeFeedback,
        ...(safeAction === 'decline' ? { rejectionReason: safeFeedback, rejectedAt: nowIso, callRequested: false } : {}),
        ...(safeAction === 'revision' ? { revisionReason: safeFeedback, revisionRequestedAt: nowIso, callRequested: false } : {}),
        ...(safeAction === 'approve' ? { acceptedAt: nowIso, approvedAt: nowIso, callRequested: true } : {}),
        respondedAt: nowIso,
        ...(updatedEsc ? { level2Snapshot: updatedEsc } : {}),
        updatedAt: serverTimestamp()
      });
    } catch (fsErr) {
      firestoreSynced = false;
      console.warn('Firestore quote proposal update failed:', fsErr?.message || fsErr);
    }
  }

  try {
    await recordUserLevelOrTemplateProgress(user.uid, {
      quoteProcId: procId,
      level3Escalation: updatedEsc
    });
  } catch (trackErr) {
    console.warn('Firestore user quote tracking sync failed:', trackErr?.message || trackErr);
  }
  return { ...data, firestoreSynced };
}

export async function acceptUserQuoteProposal(docId, procId, existingEsc = null) {
  return respondToUserQuoteProposal(docId, procId, 'approve', '', existingEsc);
}

export async function downloadQuoteProposalFile(fileId, suggestedName = 'custom_quote.pdf', isAdminMode = false) {
  if (!fileId) throw new Error('Missing file ID');
  const headers = {};
  if (isAdminMode) {
    Object.assign(headers, await getAdminApiHeadersAsync());
  } else {
    await initFirebase();
    const user = auth?.currentUser;
    if (!user || typeof user.getIdToken !== 'function') {
      throw new Error('Sign in required to download quote file.');
    }
    const idToken = await user.getIdToken();
    headers.Authorization = `Bearer ${idToken}`;
  }
  const res = await fetch(`/api/quotes/file/${encodeURIComponent(fileId)}`, {
    headers,
    credentials: isAdminMode ? 'include' : 'same-origin'
  });
  if (!res.ok) {
    const errData = await res.json().catch(() => ({}));
    throw new Error(errData.error || 'Failed to download quote file');
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = suggestedName || 'custom_quote.pdf';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function toTsMs(ts) {
  if (!ts) return 0;
  if (typeof ts === 'number') return Number.isFinite(ts) ? ts : 0;
  if (typeof ts.seconds === 'number') return ts.seconds * 1000;
  if (typeof ts.toDate === 'function') {
    try { return ts.toDate().getTime() || 0; } catch (_) { return 0; }
  }
  const ms = Date.parse(String(ts));
  return Number.isFinite(ms) ? ms : 0;
}

export async function reconcileUserQuoteToServer(quotePayload) {
  await initFirebase();
  const user = auth?.currentUser;
  if (!user || typeof user.getIdToken !== 'function' || !quotePayload) return { ok: false };
  return postQuoteSnapshotToServer(user, {
    ...quotePayload,
    reconcileFromCloud: true
  });
}

export async function loadUserQuoteRequests(uid) {
  await initFirebase();
  if (!uid) return [];
  const path = 'quoteRequests';
  try {
    const q = query(
      collection(db, 'quoteRequests'),
      where('uid', '==', uid),
      limit(100)
    );
    const snap = await getDocs(q);
    return snap.docs
      .map((d) => ({ docId: d.id, ...d.data() }))
      .sort((a, b) => toTsMs(b.level2Snapshot?.requestedAt || b.createdAt) - toTsMs(a.level2Snapshot?.requestedAt || a.createdAt));
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, path);
  }
}

export async function loadAdminQuoteRequests() {
  await initAdminPanelFirebase();
  const targetDb = adminDb || db;
  const path = 'quoteRequests';
  try {
    const q = query(collection(targetDb, 'quoteRequests'), limit(200));
    const snap = await getDocs(q);
    return snap.docs
      .map((d) => ({ docId: d.id, ...d.data() }))
      .sort((a, b) => toTsMs(b.level2Snapshot?.requestedAt || b.createdAt) - toTsMs(a.level2Snapshot?.requestedAt || a.createdAt));
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, path);
  }
}

export async function subscribeAdminQuoteRequests(onData, onError) {
  await initAdminPanelFirebase();
  const targetDb = adminDb || db;
  const path = 'quoteRequests';
  const q = query(collection(targetDb, 'quoteRequests'), limit(200));
  return onSnapshot(
    q,
    (snap) => {
      const rows = snap.docs
        .map((d) => ({ docId: d.id, ...d.data() }))
        .sort((a, b) => toTsMs(b.level2Snapshot?.requestedAt || b.createdAt) - toTsMs(a.level2Snapshot?.requestedAt || a.createdAt));
      if (typeof onData === 'function') onData(rows);
    },
    (err) => {
      try {
        handleFirestoreError(err, OperationType.LIST, path);
      } catch (wrapped) {
        if (typeof onError === 'function') onError(wrapped);
      }
    }
  );
}

export async function updateAdminQuoteStatus(quoteId, status, extra = {}) {
  await initAdminPanelFirebase();
  const targetDb = adminDb || db;
  const safeStatus = ['submitted', 'reviewed', 'quoted', 'closed'].includes(status) ? status : 'reviewed';
  const path = `quoteRequests/${quoteId}`;
  const fallbackWorkflow = safeStatus === 'closed'
    ? 'CALL_COMPLETED'
    : (safeStatus === 'quoted' ? 'QUOTE_SENT' : (safeStatus === 'reviewed' ? 'UNDER_REVIEW' : 'REQUESTED'));
  const hasVer = extra.quoteVersion !== undefined && extra.quoteVersion !== null && Number.isFinite(Number(extra.quoteVersion));
  const cleanSnap = extra.level2Snapshot ? sanitizeLevel3Escalation(extra.level2Snapshot) : null;
  const cleanFile = Object.prototype.hasOwnProperty.call(extra, 'quoteFile') ? sanitizeQuoteFileMeta(extra.quoteFile) : undefined;
  const patch = {
    status: safeStatus,
    workflowStatus: extra.workflowStatus || fallbackWorkflow,
    ...(extra.quoteStatus ? { quoteStatus: extra.quoteStatus } : {}),
    ...(hasVer ? { quoteVersion: Math.max(0, Math.min(999, Math.trunc(Number(extra.quoteVersion)))) } : {}),
    ...(Object.prototype.hasOwnProperty.call(extra, 'quoteAmountEur') ? { quoteAmountEur: extra.quoteAmountEur } : {}),
    ...(Object.prototype.hasOwnProperty.call(extra, 'thirdPartyChargesEur') ? { thirdPartyChargesEur: extra.thirdPartyChargesEur } : {}),
    ...(Object.prototype.hasOwnProperty.call(extra, 'adminScopeMessage') ? { adminScopeMessage: String(extra.adminScopeMessage || '').slice(0, 2000) } : {}),
    ...(cleanFile !== undefined ? { quoteFile: cleanFile } : {}),
    ...(Object.prototype.hasOwnProperty.call(extra, 'callRequested') ? { callRequested: Boolean(extra.callRequested) } : {}),
    ...(extra.consultantCalledAt ? { consultantCalledAt: String(extra.consultantCalledAt).slice(0, 40) } : {}),
    ...(extra.sentAt ? { sentAt: String(extra.sentAt).slice(0, 40) } : {}),
    ...(extra.quoteUpdatedAt ? { quoteUpdatedAt: String(extra.quoteUpdatedAt).slice(0, 40) } : {}),
    ...(cleanSnap ? { level2Snapshot: cleanSnap } : {}),
    updatedAt: serverTimestamp()
  };
  try {
    await updateDoc(doc(targetDb, 'quoteRequests', quoteId), patch);
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, path);
  }
}

export async function loadPublicTariffs() {
  await initFirebase();
  try {
    const snap = await getDoc(doc(db, 'publicConfig', 'tariffs'));
    if (snap.exists()) return snap.data()?.overrides || null;
  } catch (_) {}
  return loadPublicTariffsFromApi();
}

export async function publishPublicTariffs(overrides) {
  await initAdminPanelFirebase();
  const targetDb = adminDb || db;
  const targetAuth = adminAuth || auth;
  const uid = targetAuth?.currentUser?.uid;
  if (!uid) throw new Error('Admin Firebase authentication required');
  const path = 'publicConfig/tariffs';
  const cleanOverrides = {};
  Object.keys(overrides || {})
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
  try {
    await setDoc(doc(targetDb, 'publicConfig', 'tariffs'), {
      overrides: cleanOverrides,
      updatedBy: String(uid).slice(0, 128),
      updatedAt: serverTimestamp()
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, path);
  }
}

function sortUsersByLatest(rows) {
  return rows.sort((a, b) => {
    const aSec = a.lastUpdated?.seconds || (a.lastUpdated ? new Date(a.lastUpdated).getTime() / 1000 : 0) || a.updatedAt?.seconds || 0;
    const bSec = b.lastUpdated?.seconds || (b.lastUpdated ? new Date(b.lastUpdated).getTime() / 1000 : 0) || b.updatedAt?.seconds || 0;
    return bSec - aSec;
  });
}

export async function loadAdminUserDirectory() {
  await initAdminPanelFirebase();
  const targetDb = adminDb || db;
  const path = 'users';
  try {
    const q = query(collection(targetDb, 'users'), limit(100));
    const snap = await getDocs(q);
    return sortUsersByLatest(snap.docs.map((d) => ({ docId: d.id, ...d.data() })));
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, path);
  }
}

export async function subscribeAdminUserDirectory(onData, onError) {
  await initAdminPanelFirebase();
  const targetDb = adminDb || db;
  const path = 'users';
  const q = query(collection(targetDb, 'users'), limit(100));
  return onSnapshot(
    q,
    (snap) => {
      const rows = sortUsersByLatest(snap.docs.map((d) => ({ docId: d.id, ...d.data() })));
      if (typeof onData === 'function') onData(rows);
    },
    (err) => {
      try {
        handleFirestoreError(err, OperationType.LIST, path);
      } catch (wrapped) {
        if (typeof onError === 'function') onError(wrapped);
      }
    }
  );
}

export async function saveAdminUserTrackingRecord(record) {
  await initAdminPanelFirebase();
  const targetDb = adminDb || db;
  const targetAuth = adminAuth || auth;
  const actorUid = targetAuth?.currentUser?.uid;
  if (!actorUid) throw new Error('Admin Firebase authentication required');
  const rawUid = String(record?.uid || '').trim().replace(/[^a-zA-Z0-9_\-]/g, '_').slice(0, 128);
  if (!rawUid) throw new Error('Invalid user ID');
  const path = `users/${rawUid}`;
  const downloadedTemplates = sanitizeDownloadedTemplates(record.downloadedTemplates);
  const activatedLevels = sanitizeActivatedLevels(record.activatedLevels);
  const cleanProcedures = buildAll54Procedures(record.procedures, { downloadedTemplates, activatedLevels });
  const enrolledEntries = Object.entries(cleanProcedures).filter(([, v]) => v.enrolled);
  const completedCount = enrolledEntries.filter(([, v]) => v.stage >= 5 || v.statusFlag === 'Completed').length;
  const hasBlocked = enrolledEntries.some(([, v]) => v.blocked || v.statusFlag === 'Blocked');
  const statusFlag = ['Active', 'Blocked', 'Completed'].includes(record.statusFlag)
    ? record.statusFlag
    : (hasBlocked ? 'Blocked' : (enrolledEntries.length > 0 && completedCount === enrolledEntries.length ? 'Completed' : 'Active'));
  const fallbackPhase = enrolledEntries.length ? getPhaseFromProcId(enrolledEntries[0][0]) : 1;
  const currentPhase = Math.max(1, Math.min(6, Math.trunc(Number(record.currentPhase) || fallbackPhase)));
  const roleRaw = String(record.role || '').trim().toLowerCase();
  const role = roleRaw === 'admin' ? 'admin' : 'client';
  const email = String(record.email || '').trim().slice(0, 254);
  const displayName = (String(record.displayName || record.name || email || 'Client').trim() || 'Client').slice(0, 120);
  const photoURL = String(record.photoURL || '').trim().slice(0, 512);

  try {
    const ref = doc(targetDb, 'users', rawUid);
    const snap = await getDoc(ref);
    if (!snap.exists()) {
      await setDoc(ref, {
        uid: rawUid,
        email,
        displayName,
        photoURL,
        role,
        currentPhase,
        completedCount,
        statusFlag,
        downloadedTemplates,
        activatedLevels,
        procedures: cleanProcedures,
        createdAt: serverTimestamp(),
        lastUpdated: serverTimestamp(),
        updatedBy: String(actorUid).slice(0, 128)
      });
    } else {
      await updateDoc(ref, {
        email,
        displayName,
        photoURL,
        role,
        currentPhase,
        completedCount,
        statusFlag,
        downloadedTemplates,
        activatedLevels,
        procedures: cleanProcedures,
        lastUpdated: serverTimestamp(),
        updatedBy: String(actorUid).slice(0, 128)
      });
    }
    return {
      uid: rawUid,
      email,
      displayName,
      photoURL,
      role,
      currentPhase,
      completedCount,
      statusFlag,
      downloadedTemplates,
      activatedLevels,
      procedures: cleanProcedures
    };
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, path);
  }
}

export async function signInAdminPanelWithGoogle() {
  if (!adminAuth) {
    await initAdminPanelFirebase();
  }
  const provider = new GoogleAuthProvider();
  provider.setCustomParameters({ prompt: 'select_account' });
  const cred = await signInWithPopup(adminAuth, provider);
  return cred.user;
}

export async function signOutAdminPanel() {
  await initAdminPanelFirebase();
  await signOut(adminAuth);
}

export async function subscribeAdminPanelAuthState(callback) {
  await initAdminPanelFirebase();
  return onAuthStateChanged(adminAuth, async (user) => {
    const admin = await isCurrentUserAdmin(user, adminDb);
    callback({ authReady: true, user, isAdmin: admin });
  });
}

function getAdminApiHeaders(extra = {}) {
  const token = sessionStorage.getItem(ADMIN_API_TOKEN_KEY) || '';
  return {
    ...extra,
    ...(token ? { Authorization: `Bearer ${token}` } : {})
  };
}

async function getAdminApiHeadersAsync(extra = {}) {
  const token = sessionStorage.getItem(ADMIN_API_TOKEN_KEY) || '';
  if (token) {
    return { ...extra, Authorization: `Bearer ${token}` };
  }
  if (adminAuth?.currentUser && typeof adminAuth.currentUser.getIdToken === 'function') {
    try {
      const idToken = await adminAuth.currentUser.getIdToken();
      if (idToken) return { ...extra, Authorization: `Bearer ${idToken}` };
    } catch (_) {}
  }
  return { ...extra };
}

export async function adminLoginWithCredentials(username, password) {
  const res = await fetch('/api/admin/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'include',
    body: JSON.stringify({ username, password })
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.ok) {
    throw new Error(data.error || 'Invalid credentials');
  }
  if (data.token) {
    sessionStorage.setItem(ADMIN_API_TOKEN_KEY, data.token);
  }
  sessionStorage.setItem('adminAuthenticated', 'true');
  return data;
}

export async function checkAdminApiSession() {
  try {
    const res = await fetch('/api/admin/session', {
      headers: getAdminApiHeaders(),
      credentials: 'include'
    });
    if (!res.ok) return { ok: false, authenticated: false };
    return await res.json();
  } catch (_) {
    return { ok: false, authenticated: false };
  }
}

export async function adminLogoutApi() {
  sessionStorage.removeItem(ADMIN_API_TOKEN_KEY);
  sessionStorage.removeItem('adminAuthenticated');
  try {
    await fetch('/api/admin/logout', { method: 'POST', credentials: 'include' });
  } catch (_) {}
}

export async function loadAdminUsersFromApi() {
  const res = await fetch('/api/admin/users', {
    headers: await getAdminApiHeadersAsync(),
    credentials: 'include'
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.ok) throw new Error(data.error || 'Unable to load admin users');
  return data.users || [];
}

export async function saveAdminUserToApi(record, isCreate = false) {
  const uid = encodeURIComponent(String(record?.uid || '').trim());
  const url = isCreate || !uid ? '/api/admin/users' : `/api/admin/users/${uid}`;
  const method = isCreate || !uid ? 'POST' : 'PUT';
  const res = await fetch(url, {
    method,
    headers: await getAdminApiHeadersAsync({ 'Content-Type': 'application/json' }),
    credentials: 'include',
    body: JSON.stringify(record || {})
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.ok) throw new Error(data.error || 'Unable to save admin user');
  return data.user;
}

export async function loadAdminQuotesFromApi() {
  const res = await fetch('/api/admin/quotes', {
    headers: await getAdminApiHeadersAsync(),
    credentials: 'include'
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.ok) throw new Error(data.error || 'Unable to load admin quotes');
  return data.quotes || [];
}

export async function syncAdminUsersBatchToApi(users) {
  if (!Array.isArray(users) || !users.length) return { ok: true, count: 0 };
  const res = await fetch('/api/admin/users/sync-batch', {
    method: 'POST',
    headers: await getAdminApiHeadersAsync({ 'Content-Type': 'application/json' }),
    credentials: 'include',
    body: JSON.stringify({ users })
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.ok) throw new Error(data.error || 'Unable to sync admin users batch');
  return data;
}

export async function syncAdminQuotesBatchToApi(quotes) {
  if (!Array.isArray(quotes) || !quotes.length) return { ok: true, count: 0 };
  const res = await fetch('/api/admin/quotes/sync-batch', {
    method: 'POST',
    headers: await getAdminApiHeadersAsync({ 'Content-Type': 'application/json' }),
    credentials: 'include',
    body: JSON.stringify({ quotes })
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.ok) throw new Error(data.error || 'Unable to sync admin quotes batch');
  return data;
}

export async function updateAdminQuoteStatusApi(docId, statusOrPayload) {
  const bodyObj = (statusOrPayload && typeof statusOrPayload === 'object')
    ? statusOrPayload
    : { status: statusOrPayload };
  const res = await fetch(`/api/admin/quotes/${encodeURIComponent(docId)}`, {
    method: 'PUT',
    headers: await getAdminApiHeadersAsync({ 'Content-Type': 'application/json' }),
    credentials: 'include',
    body: JSON.stringify(bodyObj)
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.ok) throw new Error(data.error || 'Unable to update quote status');
  return data;
}

export async function publishPublicTariffsToApi(overrides) {
  const res = await fetch('/api/admin/tariffs', {
    method: 'PUT',
    headers: await getAdminApiHeadersAsync({ 'Content-Type': 'application/json' }),
    credentials: 'include',
    body: JSON.stringify({ overrides })
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.ok) throw new Error(data.error || 'Unable to save tariffs');
  return data.overrides;
}

export async function uploadAdminQuoteFile({ uid, procId, fileName, mimeType, contentBase64 }) {
  const res = await fetch('/api/admin/quotes/upload', {
    method: 'POST',
    headers: await getAdminApiHeadersAsync({ 'Content-Type': 'application/json' }),
    credentials: 'include',
    body: JSON.stringify({ uid, procId, fileName, mimeType, contentBase64 })
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.ok) {
    throw new Error(data.error || 'Unable to upload quote file');
  }
  const uploadedFile = data.file;

  // Attempt parallel upload to Firebase Storage under quotes/{userId}/{procedureId}/{fileName} when Firebase Admin is signed in
  try {
    if (adminStorage && adminAuth?.currentUser && contentBase64) {
      const safeUid = String(uid || 'client').replace(/[^a-zA-Z0-9_\-]/g, '_');
      const safeProc = String(procId || '#01').replace(/[^a-zA-Z0-9#_\-]/g, '');
      const safeName = String(uploadedFile?.fileName || fileName || 'custom_quote.pdf').replace(/[\r\n"\\\/]/g, '_');
      const targetPath = `quotes/${safeUid}/${safeProc}/${safeName}`;
      const b64Clean = String(contentBase64).replace(/^data:[^;]+;base64,/i, '');
      const binaryStr = atob(b64Clean);
      const bytes = new Uint8Array(binaryStr.length);
      for (let i = 0; i < binaryStr.length; i++) bytes[i] = binaryStr.charCodeAt(i);
      const fRef = storageRef(adminStorage, targetPath);
      await uploadBytes(fRef, bytes, { contentType: mimeType || uploadedFile?.mimeType || 'application/pdf' });
      const fbUrl = await getDownloadURL(fRef);
      if (fbUrl) {
        uploadedFile.storagePath = targetPath;
        uploadedFile.firebaseDownloadUrl = fbUrl;
      }
    }
  } catch (_) {
    // Server-backed authenticated download remains guaranteed via /api/quotes/file/:fileId
  }

  return uploadedFile;
}

export async function sendAdminQuoteProposal({ uid, procId, docId, titolo, quoteAmountEur, thirdPartyChargesEur, adminScopeMessage, quoteFile }) {
  const res = await fetch('/api/admin/quotes/proposal', {
    method: 'POST',
    headers: await getAdminApiHeadersAsync({ 'Content-Type': 'application/json' }),
    credentials: 'include',
    body: JSON.stringify({ uid, procId, docId, titolo, quoteAmountEur, thirdPartyChargesEur, adminScopeMessage, quoteFile })
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.ok) {
    throw new Error(data.error || 'Unable to send quote proposal');
  }
  return data;
}

export async function loadPublicTariffsFromApi() {
  try {
    const res = await fetch('/api/public/tariffs');
    if (!res.ok) return null;
    const data = await res.json();
    const ov = data?.overrides;
    return ov && Object.keys(ov).length ? ov : null;
  } catch (_) {
    return null;
  }
}

export async function clearAllAdminData() {
  await initAdminPanelFirebase();
  const targetDb = adminDb || db;
  let quotesDeleted = 0;
  let usersCleared = 0;
  let cloudCleared = false;

  if (targetDb && adminAuth?.currentUser) {
    const qSnap = await getDocs(query(collection(targetDb, 'quoteRequests'), limit(500)));
    for (let i = 0; i < qSnap.docs.length; i += 20) {
      const batch = qSnap.docs.slice(i, i + 20);
      await Promise.all(batch.map((d) => deleteDoc(doc(targetDb, 'quoteRequests', d.id))));
      quotesDeleted += batch.length;
    }

    const uSnap = await getDocs(query(collection(targetDb, 'users'), limit(500)));
    for (const uDoc of uSnap.docs) {
      const uid = uDoc.id;
      try {
        await deleteDoc(doc(targetDb, 'users', uid, 'state', 'access'));
      } catch (err) {
        console.warn('Unable to delete access state for user:', uid, err);
      }
      try {
        const pSnap = await getDocs(query(collection(targetDb, 'users', uid, 'prechecks'), limit(500)));
        for (let i = 0; i < pSnap.docs.length; i += 20) {
          const pBatch = pSnap.docs.slice(i, i + 20);
          await Promise.all(pBatch.map((pd) => deleteDoc(doc(targetDb, 'users', uid, 'prechecks', pd.id))));
        }
      } catch (err) {
        console.warn('Unable to delete prechecks for user:', uid, err);
      }
      await deleteDoc(doc(targetDb, 'users', uid));
      usersCleared += 1;
    }
    cloudCleared = true;
  }

  const srvRes = await fetch('/api/admin/reset-all', {
    method: 'POST',
    headers: await getAdminApiHeadersAsync({ 'Content-Type': 'application/json' }),
    credentials: 'include'
  });
  const srvData = await srvRes.json().catch(() => ({}));
  if (!srvRes.ok || !srvData.ok) {
    throw new Error(srvData.error || 'Unable to reset backend server store');
  }

  return {
    ok: true,
    cloudCleared,
    quotesDeleted,
    usersCleared,
    serverCleared: srvData
  };
}

export async function resetOwnUserData() {
  await initFirebase();
  const user = auth?.currentUser;
  if (!user) throw new Error('User must be signed in to reset account data');
  const uid = user.uid;
  let quotesDeleted = 0;

  try {
    const qSnap = await getDocs(query(collection(db, 'quoteRequests'), where('uid', '==', uid), limit(200)));
    for (let i = 0; i < qSnap.docs.length; i += 20) {
      const batch = qSnap.docs.slice(i, i + 20);
      await Promise.all(batch.map((d) => deleteDoc(doc(db, 'quoteRequests', d.id))));
      quotesDeleted += batch.length;
    }
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, 'quoteRequests');
  }

  try {
    const pSnap = await getDocs(query(collection(db, 'users', uid, 'prechecks'), limit(200)));
    for (let i = 0; i < pSnap.docs.length; i += 20) {
      const batch = pSnap.docs.slice(i, i + 20);
      await Promise.all(batch.map((d) => deleteDoc(doc(db, 'users', uid, 'prechecks', d.id))));
    }
  } catch (err) {
    console.warn('Precheck cleanup warning:', err);
  }

  try {
    await deleteDoc(doc(db, 'users', uid, 'state', 'access'));
  } catch (err) {
    console.warn('Access state cleanup warning:', err);
  }

  try {
    await deleteDoc(doc(db, 'users', uid));
  } catch (err) {
    console.warn('Directory state cleanup warning:', err);
  }

  try {
    const idToken = await user.getIdToken();
    const res = await fetch('/api/user/reset-all', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${idToken}`
      }
    });
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      console.warn('Backend user reset warning:', d.error || res.status);
    }
  } catch (err) {
    console.warn('Backend user reset failed:', err);
  }

  return { ok: true, quotesDeleted };
}
