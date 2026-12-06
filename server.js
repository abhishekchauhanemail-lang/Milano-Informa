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
const STORE_PATH = path.join(SERVER_DATA_DIR, 'store.json');
const SECRET_PATH = path.join(SERVER_DATA_DIR, '.session_secret');
const BOOTSTRAPPED_ADMIN_EMAIL = 'abhishekchauhanemail@gmail.com';

function ensureServerDataDir() {
  if (!fs.existsSync(SERVER_DATA_DIR)) {
    fs.mkdirSync(SERVER_DATA_DIR, { recursive: true });
  }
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

function requireAdminSession(req, res, next) {
  const token = extractAdminToken(req);
  const session = verifyAdminToken(token);
  if (!session) {
    return res.status(401).json({ ok: false, error: 'Admin authentication required.' });
  }
  req.adminSession = session;
  return next();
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
        tariffs: (parsed && parsed.tariffs && typeof parsed.tariffs === 'object') ? parsed.tariffs : {}
      };
    }
  } catch (_) {}
  return { users: {}, quotes: {}, tariffs: {} };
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

function buildAll54Procedures(existingMap = {}) {
  const clean = {};
  const src = (existingMap && typeof existingMap === 'object' && !Array.isArray(existingMap)) ? existingMap : {};
  for (let i = 1; i <= 54; i++) {
    const procId = '#' + String(i).padStart(2, '0');
    const entry = src[procId] || {};
    clean[procId] = {
      status: normalizeProcedureStatus(entry.status),
      note: String(entry.note || '').trim().slice(0, 500)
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

  let procedures;
  if (opts.replaceProcedures) {
    procedures = buildAll54Procedures(src.procedures);
  } else {
    const baseProcs = buildAll54Procedures(existing?.procedures || {});
    const incProcs = (src.procedures && typeof src.procedures === 'object') ? src.procedures : {};
    for (let i = 1; i <= 54; i++) {
      const pid = '#' + String(i).padStart(2, '0');
      if (incProcs[pid]) {
        const incStatus = normalizeProcedureStatus(incProcs[pid].status);
        const curStatus = baseProcs[pid].status;
        if (curStatus !== 'blocked') {
          if (incStatus === 'completed' || (incStatus === 'in_progress' && curStatus === 'not_started')) {
            baseProcs[pid].status = incStatus;
          }
        }
        if (incProcs[pid].note && !baseProcs[pid].note) {
          baseProcs[pid].note = String(incProcs[pid].note).trim().slice(0, 500);
        }
      }
    }
    procedures = baseProcs;
  }

  const completedCount = Object.values(procedures).filter((v) => v.status === 'completed').length;
  const hasBlocked = Object.values(procedures).some((v) => v.status === 'blocked');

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

  const fallbackPhase = Number(src.currentPhase || existing?.currentPhase || 1);
  const currentPhase = Math.max(1, Math.min(6, Math.trunc(Number.isFinite(fallbackPhase) ? fallbackPhase : 1)));

  let statusFlag = hasBlocked ? 'Blocked' : (completedCount >= 54 ? 'Completed' : 'Active');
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

app.use(express.json({ limit: '512kb' }));

app.post('/api/admin/login', (req, res) => {
  const rawEnvUser = String(process.env.ADMIN_USERNAME || '').trim();
  const expectedUser = (!rawEnvUser || rawEnvUser.toLowerCase() === 'andera') ? 'Andrea' : rawEnvUser;
  const expectedPass = process.env.ADMIN_PASSWORD || 'Villa';
  const username = String(req.body?.username || '').trim();
  const password = String(req.body?.password || '');

  if (!safeCompare(username.toLowerCase(), expectedUser.toLowerCase()) || !safeCompare(password, expectedPass)) {
    return res.status(401).json({ ok: false, error: 'Invalid admin credentials.' });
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

app.post('/api/tracking/sync', async (req, res) => {
  try {
    const authHeader = req.headers.authorization || '';
    if (!authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ ok: false, error: 'Missing Firebase authorization token.' });
    }
    const decoded = await verifyFirebaseIdToken(authHeader.slice(7).trim());
    const store = readStore();
    const existing = store.users[decoded.sub] || null;
    const saved = sanitizeUserRecord(req.body || {}, {
      existing,
      forcedUid: decoded.sub,
      forcedEmail: String(decoded.email || ''),
      actor: decoded.sub,
      allowRoleEdit: false,
      allowStatusFlagEdit: false,
      replaceProcedures: false
    });
    store.users[decoded.sub] = saved;
    writeStore(store);
    return res.json({ ok: true, user: saved });
  } catch (err) {
    return res.status(401).json({ ok: false, error: err?.message || 'Unauthorized tracking sync.' });
  }
});

app.post('/api/quotes/sync', async (req, res) => {
  try {
    const authHeader = req.headers.authorization || '';
    if (!authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ ok: false, error: 'Missing Firebase authorization token.' });
    }
    const decoded = await verifyFirebaseIdToken(authHeader.slice(7).trim());
    const raw = req.body || {};
    const docId = String(raw.docId || `qt_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`)
      .replace(/[^a-zA-Z0-9_\-]/g, '_')
      .slice(0, 128);
    const store = readStore();
    const nowIso = new Date().toISOString();
    store.quotes[docId] = {
      docId,
      uid: decoded.sub,
      ref: /^PREV-[0-9]{6}$/.test(String(raw.ref || '')) ? raw.ref : `PREV-${Math.floor(100000 + Math.random() * 900000)}`,
      procId: /^#[0-9]{2}$/.test(String(raw.procId || '')) ? raw.procId : '#01',
      titolo: String(raw.titolo || 'Procedure').trim().slice(0, 200) || 'Procedure',
      name: String(raw.name || '').trim().slice(0, 140),
      contact: String(raw.contact || '').trim().slice(0, 160),
      address: String(raw.address || '').trim().slice(0, 200),
      metrics: String(raw.metrics || '').trim().slice(0, 200),
      readiness: String(raw.readiness || 'Standard').trim().slice(0, 140) || 'Standard',
      notes: String(raw.notes || '').trim().slice(0, 2000),
      plan: ['free', 'base', 'pro'].includes(raw.plan) ? raw.plan : 'free',
      forbice: String(raw.forbice || '-').trim().slice(0, 80) || '-',
      status: 'submitted',
      createdAt: store.quotes[docId]?.createdAt || nowIso,
      updatedAt: nowIso
    };
    writeStore(store);
    return res.json({ ok: true, quote: store.quotes[docId] });
  } catch (err) {
    return res.status(401).json({ ok: false, error: err?.message || 'Unauthorized quote sync.' });
  }
});

app.get('/api/public/tariffs', (req, res) => {
  const store = readStore();
  return res.json({ ok: true, overrides: store.tariffs || {} });
});

app.get('/api/admin/users', requireAdminSession, (req, res) => {
  const store = readStore();
  const rows = Object.values(store.users || {}).sort((a, b) => {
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
    replaceProcedures: true,
    replaceActivatedLevels: Array.isArray(req.body?.activatedLevels)
  });
  store.users[rawUid] = saved;
  writeStore(store);
  return res.json({ ok: true, user: saved });
});

app.get('/api/admin/quotes', requireAdminSession, (req, res) => {
  const store = readStore();
  const rows = Object.values(store.quotes || {}).sort((a, b) => {
    const tA = new Date(a.createdAt || 0).getTime() || 0;
    const tB = new Date(b.createdAt || 0).getTime() || 0;
    return tB - tA;
  });
  return res.json({ ok: true, quotes: rows });
});

app.put('/api/admin/quotes/:docId', requireAdminSession, (req, res) => {
  const docId = String(req.params.docId || '').replace(/[^a-zA-Z0-9_\-]/g, '_').slice(0, 128);
  const store = readStore();
  if (!store.quotes[docId]) {
    return res.status(404).json({ ok: false, error: 'Quote not found.' });
  }
  const safeStatus = ['submitted', 'reviewed', 'quoted', 'closed'].includes(req.body?.status)
    ? req.body.status
    : 'reviewed';
  store.quotes[docId].status = safeStatus;
  store.quotes[docId].updatedAt = new Date().toISOString();
  writeStore(store);
  return res.json({ ok: true, quote: store.quotes[docId] });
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
