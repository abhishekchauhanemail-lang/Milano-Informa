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
  collection,
  query,
  where,
  orderBy,
  limit,
  onSnapshot,
  serverTimestamp
} from 'https://www.gstatic.com/firebasejs/11.6.0/firebase-firestore.js';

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
let adminApp = null;
let adminAuth = null;
let adminDb = null;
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
      void testConnection();
      return { app, auth, db, firebaseConfig };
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
      return { app: adminApp, auth: adminAuth, db: adminDb, firebaseConfig };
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
    if (!res.ok) return { ok: false };
    return await res.json();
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

export function buildAll54Procedures(existingMap = {}) {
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
        serverSnapshot = {
          uid,
          email,
          displayName,
          photoURL,
          role: admin ? 'admin' : (data.role === 'admin' ? 'admin' : 'client'),
          currentPhase: Math.max(1, Math.min(6, Math.trunc(Number(data.currentPhase) || 1))),
          completedCount: Math.max(0, Math.min(54, Math.trunc(Number(data.completedCount) || 0))),
          statusFlag: ['Active', 'Blocked', 'Completed'].includes(data.statusFlag) ? data.statusFlag : 'Active',
          downloadedTemplates: sanitizeDownloadedTemplates(data.downloadedTemplates),
          activatedLevels: sanitizeActivatedLevels(data.activatedLevels),
          procedures: buildAll54Procedures(data.procedures)
        };
      }
      await postTrackingSnapshotToServer(user, serverSnapshot);
      return { ok: true };
    } catch (err) {
      await postTrackingSnapshotToServer(user, serverSnapshot);
      try {
        handleFirestoreError(err, OperationType.WRITE, path);
      } catch (wrapped) {
        return { ok: false, error: wrapped };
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
  try {
    const ref = doc(db, 'users', safeUid);
    let snap = await getDoc(ref);
    if (!snap.exists() && auth?.currentUser?.uid === safeUid) {
      await ensureUserTrackingSynced(auth.currentUser);
      snap = await getDoc(ref);
    }
    if (!snap.exists()) return { ok: false, error: 'User profile not found in Firestore' };

    const data = snap.data() || {};
    const procedures = buildAll54Procedures(data.procedures);
    const downloadedTemplates = sanitizeDownloadedTemplates(data.downloadedTemplates);
    const activatedLevels = sanitizeActivatedLevels(data.activatedLevels);

    const unlockedProcId = /^#[0-9]{2}$/.test(String(opts.unlockedProcId || '')) ? String(opts.unlockedProcId) : '';
    const downloadedProcId = /^#[0-9]{2}$/.test(String(opts.downloadedProcId || '')) ? String(opts.downloadedProcId) : '';
    const activeProcId = /^#[0-9]{2}$/.test(String(opts.activeProcId || '')) ? String(opts.activeProcId) : '';
    const plan = String(opts.plan || '').trim().toLowerCase();

    if (plan === 'base' || plan === 'pro') {
      const levelKey = `level2_${plan}`;
      if (!activatedLevels.includes(levelKey)) activatedLevels.push(levelKey);
    }
    if (unlockedProcId) {
      const singleKey = `level2_single:${unlockedProcId}`;
      if (!activatedLevels.includes(singleKey)) activatedLevels.push(singleKey);
      if (procedures[unlockedProcId].status === 'not_started') {
        procedures[unlockedProcId].status = 'in_progress';
      }
    }
    if (downloadedProcId) {
      if (!downloadedTemplates.includes(downloadedProcId)) {
        downloadedTemplates.push(downloadedProcId);
      }
      if (procedures[downloadedProcId].status !== 'blocked') {
        procedures[downloadedProcId].status = 'completed';
      }
    }
    if (activeProcId && Number(opts.checklistTotalCount) > 0) {
      const done = Number(opts.checklistDoneCount) || 0;
      const total = Number(opts.checklistTotalCount) || 0;
      if (done >= total && procedures[activeProcId].status !== 'blocked') {
        procedures[activeProcId].status = 'completed';
      } else if (done > 0 && procedures[activeProcId].status === 'not_started') {
        procedures[activeProcId].status = 'in_progress';
      }
    }

    const completedCount = Object.values(procedures).filter((v) => v.status === 'completed').length;
    const hasBlocked = Object.values(procedures).some((v) => v.status === 'blocked');
    const statusFlag = hasBlocked ? 'Blocked' : (completedCount >= 54 ? 'Completed' : 'Active');

    const focusProcId = downloadedProcId || unlockedProcId || activeProcId;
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
    if (currentUser && currentUser.uid === safeUid) {
      await postTrackingSnapshotToServer(currentUser, {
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
      activatedLevels
    };
  } catch (err) {
    const currentUser = auth?.currentUser;
    if (currentUser && currentUser.uid === safeUid) {
      const unlockedProcId = /^#[0-9]{2}$/.test(String(opts.unlockedProcId || '')) ? String(opts.unlockedProcId) : '';
      const downloadedProcId = /^#[0-9]{2}$/.test(String(opts.downloadedProcId || '')) ? String(opts.downloadedProcId) : '';
      const activeProcId = /^#[0-9]{2}$/.test(String(opts.activeProcId || '')) ? String(opts.activeProcId) : '';
      const plan = String(opts.plan || '').trim().toLowerCase();
      const activatedLevels = [];
      if (plan === 'base' || plan === 'pro') activatedLevels.push(`level2_${plan}`);
      if (unlockedProcId) activatedLevels.push(`level2_single:${unlockedProcId}`);
      const downloadedTemplates = downloadedProcId ? [downloadedProcId] : [];
      const procedures = {};
      if (unlockedProcId) procedures[unlockedProcId] = { status: 'in_progress', note: '' };
      if (downloadedProcId) procedures[downloadedProcId] = { status: 'completed', note: '' };
      if (activeProcId && Number(opts.checklistTotalCount) > 0) {
        const done = Number(opts.checklistDoneCount) || 0;
        const total = Number(opts.checklistTotalCount) || 0;
        if (done >= total) procedures[activeProcId] = { status: 'completed', note: '' };
        else if (done > 0) procedures[activeProcId] = { status: 'in_progress', note: '' };
      }
      const focusProcId = downloadedProcId || unlockedProcId || activeProcId;
      await postTrackingSnapshotToServer(currentUser, {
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
      return { ok: false, error: wrapped };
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
  const docId = `qt_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
  const path = `quoteRequests/${docId}`;
  const payload = {
    uid: String(uid).slice(0, 128),
    ref: safeRef,
    procId: /^#[0-9]{2}$/.test(raw.procId) ? raw.procId : '#01',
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
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp()
  };
  try {
    await setDoc(doc(db, 'quoteRequests', docId), payload);
    if (auth?.currentUser && auth.currentUser.uid === payload.uid) {
      await postQuoteSnapshotToServer(auth.currentUser, { docId, ...payload });
    }
    return { docId, ...payload };
  } catch (err) {
    if (auth?.currentUser && auth.currentUser.uid === payload.uid) {
      await postQuoteSnapshotToServer(auth.currentUser, { docId, ...payload });
    }
    handleFirestoreError(err, OperationType.CREATE, path);
  }
}

export async function loadUserQuoteRequests(uid) {
  await initFirebase();
  if (!uid) return [];
  const path = 'quoteRequests';
  try {
    const q = query(
      collection(db, 'quoteRequests'),
      where('uid', '==', uid),
      limit(25)
    );
    const snap = await getDocs(q);
    return snap.docs
      .map((d) => ({ docId: d.id, ...d.data() }))
      .sort((a, b) => (b.createdAt?.seconds || 0) - (a.createdAt?.seconds || 0));
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, path);
  }
}

export async function loadAdminQuoteRequests() {
  await initAdminPanelFirebase();
  const targetDb = adminDb || db;
  const path = 'quoteRequests';
  try {
    const q = query(collection(targetDb, 'quoteRequests'), limit(50));
    const snap = await getDocs(q);
    return snap.docs
      .map((d) => ({ docId: d.id, ...d.data() }))
      .sort((a, b) => (b.createdAt?.seconds || 0) - (a.createdAt?.seconds || 0));
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, path);
  }
}

export async function updateAdminQuoteStatus(quoteId, status) {
  await initAdminPanelFirebase();
  const targetDb = adminDb || db;
  const safeStatus = ['submitted', 'reviewed', 'quoted', 'closed'].includes(status) ? status : 'reviewed';
  const path = `quoteRequests/${quoteId}`;
  try {
    await updateDoc(doc(targetDb, 'quoteRequests', quoteId), {
      status: safeStatus,
      updatedAt: serverTimestamp()
    });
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
  const cleanProcedures = buildAll54Procedures(record.procedures);
  const completedCount = Object.values(cleanProcedures).filter((v) => v.status === 'completed').length;
  const hasBlocked = Object.values(cleanProcedures).some((v) => v.status === 'blocked');
  const statusFlag = ['Active', 'Blocked', 'Completed'].includes(record.statusFlag)
    ? record.statusFlag
    : (hasBlocked ? 'Blocked' : (completedCount >= 54 ? 'Completed' : 'Active'));
  const currentPhase = Math.max(1, Math.min(6, Math.trunc(Number(record.currentPhase) || 1)));
  const roleRaw = String(record.role || '').trim().toLowerCase();
  const role = roleRaw === 'admin' ? 'admin' : 'client';
  const email = String(record.email || '').trim().slice(0, 254);
  const displayName = (String(record.displayName || record.name || email || 'Client').trim() || 'Client').slice(0, 120);
  const photoURL = String(record.photoURL || '').trim().slice(0, 512);
  const downloadedTemplates = sanitizeDownloadedTemplates(record.downloadedTemplates);
  const activatedLevels = sanitizeActivatedLevels(record.activatedLevels);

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
    headers: getAdminApiHeaders(),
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
    headers: getAdminApiHeaders({ 'Content-Type': 'application/json' }),
    credentials: 'include',
    body: JSON.stringify(record || {})
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.ok) throw new Error(data.error || 'Unable to save admin user');
  return data.user;
}

export async function loadAdminQuotesFromApi() {
  const res = await fetch('/api/admin/quotes', {
    headers: getAdminApiHeaders(),
    credentials: 'include'
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.ok) throw new Error(data.error || 'Unable to load admin quotes');
  return data.quotes || [];
}

export async function updateAdminQuoteStatusApi(docId, status) {
  const res = await fetch(`/api/admin/quotes/${encodeURIComponent(docId)}`, {
    method: 'PUT',
    headers: getAdminApiHeaders({ 'Content-Type': 'application/json' }),
    credentials: 'include',
    body: JSON.stringify({ status })
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.ok) throw new Error(data.error || 'Unable to update quote status');
  return data.quote;
}

export async function publishPublicTariffsToApi(overrides) {
  const res = await fetch('/api/admin/tariffs', {
    method: 'PUT',
    headers: getAdminApiHeaders({ 'Content-Type': 'application/json' }),
    credentials: 'include',
    body: JSON.stringify({ overrides })
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.ok) throw new Error(data.error || 'Unable to save tariffs');
  return data.overrides;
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
