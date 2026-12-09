'use strict';

/* ---------- Config ---------- */
const DATA_FILE = 'placements.enc.json';
const KDF_ITERATIONS = 600000;          // PBKDF2-SHA256
const IDLE_LOCK_MS = 10 * 60 * 1000;    // auto-lock after 10 minutes idle
const KEEP_CHANGE_BACKUPS = 200;        // backups\ : one per save
const KEEP_DAILY_BACKUPS = 400;         // daily\   : one per day
const DEFAULT_SETTINGS = { targetHours: 315, contactMonths: 3, sickAllowance: 35, holidays: [] };

// Stored stages. "On placement" is worked out (Arranged + start date reached), not stored.
const STATUSES = ['No placement', 'Arranged', 'Completed'];
const STAGES = [
  { key: 'No placement', label: 'No placement yet', colour: '#e8890c' },
  { key: 'Arranged',     label: 'Arranged, not started', colour: '#8b5cf6' },
  { key: 'On placement', label: 'On placement', colour: '#10a374' },
  { key: 'Completed',    label: 'Completed', colour: '#3b82f6' },
];
const LEGACY_STATUS = { 'Withdrawn': 'No placement', 'Not started': 'No placement', 'Searching': 'No placement', 'Employer contacted': 'No placement', 'Awaiting paperwork': 'No placement', 'Confirmed': 'Arranged' };
const COLOUR = Object.fromEntries(STAGES.map(s => [s.key, s.colour]));
const STAGE_LABEL = Object.fromEntries(STAGES.map(s => [s.key, s.label]));
const DAY_NAMES = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const CLASS_PALETTE = ['#4f46e5', '#e11d48', '#0891b2', '#ca8a04', '#db2777', '#0d9488', '#65a30d', '#9333ea', '#ea580c', '#475569'];

/* ---------- State (memory only) ---------- */
let dir = null, key = null, db = null;
let kid = null;          // id of the current data key (changes when a user is removed)
let fileUsers = [];      // per-user key entries from the data file header
let me = null;           // signed-in account {id, email, initials}
let pendingLegacy = null; // data from an old single-password file, waiting to be converted
let dirty = false, saveTimer = null, saveChain = Promise.resolve(), idleTimer = null, lastSaved = null;
let knownModified = 0;   // lastModified of the data file as we last read or wrote it

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const uid = () => crypto.randomUUID();

/* ---------- Dates (local, YYYY-MM-DD strings) ---------- */
const pad = n => String(n).padStart(2, '0');
const isoOf = d => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
const dateOf = iso => { const [y, m, d] = iso.split('-').map(Number); return new Date(y, m - 1, d, 12); };
const todayISO = () => isoOf(new Date());
const addDays = (iso, n) => { const d = dateOf(iso); d.setDate(d.getDate() + n); return isoOf(d); };
const addMonths = (iso, n) => {
  const d = dateOf(iso), day = d.getDate();
  d.setDate(1); d.setMonth(d.getMonth() + n);
  d.setDate(Math.min(day, new Date(d.getFullYear(), d.getMonth() + 1, 0).getDate()));
  return isoOf(d);
};
const daysBetween = (a, b) => Math.round((dateOf(b) - dateOf(a)) / 864e5);
const fmtDate = (iso, year = false) => iso ? dateOf(iso).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', ...(year ? { year: 'numeric' } : {}) }) : '';
const fmtHours = n => (Math.round(n * 10) / 10).toLocaleString('en-GB');

/* ---------- Handle storage (IndexedDB holds only the folder handle, never student data) ---------- */
function idb() {
  return new Promise((res, rej) => {
    const r = indexedDB.open('wp-handles', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('h');
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}
async function idbGet(k) {
  const d = await idb();
  return new Promise((res, rej) => { const q = d.transaction('h').objectStore('h').get(k); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
}
async function idbSet(k, v) {
  const d = await idb();
  return new Promise((res, rej) => { const t = d.transaction('h', 'readwrite'); t.objectStore('h').put(v, k); t.oncomplete = res; t.onerror = () => rej(t.error); });
}

/* ---------- Crypto ---------- */
const te = new TextEncoder(), td = new TextDecoder();
function b64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

/*
  File format v2 (user accounts):
  - One random AES-GCM data key encrypts the data.
  - Each user has an RSA-OAEP key pair. The data key is wrapped with their public key;
    their private key is wrapped with a key derived from their password (PBKDF2-SHA256).
  - So any signed-in user can add a user or reset a password without knowing anyone else's,
    and removing a user means making a new data key and wrapping it for everyone left.
*/
const RSA = { name: 'RSA-OAEP', hash: 'SHA-256' };
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const normEmail = e => String(e || '').trim().toLowerCase();
const userId = async email => hex(await crypto.subtle.digest('SHA-256', te.encode('wp-user:' + normEmail(email))));
const newKid = () => hex(crypto.getRandomValues(new Uint8Array(8)));

async function passwordKey(pw, saltBytes, iterations, usages) {
  const base = await crypto.subtle.importKey('raw', te.encode(pw), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: saltBytes, iterations, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, usages);
}
const newDataKey = () => crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);

/* A user's key entry: a new key pair, private half locked by their password, data key wrapped for them. */
async function makeEntry(id, pw, dataKey) {
  const pair = await crypto.subtle.generateKey({ ...RSA, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) }, true, ['wrapKey', 'unwrapKey']);
  const sl = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const kek = await passwordKey(pw, sl, KDF_ITERATIONS, ['wrapKey', 'unwrapKey']);
  const priv = await crypto.subtle.wrapKey('pkcs8', pair.privateKey, kek, { name: 'AES-GCM', iv });
  const pub = await crypto.subtle.exportKey('spki', pair.publicKey);
  const dek = await crypto.subtle.wrapKey('raw', dataKey, pair.publicKey, RSA);
  return { id, iter: KDF_ITERATIONS, salt: b64(sl), iv: b64(iv), priv: b64(new Uint8Array(priv)), pub: b64(new Uint8Array(pub)), dek: b64(new Uint8Array(dek)) };
}
/* Unlock a user's entry with their password and return the data key. */
async function openEntry(entry, pw) {
  const kek = await passwordKey(pw, unb64(entry.salt), entry.iter, ['wrapKey', 'unwrapKey']);
  let priv;
  try { priv = await crypto.subtle.unwrapKey('pkcs8', unb64(entry.priv), kek, { name: 'AES-GCM', iv: unb64(entry.iv) }, RSA, false, ['unwrapKey']); }
  catch { throw new Error('Email or password is wrong.'); }
  return crypto.subtle.unwrapKey('raw', unb64(entry.dek), priv, RSA, { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
}
/* New data key, wrapped for every remaining user with their public key. */
async function rotateDataKey() {
  const k = await newDataKey();
  for (const u of fileUsers) {
    const pub = await crypto.subtle.importKey('spki', unb64(u.pub), RSA, false, ['wrapKey']);
    u.dek = b64(new Uint8Array(await crypto.subtle.wrapKey('raw', k, pub, RSA)));
  }
  key = k; kid = newKid();
}

async function encryptDb() {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, te.encode(JSON.stringify(db)));
  return JSON.stringify({ format: 'wp-enc-v2', kid, users: fileUsers, iv: b64(iv), ct: b64(new Uint8Array(ct)) });
}
function parseFile(text) {
  let f;
  try { f = JSON.parse(text); } catch { f = null; }
  if (!f || !['wp-enc-v1', 'wp-enc-v2'].includes(f.format)) throw new Error('That is not a placement data file.');
  return f;
}
async function decryptWith(f, k) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(f.iv) }, k, unb64(f.ct));
  return JSON.parse(td.decode(pt));
}
/* Open a data file. v2: email + password. v1 (old single password): password only, returns legacy. */
async function openFile(text, email, pw) {
  const f = parseFile(text);
  if (f.format === 'wp-enc-v1') {
    const k = await passwordKey(pw, unb64(f.salt), f.iter, ['decrypt']);
    try { return { legacy: true, data: await decryptWith(f, k) }; }
    catch { throw new Error('Wrong password.'); }
  }
  const id = await userId(email);
  const entry = f.users.find(u => u.id === id);
  if (!entry) { await passwordKey(pw, new Uint8Array(16), 1000, ['decrypt']); throw new Error('Email or password is wrong.'); }
  const k = await openEntry(entry, pw);
  return { id, key: k, kid: f.kid, users: f.users, data: await decryptWith(f, k) };
}

/* ---------- Files ---------- */
async function fileModified(d, name) {
  try { return (await (await d.getFileHandle(name)).getFile()).lastModified; }
  catch (e) { if (e.name === 'NotFoundError') return 0; throw e; }
}
class SaveConflict extends Error {}
async function readText(d, name) {
  try { return await (await (await d.getFileHandle(name)).getFile()).text(); }
  catch (e) { if (e.name === 'NotFoundError') return null; throw e; }
}
async function writeText(d, name, text) {
  const fh = await d.getFileHandle(name, { create: true });
  const w = await fh.createWritable();   // writes to a temp file, swapped in on close
  await w.write(text);
  await w.close();
}
async function prune(d, keep) {
  const names = [];
  for await (const [name, h] of d.entries()) if (h.kind === 'file' && name.startsWith('placements-')) names.push(name);
  names.sort();
  for (const n of names.slice(0, Math.max(0, names.length - keep))) await d.removeEntry(n);
  return Math.min(names.length, keep);
}
async function ensurePermission(h) {
  if (!h.queryPermission) return true;
  const opts = { mode: 'readwrite' };
  if (await h.queryPermission(opts) === 'granted') return true;
  return (await h.requestPermission(opts)) === 'granted';
}

/* ---------- Saving ---------- */
function changed() {
  db.meta.updated = new Date().toISOString();
  dirty = true;
  setStatus('Saving…', 'pending');
  clearTimeout(saveTimer);
  saveTimer = setTimeout(saveNow, 400);
  render();
}
function saveNow() {
  clearTimeout(saveTimer);
  saveChain = saveChain.then(doSave).catch(err => {
    dirty = true;
    if (err instanceof SaveConflict) return resolveConflict();
    setStatus('NOT SAVED: ' + err.message, 'error');
    alert('Saving to the data folder failed:\n\n' + err.message + '\n\nYour changes are still on screen. Check the folder is available (OneDrive running, drive connected), then make any change to retry, or use "Download encrypted backup".');
  });
  return saveChain;
}
async function doSave() {
  if (!dirty || !key) return;
  const onDisk = await fileModified(dir, DATA_FILE);
  if (knownModified && onDisk && onDisk !== knownModified) throw new SaveConflict('Someone else has saved changes');
  dirty = false;
  logChanges();
  const text = await encryptDb();
  await writeText(dir, DATA_FILE, text);
  knownModified = await fileModified(dir, DATA_FILE);
  const now = new Date();
  const stamp = now.toISOString().replace(/[:.]/g, '-').slice(0, 23);
  const backups = await dir.getDirectoryHandle('backups', { create: true });
  await writeText(backups, `placements-${stamp}.enc.json`, text);
  const daily = await dir.getDirectoryHandle('daily', { create: true });
  await writeText(daily, `placements-${todayISO()}.enc.json`, text);
  const nB = await prune(backups, KEEP_CHANGE_BACKUPS);
  const nD = await prune(daily, KEEP_DAILY_BACKUPS);
  lastSaved = now;
  setStatus('Saved to folder ' + now.toLocaleTimeString('en-GB'), 'ok');
  $('#s-backups').textContent = `${nB} change backups and ${nD} daily backups in the folder. Last saved ${now.toLocaleString('en-GB')}.`;
}
function setStatus(text, cls) {
  const el = $('#save-status');
  el.textContent = text;
  el.className = 'status ' + cls;
}
window.addEventListener('beforeunload', e => { if (dirty) { e.preventDefault(); e.returnValue = ''; } });

/* ---------- Lock screen ---------- */
function showLockPanel(which) {
  for (const id of ['unsupported', 'lock-choose', 'lock-unlock', 'lock-setup', 'lock-convert', 'lock-newpw']) $('#' + id).hidden = id !== which;
  $('#lock-msg').textContent = '';
  if (dir) { $('#unlock-folder').textContent = dir.name; $('#setup-folder').textContent = dir.name; }
  if (which === 'lock-unlock') $('#lock-unlock').email.value ||= localStorage.getItem('wp-email') || '';
  const first = $$(`#${which} input`).find(i => !i.value);
  if (first) first.focus();
}
async function boot() {
  if (!('showDirectoryPicker' in window)) return showLockPanel('unsupported');
  dir = await idbGet('dir').catch(() => null);
  showLockPanel(dir ? 'lock-unlock' : 'lock-choose');
}
async function chooseFolder() {
  try { dir = await window.showDirectoryPicker({ id: 'work-placements', mode: 'readwrite', startIn: 'documents' }); }
  catch (e) { if (e.name !== 'AbortError') $('#lock-msg').textContent = e.message; return; }
  await idbSet('dir', dir);
  const existing = await readText(dir, DATA_FILE);
  showLockPanel(existing === null ? 'lock-setup' : 'lock-unlock');
}
$('#btn-choose').onclick = chooseFolder;
$('#btn-change-folder').onclick = chooseFolder;
$('#btn-change-folder2').onclick = chooseFolder;

const lockMsg = t => { $('#lock-msg').textContent = t; };
const cleanInitials = v => String(v || '').replace(/[^A-Za-z]/g, '').toUpperCase().slice(0, 4);

$('#lock-unlock').onsubmit = async e => {
  e.preventDefault();
  const form = e.target;
  lockMsg('Signing in…');
  try {
    if (!await ensurePermission(dir)) return lockMsg('Access to the folder was not allowed.');
    const text = await readText(dir, DATA_FILE);
    if (text === null) return showLockPanel('lock-setup');
    const r = await openFile(text, form.email.value, form.pw.value);
    localStorage.setItem('wp-email', form.email.value.trim());
    if (r.legacy) {
      pendingLegacy = migrate(r.data);
      showLockPanel('lock-convert');
      $('#lock-convert').email.value = form.email.value.trim();
      form.pw.value = '';
      return;
    }
    key = r.key; kid = r.kid; fileUsers = r.users; db = migrate(r.data);
    me = db.accounts.find(a => a.id === r.id) || { id: r.id, email: form.email.value.trim(), initials: '?' };
    knownModified = await fileModified(dir, DATA_FILE);
    form.pw.value = '';
    if (me.mustChange) return showLockPanel('lock-newpw');
    startSession();
  } catch (err) {
    lockMsg(err.name === 'NotFoundError' ? 'The data folder can no longer be found. Choose it again.' : err.message);
  }
};

/* Start a new accounts file, either empty or from converted old data. */
async function createAccountsFile(form, data, note) {
  if (form.pw.value !== form.pw2.value) return lockMsg('Passwords do not match.');
  const initials = cleanInitials(form.initials.value);
  if (!initials) return lockMsg('Enter your initials.');
  lockMsg('Creating…');
  key = await newDataKey(); kid = newKid();
  const id = await userId(form.email.value);
  fileUsers = [await makeEntry(id, form.pw.value, key)];
  db = data;
  me = { id, email: form.email.value.trim(), initials, added: new Date().toISOString(), addedBy: initials };
  db.accounts = [me];
  addLog(note);
  localStorage.setItem('wp-email', me.email);
  form.reset();
  dirty = true;
  await saveNow();
  if (dirty) return;          // save failed: message already shown
  startSession();
}

$('#lock-setup').onsubmit = async e => {
  e.preventDefault();
  try {
    if (!await ensurePermission(dir)) return lockMsg('Access to the folder was not allowed.');
    if (await readText(dir, DATA_FILE) !== null) return showLockPanel('lock-unlock'); // never overwrite existing data
    knownModified = 0;
    await createAccountsFile(e.target, migrate({}), 'Created the data file');
  } catch (err) { lockMsg(err.message); }
};

$('#lock-convert').onsubmit = async e => {
  e.preventDefault();
  try {
    if (!pendingLegacy) return showLockPanel('lock-unlock');
    knownModified = await fileModified(dir, DATA_FILE);
    const d = pendingLegacy; pendingLegacy = null;
    await createAccountsFile(e.target, d, 'Switched to user accounts');
  } catch (err) { lockMsg(err.message); }
};

$('#lock-newpw').onsubmit = async e => {
  e.preventDefault();
  const form = e.target;
  if (form.pw.value !== form.pw2.value) return lockMsg('Passwords do not match.');
  try {
    lockMsg('Saving…');
    await setPassword(me.id, form.pw.value);
    me.mustChange = false;
    addLog('Set own password');
    form.reset();
    baseline = snapshot();
    dirty = true;
    await saveNow();
    startSession();
  } catch (err) { lockMsg(err.message); }
};

function startSession() {
  baseline = snapshot();
  openApp();
  if (db.meta.truncated) { delete db.meta.truncated; changed(); }
}

/* Replace (or add) a user's key entry with a new password. */
async function setPassword(id, pw) {
  const entry = await makeEntry(id, pw, key);
  const i = fileUsers.findIndex(u => u.id === id);
  if (i >= 0) fileUsers[i] = entry; else fileUsers.push(entry);
}

/* Decrypt a newer copy of the data file with the key already in memory. Null if we can't (key changed, or our account removed). */
async function decryptWithCurrentKey(text) {
  const f = parseFile(text);
  if (f.format !== 'wp-enc-v2' || f.kid !== kid || !f.users.some(u => u.id === me.id)) return null;
  const d = migrate(await decryptWith(f, key));
  return { d, users: f.users };
}

/* Someone else saved since we loaded. Keep a copy of ours, then let the user choose. */
async function resolveConflict() {
  setStatus('Not saved: someone else changed the data', 'error');
  download(`placements-my-unsaved-changes-${todayISO()}.enc.json`, await encryptDb(), 'application/json');
  const loadTheirs = confirm('Someone else saved changes to the data while you had it open.\n\n'
    + 'Your version has been downloaded as a backup file, so nothing is lost.\n\n'
    + 'OK: load their newer version (recommended), then redo your last change.\n'
    + 'Cancel: overwrite their changes with yours.');
  if (loadTheirs) return reloadFromDisk('Loaded the newer version.');
  // Overwrite the records, but keep their user accounts and change log.
  const theirs = await decryptWithCurrentKey(await readText(dir, DATA_FILE));
  if (!theirs) return reloadFromDisk();
  fileUsers = theirs.users;
  db.accounts = theirs.d.accounts;
  db.log = mergeLogs(theirs.d.log, db.log);
  knownModified = await fileModified(dir, DATA_FILE);
  dirty = true;
  saveNow();
}

/* Load the current file from the folder, e.g. after a colleague saved. */
async function reloadFromDisk(message) {
  try {
    const text = await readText(dir, DATA_FILE);
    const r = text && await decryptWithCurrentKey(text);
    if (!r) { alert('The data was locked with a new key (a user was removed or the file was replaced). Sign in again.'); dirty = false; return lock(); }
    db = r.d; fileUsers = r.users; dirty = false;
    me = db.accounts.find(a => a.id === me.id) || me;
    baseline = snapshot();
    knownModified = await fileModified(dir, DATA_FILE);
    $$('dialog[open]').forEach(x => { x.returnValue = ''; x.close(); });
    setStatus('Up to date ' + new Date().toLocaleTimeString('en-GB'), 'ok');
    render();
    if (message) toast(message);
  } catch (err) { setStatus('Could not reload: ' + err.message, 'error'); }
}

/* When you come back to the tab, pick up changes a colleague saved (only if you have none pending). */
async function checkForOthersChanges() {
  if (!db || !dir || dirty || $$('dialog[open]').length) return;
  const onDisk = await fileModified(dir, DATA_FILE).catch(() => 0);
  if (onDisk && knownModified && onDisk !== knownModified) reloadFromDisk('Loaded changes saved by someone else.');
}
window.addEventListener('focus', checkForOthersChanges);
document.addEventListener('visibilitychange', () => { if (!document.hidden) checkForOthersChanges(); });

async function lock() {
  if (dirty) await saveNow();
  key = null; db = null; kid = null; fileUsers = []; me = null; baseline = null; pendingLegacy = null; knownModified = 0;
  clearTimeout(idleTimer);
  for (const id of ['kpis', 'class-bars', 'alerts', 'hours-table', 'board', 'students-table', 'employers-table', 'classes-table', 'holidays-table', 'log-list', 'users-table', 'log-table'])
    $('#' + id).innerHTML = '';
  $$('dialog[open]').forEach(d => d.close());
  $('#toast').hidden = true;
  $('#app').hidden = true;
  $('#lock').hidden = false;
  showLockPanel(dir ? 'lock-unlock' : 'lock-choose');
}
$('#btn-lock').onclick = lock;

function resetIdle() {
  if (!key) return;
  clearTimeout(idleTimer);
  idleTimer = setTimeout(lock, IDLE_LOCK_MS);
}
['pointerdown', 'keydown', 'mousemove', 'wheel'].forEach(ev => document.addEventListener(ev, resetIdle, { passive: true }));

/* ---------- Data model ---------- */
// Data minimisation: a student is stored as first name + surname initial only.
const initialOf = v => (String(v ?? '').trim().split(/\s+/).pop() || '').charAt(0).toUpperCase();
const nameOf = s => `${s.firstName} ${s.lastName}`.trim();
const sortByName = (a, b) => nameOf(a).localeCompare(nameOf(b));
const classOrder = id => (db.classes.find(c => c.id === id)?.name ?? '\uffff');
const sortByClassName = (a, b) => classOrder(a.classId).localeCompare(classOrder(b.classId), 'en', { numeric: true }) || sortByName(a, b);

function migrate(d) {
  const now = new Date().toISOString();
  d.version = 3;
  d.meta ??= { created: now, updated: now };
  d.classes ??= []; d.students ??= []; d.employers ??= [];
  d.accounts ??= []; d.log ??= [];
  d.settings = { ...DEFAULT_SETTINGS, ...(d.settings ?? {}) };
  for (const e of d.employers) { e.contacts ??= []; delete e.hsChecked; }
  ensureClassColours(d);
  for (const st of d.students) {
    st.days ??= [];
    st.absences ??= [];
    st.extraDays ??= [];
    delete st.riskAssessment;
    st.status = LEGACY_STATUS[st.status] ?? (STATUSES.includes(st.status) ? st.status : 'No placement');
    const ini = initialOf(st.lastName);
    if (st.lastName !== ini) { st.lastName = ini; d.meta.truncated = true; }
  }
  return d;
}
const cls = id => db.classes.find(c => c.id === id);
const classColour = id => cls(id)?.colour || '#b9c0cc';
// Give every class a colour; new classes get the first palette colour not already used.
function ensureClassColours(d = db) {
  for (const c of d.classes) {
    if (c.colour) continue;
    const used = new Set(d.classes.map(x => x.colour).filter(Boolean));
    c.colour = CLASS_PALETTE.find(p => !used.has(p)) || CLASS_PALETTE[d.classes.indexOf(c) % CLASS_PALETTE.length];
  }
}
const className = id => cls(id)?.name ?? '—';
const employer = id => db.employers.find(e => e.id === id);
const targetFor = s => +(cls(s.classId)?.targetHours) || +db.settings.targetHours || 315;
const lastContact = e => e?.contacts?.length ? e.contacts.reduce((m, c) => c.date > m ? c.date : m, '') : '';
/* England & Wales bank holidays, worked out from the standard rules (no network needed).
   One-off extra days (e.g. a coronation) go in Settings > Other days off. */
function easterSunday(y) {            // Anonymous Gregorian algorithm
  const a = y % 19, b = Math.floor(y / 100), c = y % 100, d = Math.floor(b / 4), e = b % 4;
  const f = Math.floor((b + 8) / 25), g = Math.floor((b - f + 1) / 3), h = (19 * a + b - d - g + 15) % 30;
  const i = Math.floor(c / 4), k = c % 4, l = (32 + 2 * e + 2 * i - h - k) % 7, m = Math.floor((a + 11 * h + 22 * l) / 451);
  const month = Math.floor((h + l - 7 * m + 114) / 31), day = ((h + l - 7 * m + 114) % 31) + 1;
  return `${y}-${pad(month)}-${pad(day)}`;
}
const firstMonday = (y, m) => { const d = new Date(y, m - 1, 1, 12); d.setDate(1 + (8 - d.getDay()) % 7); return isoOf(d); };
const lastMonday = (y, m) => { const d = new Date(y, m, 0, 12); d.setDate(d.getDate() - (d.getDay() + 6) % 7); return isoOf(d); };
const MOVED = { 2020: { '2020-05-04': '2020-05-08' }, 2022: { '2022-05-30': '2022-06-02' } };   // VE Day 75, Platinum Jubilee
const EXTRA = { 2022: ['2022-06-03', '2022-09-19'], 2023: ['2023-05-08'] };                 // Jubilee, State Funeral, Coronation
const bhCache = new Map();
function bankHolidays(y) {
  if (bhCache.has(y)) return bhCache.get(y);
  const days = [];
  const ny = dateOf(`${y}-01-01`).getDay();
  days.push(ny === 6 ? `${y}-01-03` : ny === 0 ? `${y}-01-02` : `${y}-01-01`);
  const easter = easterSunday(y);
  days.push(addDays(easter, -2), addDays(easter, 1));
  days.push(firstMonday(y, 5), lastMonday(y, 5), lastMonday(y, 8));
  const xmas = dateOf(`${y}-12-25`).getDay();
  if (xmas === 6) days.push(`${y}-12-27`, `${y}-12-28`);       // Sat: Mon + Tue substitutes
  else if (xmas === 0) days.push(`${y}-12-26`, `${y}-12-27`);  // Sun: Boxing Day Mon, Christmas sub Tue
  else if (xmas === 5) days.push(`${y}-12-25`, `${y}-12-28`);  // Fri: Boxing Day sub Mon
  else days.push(`${y}-12-25`, `${y}-12-26`);
  const moved = MOVED[y] || {};
  const set = new Set(days.map(d => moved[d] || d).concat(EXTRA[y] || []));
  bhCache.set(y, set);
  return set;
}
const isBankHoliday = iso => bankHolidays(+iso.slice(0, 4)).has(iso);
const inHoliday = iso => isBankHoliday(iso) || db.settings.holidays.some(h => iso >= h.start && iso <= h.end);

/* Expected hours to date and projected date the target is reached, from the attendance pattern. */
function hoursFor(s, today = todayISO()) {
  const target = targetFor(s);
  const prior = +s.priorHours || 0;
  const hpd = +s.hoursPerDay || 0;
  const days = new Set((s.days || []).map(Number));
  const counting = ['Arranged', 'Completed'].includes(s.status);
  const out = { target, prior, expected: prior, finish: null, perWeek: days.size * hpd, complete: prior >= target, endShort: null, ready: false,
    sick: 0, sickCounted: 0, otherAbsent: 0, lost: 0, extra: 0 };
  if (!counting || !s.startDate || !days.size || !hpd) return out;
  out.ready = true;
  // Absences: sick hours count towards the target up to the allowance; anything over it, and other absences, are lost.
  const absent = new Map();
  for (const a of s.absences || []) {
    const cur = absent.get(a.date) || { sick: 0, other: 0 };
    cur[a.type === 'Sick' ? 'sick' : 'other'] += +a.hours || 0;
    absent.set(a.date, cur);
  }
  const extras = new Map((s.extraDays || []).map(x => [x.date, +x.hours || hpd]));
  const allowance = +db.settings.sickAllowance || 0;
  let sickUsed = 0;
  let total = prior, iso = s.startDate;
  const stop = s.endDate || addDays(s.startDate, 365 * 3);
  if (total >= target) out.finish = s.startDate;
  while (iso <= stop) {
    if (days.has(dateOf(iso).getDay()) && !inHoliday(iso)) {
      let worked = hpd;
      const a = absent.get(iso);
      if (a) {
        const sick = Math.min(a.sick, hpd), other = Math.min(a.other, hpd - sick);
        const counted = Math.min(sick, Math.max(0, allowance - sickUsed));
        sickUsed += sick;
        worked = hpd - sick - other + counted;
        if (iso <= today) { out.sick += sick; out.sickCounted += counted; out.otherAbsent += other; out.lost += sick - counted + other; }
      }
      total += worked;
      if (!out.finish && total >= target) out.finish = iso;
    } else if (extras.has(iso)) {               // worked on a day they don't normally attend
      total += extras.get(iso);
      if (iso <= today) out.extra += extras.get(iso);
      if (!out.finish && total >= target) out.finish = iso;
    }
    if (iso === today) out.expected = total;
    if (out.finish && iso >= today) break;
    iso = addDays(iso, 1);
  }
  if (s.startDate > today) out.expected = prior;
  else if (stop < today) out.expected = total;       // placement already ended
  if (!out.finish && s.endDate) out.endShort = target - total;
  out.complete = out.expected >= target;
  return out;
}

function stageOf(s, today = todayISO()) {
  if (s.status === 'Arranged' && s.startDate && s.startDate <= today) return 'On placement';
  return s.status;
}
const isActive = (s, today = todayISO()) => s.status === 'Arranged' && s.employerId && s.startDate && (!s.endDate || s.endDate >= addDays(today, -30));

/* Employer contact schedule: due N months after last contact, or after first active start if never contacted. */
function contactInfo(e, today = todayISO()) {
  if (!e) return null;
  const active = db.students.filter(s => s.employerId === e.id && isActive(s, today));
  if (!active.length) return null;
  const last = lastContact(e);
  const firstStart = active.map(s => s.startDate).sort()[0];
  const due = addMonths(last || firstStart, +db.settings.contactMonths || 3);
  const overdue = due <= today;
  return { active, last, due, overdue, soon: !overdue && daysBetween(today, due) <= 14 };
}

/* ---------- App shell ---------- */
let view = 'overview';
function openApp() {
  $('#lock').hidden = true;
  $('#app').hidden = false;
  $('#s-folder').textContent = dir.name;
  $('#who').textContent = me.initials;
  $('#who').title = 'Signed in as ' + me.email;
  $('#f-status').innerHTML = '<option value="">All stages</option>' + STAGES.map(s => `<option value="${esc(s.key)}">${esc(s.label)}</option>`).join('');
  $('#form-student').status.innerHTML = STATUSES.map(s => `<option value="${esc(s)}">${esc(s === 'No placement' ? 'No placement yet' : s === 'Arranged' ? 'Arranged (On placement once started)' : s)}</option>`).join('');
  setStatus(lastSaved ? 'Saved to folder ' + lastSaved.toLocaleTimeString('en-GB') : 'Unlocked', 'ok');
  resetIdle();
  showView('overview');
}
function showView(v) {
  view = v;
  $$('#tabs button').forEach(b => b.classList.toggle('active', b.dataset.view === v));
  $$('.view').forEach(s => s.hidden = s.id !== 'view-' + v);
  render();
}
$('#tabs').onclick = e => { const b = e.target.closest('button'); if (b) showView(b.dataset.view); };

function classOptions(sel, allLabel) {
  const cur = sel.value;
  sel.innerHTML = (allLabel ? `<option value="">${esc(allLabel)}</option>` : '') +
    db.classes.map(c => `<option value="${esc(c.id)}">${esc(c.name)}</option>`).join('');
  if ([...sel.options].some(o => o.value === cur)) sel.value = cur;
}

function render() {
  if (!db) return;
  ensureClassColours();
  classOptions($('#d-class'), 'All classes');
  classOptions($('#f-class'), 'All classes');
  if (view === 'overview') renderDashboard();
  if (view === 'students') renderStudents();
  if (view === 'employers') renderEmployers();
  if (view === 'settings') { renderSettings(); renderUsers(); renderLog(); }
  paint();
}
// Colours and widths are set through the CSSOM because the CSP forbids inline style attributes.
function paint() {
  $$('[data-c]').forEach(el => el.style.setProperty('--c', el.dataset.c));
  $$('[data-cc]').forEach(el => el.style.setProperty('--cc', el.dataset.cc));
  $$('[data-pct]').forEach(el => el.style.width = el.dataset.pct + '%');
  $$('[data-flex]').forEach(el => el.style.flex = el.dataset.flex);
}

/* ---------- Dashboard ---------- */
$('#d-class').onchange = render;

function goStudents(stage = '', classId = $('#d-class').value) {
  $('#f-class').value = classId;
  $('#f-status').value = stage;
  $('#f-search').value = '';
  showView('students');
}
const daysText = s => (s.days || []).map(Number).sort((a, b) => ((a + 6) % 7) - ((b + 6) % 7)).map(d => DAY_NAMES[d]).join(', ');
const isLate = (s, h) => s.status !== 'Completed' && h.ready && (!h.finish || (cls(s.classId)?.deadline && h.finish > cls(s.classId).deadline));

function renderDashboard() {
  const today = todayISO();
  const c = $('#d-class').value;
  const all = db.students.filter(s => !c || s.classId === c);
  const list = all;
  $('#dash-date').textContent = new Date().toLocaleDateString('en-GB', { weekday: 'long', day: 'numeric', month: 'long' });
  const targets = [...new Set(list.map(targetFor))];
  $('#target-note').textContent = targets.length === 1 ? `· ${targets[0]} hours required` : '';

  const H = new Map(all.map(s => [s.id, hoursFor(s, today)]));
  const count = Object.fromEntries(STAGES.map(st => [st.key, 0]));
  for (const s of all) count[stageOf(s, today)]++;
  const late = list.filter(s => ['Arranged'].includes(s.status) && isLate(s, H.get(s.id)));
  const contacts = db.employers.map(e => ({ e, i: contactInfo(e, today) }))
    .filter(x => x.i && (!c || x.i.active.some(s => s.classId === c)))
    .sort((a, b) => a.i.due.localeCompare(b.i.due));
  const due = contacts.filter(x => x.i.overdue);

  // KPI tiles
  const tiles = [
    ['On placement', count['On placement'], 'On placement', COLOUR['On placement']],
    ['Arranged', count['Arranged'], 'Arranged, not started', COLOUR['Arranged']],
    ['No placement', count['No placement'], 'No placement yet', COLOUR['No placement']],
    ['late', late.length, "Won't meet hours in time", '#e11d48'],
    ['contacts', due.length, 'Employer contacts due', '#f97316'],
    ['', list.length, 'Students' + (c ? ' in ' + className(c) : ''), '#4f46e5'],
  ];
  $('#kpis').innerHTML = tiles.map(([k, n, label, col]) =>
    `<button class="kpi" data-k="${esc(k)}" data-c="${col}"><b>${n}</b><span>${esc(label)}</span></button>`).join('');
  $$('#kpis .kpi').forEach(b => b.onclick = () => {
    const k = b.dataset.k;
    if (k === 'late' || k === 'contacts') return $('#alerts').scrollIntoView({ behavior: 'smooth', block: 'center' });
    goStudents(k);
  });

  // Placements table: arranged or on placement
  const rows = list.filter(s => s.status === 'Arranged').sort((a, b) => {
    const sa = stageOf(a, today), sb = stageOf(b, today);
    return sa === sb ? sortByClassName(a, b) : sa === 'On placement' ? -1 : 1;
  });
  $('#hours-table').innerHTML = rows.length ? `<table><thead><tr><th>Student</th><th>Employer</th><th>Attends</th><th>Started</th><th>Hours to date</th><th>Last contact</th></tr></thead><tbody>${
    rows.map(s => {
      const h = H.get(s.id), e = employer(s.employerId), lc = lastContact(e), ci = contactInfo(e, today);
      const started = s.startDate > today;
      const p = Math.min(100, Math.round(h.expected / h.target * 100));
      const lateRow = isLate(s, h);
      const finish = !h.ready ? '<span class="warn">Days or hours missing</span>'
        : h.finish ? (h.finish <= today ? 'Target reached' : `${h.target} by ${esc(fmtDate(h.finish, true))}`)
        : `<span class="error">${fmtHours(h.endShort ?? 0)} h short at end date</span>`;
      return `<tr class="click" data-id="${esc(s.id)}">
        <td class="cbar" data-cc="${esc(classColour(s.classId))}">${esc(nameOf(s))}<br><small class="muted">${esc(className(s.classId))}</small></td>
        <td>${esc(e?.name ?? '—')}${e ? `<br><small class="muted">${esc([e.contact, e.phone].filter(Boolean).join(' · '))}</small>` : ''}</td>
        <td>${esc(daysText(s)) || '—'}${+s.hoursPerDay ? `<br><small class="muted">${fmtHours(+s.hoursPerDay)} h a day</small>` : ''}</td>
        <td>${started ? `<span class="muted">Starts ${esc(fmtDate(s.startDate))}</span>` : esc(fmtDate(s.startDate, true)) || '—'}</td>
        <td class="prog-cell"><b>${fmtHours(h.expected)}</b> <span class="muted">/ ${h.target}</span>${+s.confirmedHours ? ` <small class="muted">(${fmtHours(+s.confirmedHours)} confirmed)</small>` : ''}${h.sick ? ` <small class="${h.lost ? 'warn' : 'muted'}">· ${fmtHours(h.sick)} h sick</small>` : ''}
          <div class="prog ${lateRow ? 'late' : ''}"><div data-pct="${p}"></div></div><small class="${lateRow ? 'error' : 'muted'}">${finish}</small></td>
        <td class="${ci?.overdue ? 'error' : ''}">${lc ? esc(fmtDate(lc)) : (e ? 'Never' : '—')}${ci?.overdue ? '<br><small>Due</small>' : ''}</td>
      </tr>`;
    }).join('')}</tbody></table>` : '<p class="muted">No placements arranged yet. Open a student, pick the employer, set the stage to Arranged and fill in start date, days and hours.</p>';
  $$('#hours-table tr[data-id]').forEach(tr => tr.onclick = () => editStudent(tr.dataset.id));

  // Needs attention: employer contacts first, then student issues
  const items = [];
  for (const { e, i } of due) items.push(`<li class="lv-contact"><button class="link" data-emp="${esc(e.id)}">${esc(e.name)}: contact due${i.last ? ` (last ${esc(fmtDate(i.last, true))})` : ' (never contacted)'}</button>
      <button class="small-btn" data-log="${esc(e.id)}">Contacted today</button></li>`);
  const yearAgoISO = addDays(today, -365), soonISO = addDays(today, 14);
  for (const s of list) {
    const name = nameOf(s), h = H.get(s.id), deadline = cls(s.classId)?.deadline;
    const add = (t, lv = 'admin') => items.push(`<li class="lv-${lv}"><button class="link" data-id="${esc(s.id)}">${esc(name)}: ${esc(t)}</button></li>`);
    if (s.status === 'Arranged') {
      if (!s.employerId) add('arranged but no employer set');
      if (!s.startDate || !s.days?.length || !+s.hoursPerDay) add('start date, days or hours missing');
      if (!s.parentConsent) add('placement agreement not signed');
      if (h.ready && h.endShort > 0) add(`ends ${fmtDate(s.endDate, true)}, ${fmtHours(h.endShort)} h short of ${h.target}`, 'crit');
      else if (h.ready && deadline && h.finish && h.finish > deadline) add(`reaches ${h.target} h on ${fmtDate(h.finish, true)}, after the ${fmtDate(deadline, true)} deadline`, 'crit');
      if (h.complete) add(`should have reached ${h.target} h. Check timesheets and mark Completed`, 'good');
      if (h.sick > (+db.settings.sickAllowance || 0)) add(`${fmtHours(h.sick)} h sick, over the ${db.settings.sickAllowance} h allowance. ${fmtHours(h.sick - db.settings.sickAllowance)} h to make up`, 'crit');
      if (+s.confirmedHours && h.ready && s.confirmedOn) {
        const exp = hoursFor(s, s.confirmedOn).expected;
        if (+s.confirmedHours < exp - 14) add(`${fmtHours(+s.confirmedHours)} h confirmed vs ${fmtHours(exp)} h expected by ${fmtDate(s.confirmedOn)}`, 'crit');
      }
    }
  }
  // One line per class for students still without a placement (the board lists them by name)
  for (const k of (c ? db.classes.filter(x => x.id === c) : db.classes)) {
    const n = list.filter(s => s.classId === k.id && s.status === 'No placement').length;
    if (!n || !k.deadline) continue;
    const weeks = Math.max(0, Math.floor(daysBetween(today, k.deadline) / 7));
    const perWeek = weeks ? Math.ceil(targetFor({ classId: k.id }) / weeks * 2) / 2 : null;
    items.push(`<li class="lv-crit"><button class="link" data-cls="${esc(k.id)}">${esc(k.name)}: ${n} with no placement. ${weeks} weeks to the ${esc(fmtDate(k.deadline, true))} deadline${perWeek ? `, so new placements need about ${fmtHours(perWeek)} h a week` : ''}</button></li>`);
  }
  const soonContacts = contacts.filter(x => x.i.soon);
  if (soonContacts.length) items.push(`<li class="muted">Coming up: ${soonContacts.map(x => `${esc(x.e.name)} ${esc(fmtDate(x.i.due))}`).join(', ')}</li>`);
  $('#alerts').innerHTML = items.join('') || '<li class="muted">Nothing outstanding.</li>';
  $$('#alerts [data-id]').forEach(b => b.onclick = () => editStudent(b.dataset.id));
  $$('#alerts [data-emp]').forEach(b => b.onclick = () => editEmployer(b.dataset.emp));
  $$('#alerts [data-cls]').forEach(b => b.onclick = () => goStudents('No placement', b.dataset.cls));
  $$('#alerts [data-log]').forEach(b => b.onclick = () => {
    const note = prompt('Contacted today. Any note? (optional)', '');
    if (note === null) return;
    employer(b.dataset.log).contacts.push({ id: uid(), date: today, note: note.trim() });
    changed();
  });

  // Progress by class
  const classes = c ? db.classes.filter(x => x.id === c) : db.classes;
  const barRow = (id, label, colour, ss, extra = '') => {
    const cc = {}; for (const s of ss) { const st = stageOf(s, today); cc[st] = (cc[st] || 0) + 1; }
    const placed = (cc['On placement'] || 0) + (cc['Arranged'] || 0) + (cc['Completed'] || 0);
    const segs = STAGES.filter(st => cc[st.key]).map(st =>
      `<div title="${esc(st.label)}: ${cc[st.key]}" data-stage="${esc(st.key)}" data-flex="${cc[st.key]}" data-c="${st.colour}">${cc[st.key]}</div>`).join('');
    return `<div class="bar-row ${extra}" data-class="${esc(id)}"><span class="label cbar" data-cc="${esc(colour)}">${esc(label)}</span>
      <div class="bar">${segs}</div><span class="num">${placed}/${ss.length} placed</span></div>`;
  };
  const allRow = !c && classes.length > 1 && db.students.length ? barRow('', 'All', '#1e1b4b', db.students, 'all-row') : '';
  $('#class-bars').innerHTML = classes.length
    ? allRow + classes.map(k => barRow(k.id, k.name, k.colour, db.students.filter(s => s.classId === k.id))).join('')
    : '<p class="muted">Import students to see progress by class.</p>';
  $$('#class-bars .bar-row').forEach(row => {
    row.querySelector('.label').onclick = () => goStudents('', row.dataset.class);
    row.querySelectorAll('[data-stage]').forEach(seg => seg.onclick = () => goStudents(seg.dataset.stage, row.dataset.class));
  });
  $('#legend').innerHTML = STAGES.map(s => `<span><i data-c="${s.colour}"></i>${esc(s.label)}</span>`).join('');

  // Stage board: drag cards between columns to change stage
  $('#class-legend').innerHTML = (c ? db.classes.filter(x => x.id === c) : db.classes)
    .map(k => `<span><i data-c="${esc(k.colour)}"></i>${esc(k.name)}</span>`).join('');
  const showClass = !c && db.classes.length > 1;
  $('#board').innerHTML = STAGES.map(st => {
    const ss = all.filter(s => stageOf(s, today) === st.key).sort(sortByClassName);
    const card = s => {
        const h = H.get(s.id), e = employer(s.employerId);
        const sub = [e?.name, st.key === 'On placement' && h.ready && `${fmtHours(h.expected)}/${h.target} h`,
          st.key === 'Arranged' && s.startDate && `starts ${fmtDate(s.startDate)}`].filter(Boolean).join(' · ');
        const todo = s.status === 'Arranged' ? missingDetails(s) : [];
        return `<div class="chip" data-cc="${esc(classColour(s.classId))}" draggable="true" tabindex="0" role="button" data-id="${esc(s.id)}">${esc(nameOf(s))}${sub ? `<small>${esc(sub)}</small>` : ''}${
          todo.length ? `<button class="complete" data-complete="${esc(s.id)}" title="Missing: ${esc(todo.join(', '))}">Complete details</button>` : ''}</div>`;
    };
    // One group per class, in class-name order
    const groups = [];
    for (const s of ss) {
      const g = groups[groups.length - 1];
      if (g && g.classId === s.classId) g.items.push(s); else groups.push({ classId: s.classId, items: [s] });
    }
    const body = !ss.length ? '<p class="drop-hint">Drop here</p>'
      : showClass ? groups.map(g => `<div class="grp"><div class="grp-head" data-cc="${esc(classColour(g.classId))}">${esc(className(g.classId))} <span>${g.items.length}</span></div><div class="cards">${g.items.map(card).join('')}</div></div>`).join('')
      : `<div class="cards">${ss.map(card).join('')}</div>`;
    return `<div class="col${st.key === 'No placement' ? ' wide' : ''}" data-c="${st.colour}" data-drop="${esc(st.key)}"><h4><span>${esc(st.label)}</span><span>${ss.length}</span></h4>${body}</div>`;
  }).join('');
  $$('#board .chip').forEach(card => {
    card.onclick = () => editStudent(card.dataset.id);
    card.onkeydown = ev => { if (ev.key === 'Enter' && ev.target === card) editStudent(card.dataset.id); };
    card.ondragstart = ev => { ev.dataTransfer.setData('text/plain', card.dataset.id); ev.dataTransfer.effectAllowed = 'move'; card.classList.add('dragging'); $('#board').classList.add('drag-on'); };
    card.ondragend = () => { card.classList.toggle('dragging', false); $('#board').classList.toggle('drag-on', false); $$('#board .col').forEach(x => x.classList.toggle('over', false)); };
  });
  $$('#board [data-complete]').forEach(btn => btn.onclick = ev => { ev.stopPropagation(); editStudent(btn.dataset.complete, 'placement'); });
  $$('#board .col').forEach(col => {
    col.ondragover = ev => { ev.preventDefault(); ev.dataTransfer.dropEffect = 'move'; col.classList.add('over'); };
    col.ondragleave = ev => { if (!col.contains(ev.relatedTarget)) col.classList.toggle('over', false); };
    col.ondrop = ev => { ev.preventDefault(); col.classList.toggle('over', false); moveStudent(ev.dataTransfer.getData('text/plain'), col.dataset.drop); };
  });
}

function missingDetails(s) {
  return [!s.employerId && 'employer', !s.startDate && 'start date', !s.days?.length && 'days', !+s.hoursPerDay && 'hours per day'].filter(Boolean);
}

/* Change a student's stage from the board. */
function moveStudent(id, target) {
  const s = db.students.find(x => x.id === id);
  if (!s) return;
  const today = todayISO();
  if (stageOf(s, today) === target) return;
  const before = { status: s.status, startDate: s.startDate };
  const name = nameOf(s);
  if (target === 'On placement') {
    if (s.startDate && s.startDate > today && !confirm(`${name} is due to start ${fmtDate(s.startDate, true)}. Change the start date to today?`)) return;
    if (!s.startDate || s.startDate > today) s.startDate = today;
    s.status = 'Arranged';
  } else if (target === 'Arranged') {
    if (s.startDate && s.startDate <= today) {
      if (!confirm(`${name} has a start date of ${fmtDate(s.startDate, true)}, which is why they show as On placement. Clear it so they show as not started?`)) return;
      s.startDate = '';
    }
    s.status = 'Arranged';
  } else {
    s.status = target;
  }
  s.updated = new Date().toISOString();
  changed();
  const needs = s.status === 'Arranged' && missingDetails(s).length > 0;
  toast(`${name} moved to ${STAGE_LABEL[target]}.`, [
    needs && ['Complete details', () => editStudent(id, 'placement')],
    ['Undo', () => { Object.assign(s, before); changed(); }],
  ].filter(Boolean));
}

let toastTimer = null;
function toast(text, actions = []) {
  const t = $('#toast');
  t.innerHTML = `<span>${esc(text)}</span>` + actions.map((x, i) => `<button data-i="${i}">${esc(x[0])}</button>`).join('');
  actions.forEach((x, i) => t.querySelector(`[data-i="${i}"]`).onclick = () => { t.hidden = true; x[1](); });
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, 10000);
}

/* ICS calendar reminders for Outlook: employer names only, no student data. */
$('#btn-ics').onclick = () => {
  const today = todayISO();
  const items = db.employers.map(e => ({ e, i: contactInfo(e, today) })).filter(x => x.i);
  if (!items.length) return alert('No active placements, so no contacts to schedule.');
  const icsEsc = t => String(t ?? '').replace(/[\\;,]/g, m => '\\' + m).replace(/\r?\n/g, '\\n');
  const stamp = new Date().toISOString().replace(/[-:]/g, '').slice(0, 15) + 'Z';
  const seq = Math.floor(Date.now() / 60000) % 2147483647;
  const lines = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//Work Placements//EN', 'CALSCALE:GREGORIAN', 'METHOD:PUBLISH'];
  for (const { e, i } of items) {
    const day = i.due < today ? today : i.due;
    lines.push('BEGIN:VEVENT', `UID:wp-contact-${e.id}@work-placements`, `DTSTAMP:${stamp}`, `SEQUENCE:${seq}`,
      `DTSTART;VALUE=DATE:${day.replace(/-/g, '')}`, `DTEND;VALUE=DATE:${addDays(day, 1).replace(/-/g, '')}`,
      `SUMMARY:${icsEsc('Placement check-in: ' + e.name)}`,
      `DESCRIPTION:${icsEsc([e.contact && 'Contact: ' + e.contact, e.phone && 'Phone: ' + e.phone, e.email && 'Email: ' + e.email, 'Log the contact in Work Placements afterwards.'].filter(Boolean).join('\n'))}`,
      'TRANSP:TRANSPARENT',
      'BEGIN:VALARM', 'ACTION:DISPLAY', 'DESCRIPTION:Placement check-in due', 'TRIGGER:-PT15H', 'END:VALARM',
      'END:VEVENT');
  }
  lines.push('END:VCALENDAR');
  download(`placement-contact-reminders-${today}.ics`, lines.join('\r\n'), 'text/calendar');
};

/* ---------- Students ---------- */
['#f-class', '#f-status'].forEach(s => $(s).onchange = render);
$('#f-search').oninput = render;

function renderStudents() {
  const c = $('#f-class').value, stage = $('#f-status').value, q = $('#f-search').value.trim().toLowerCase();
  const today = todayISO();
  const list = db.students.filter(s => {
    if (c && s.classId !== c) return false;
    if (stage && stageOf(s, today) !== stage) return false;
    if (q) {
      const hay = [s.studentNumber, s.firstName, s.lastName, s.notes, s.supervisor, employer(s.employerId)?.name].join(' ').toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  }).sort(sortByClassName);

  const el = $('#students-table');
  if (!db.classes.length && !db.students.length) { el.innerHTML = '<div class="empty">No students yet. Use Import students to paste your list.</div>'; return; }
  if (!list.length) { el.innerHTML = `<div class="empty">${db.students.length ? 'No students match.' : 'No students yet. Add one or import your list.'}</div>`; return; }
  const tick = b => b ? '<span class="yes">✔</span>' : '<span class="no">✗</span>';
  el.innerHTML = `<table><thead><tr><th>Name</th><th>Student no.</th><th>Class</th><th>Stage</th><th>Employer</th><th>Attends</th><th class="num">Hours</th><th>Agreement</th></tr></thead><tbody>${
    list.map(s => {
      const st = stageOf(s, today), h = hoursFor(s, today);
      return `<tr class="click" data-id="${esc(s.id)}"><td class="cbar" data-cc="${esc(classColour(s.classId))}">${esc(nameOf(s))}</td><td>${esc(s.studentNumber)}</td><td>${esc(className(s.classId))}</td>
      <td><span class="pill" data-c="${COLOUR[st]}">${esc(STAGE_LABEL[st])}</span></td><td>${esc(employer(s.employerId)?.name ?? '')}</td>
      <td>${esc(daysText(s))}</td><td class="num">${h.ready || h.prior ? `${fmtHours(h.expected)} / ${h.target}` : ''}</td>
      <td>${tick(s.parentConsent)}</td></tr>`;
    }).join('')}</tbody></table><p class="muted">${list.length} shown</p>`;
  $$('#students-table tr[data-id]').forEach(tr => tr.onclick = () => editStudent(tr.dataset.id));
}

function fillForm(form, obj) {
  for (const el of form.elements) {
    if (!el.name || el.type === 'file') continue;
    if (el.type === 'checkbox') el.checked = !!obj[el.name];
    else el.value = obj[el.name] ?? '';
  }
}
function readForm(form, obj) {
  for (const el of form.elements) {
    if (!el.name || el.type === 'file') continue;
    obj[el.name] = el.type === 'checkbox' ? el.checked : el.value.trim();
  }
  return obj;
}
const DAY_KEYS = [0, 1, 2, 3, 4, 5, 6];

function editStudent(id, focus) {
  if (!db.classes.length) { alert('Add a class in Settings first.'); return showView('settings'); }
  const dlg = $('#dlg-student'), form = $('#form-student');
  const existing = db.students.find(s => s.id === id);
  classOptions(form.classId);
  form.employerId.innerHTML = '<option value="">— none yet —</option>' +
    [...db.employers].sort((a, b) => a.name.localeCompare(b.name)).map(e => `<option value="${esc(e.id)}">${esc(e.name)}</option>`).join('');
  const base = existing ?? { status: 'No placement', classId: $('#f-class').value || $('#d-class').value || db.classes[0].id, days: [] };
  fillForm(form, base);
  for (const d of DAY_KEYS) form['d' + d].checked = (base.days || []).map(Number).includes(d);
  $('[data-title]', form).textContent = existing ? 'Edit student' : 'Add student';

  // Absences and extra days: edited as copies, kept on Save
  const absences = (base.absences ?? []).map(x => ({ ...x }));
  const extraDays = (base.extraDays ?? []).map(x => ({ ...x }));
  // Calendar clicks: placement day cycles worked -> sick -> absent -> worked; other days toggle an extra day
  $('#att-cal').onclick = e => {
    const cell = e.target.closest('[data-date]');
    if (!cell) return;
    const date = cell.dataset.date, hpd = +form.hoursPerDay.value || 0;
    if (cell.dataset.kind === 'sched') {
      const cur = absences.filter(x => x.date === date);
      const state = !cur.length ? 'worked' : cur.some(x => x.type === 'Sick') ? 'sick' : 'absent';
      for (const x of cur) absences.splice(absences.indexOf(x), 1);
      if (state === 'worked') absences.push({ id: uid(), date, type: 'Sick', hours: hpd });
      else if (state === 'sick') absences.push({ id: uid(), date, type: 'Other absence', hours: hpd });
    } else {
      const i = extraDays.findIndex(x => x.date === date);
      if (i >= 0) extraDays.splice(i, 1);
      else if (!hpd) return alert('Set hours per day first.');
      else extraDays.push({ date, hours: hpd });
    }
    preview();
  };
  $('#abs-date').value = todayISO();
  $('#abs-type').value = 'Sick';
  $('#abs-hours').value = base.hoursPerDay || '';
  const addAbsence = (date, type, hours) => {
    if (!date || !(+hours > 0)) return alert('Enter a date and the hours missed.');
    absences.push({ id: uid(), date, type, hours: +hours });
    preview();
  };
  $('#abs-add').onclick = () => addAbsence($('#abs-date').value, $('#abs-type').value, $('#abs-hours').value);
  $('#abs-sick-today').onclick = () => addAbsence(todayISO(), 'Sick', form.hoursPerDay.value || $('#abs-hours').value);
  $('#abs-sick-top').hidden = !existing || stageOf(base) !== 'On placement';
  $('#abs-sick-top').onclick = () => {
    addAbsence(todayISO(), 'Sick', form.hoursPerDay.value || $('#abs-hours').value);
    $('#absence-h').scrollIntoView({ block: 'start', behavior: 'smooth' });
  };

  // Live preview of hours and employer contact while editing
  const draft = () => {
    const s = readForm(form, { ...base });
    s.days = DAY_KEYS.filter(d => form['d' + d].checked);
    s.absences = absences;
    s.extraDays = extraDays;
    return s;
  };
  const preview = () => {
    const s = draft(), h = hoursFor(s), e = employer(s.employerId), lc = lastContact(e);
    $('#stu-contact').innerHTML = e ? `${esc([e.contact, e.phone, e.email].filter(Boolean).join(' · ')) || 'No contact details yet'}. Last contacted: ${lc ? esc(fmtDate(lc, true)) : 'never'}. <button type="button" class="link" id="stu-log">Log contact today</button>` : '';
    const lb = $('#stu-log');
    if (lb) lb.onclick = () => { e.contacts.push({ id: uid(), date: todayISO(), note: 'Re ' + nameOf(s) }); changed(); preview(); };
    const deadline = cls(s.classId)?.deadline;
    $('#stu-calc').innerHTML = !['Arranged', 'Completed'].includes(s.status) ? 'Hours are counted once the stage is Arranged.'
      : !h.ready ? 'Fill in start date, days and hours per day to work out expected hours.'
      : `<strong>${fmtHours(h.expected)} of ${h.target} hours</strong> expected to date (${fmtHours(h.perWeek)} h a week). ` +
        (h.finish ? `Reaches ${h.target} on <strong>${esc(fmtDate(h.finish, true))}</strong>${deadline && h.finish > deadline ? ` <span class="error">after the ${esc(fmtDate(deadline, true))} deadline</span>` : ''}.`
                  : `<span class="error">Won't reach ${h.target} before the end date (${fmtHours(h.endShort)} h short).</span>`);
    // Absence list and summary
    absences.sort((x, y) => y.date.localeCompare(x.date));
    const allowance = +db.settings.sickAllowance || 0;
    const sickAll = h.ready ? h.sick : absences.filter(x => x.type === 'Sick').reduce((t, x) => t + x.hours, 0);   // only days that count
    $('#abs-summary').innerHTML = absences.length
      ? `Sick: <strong>${fmtHours(sickAll)} h</strong> of ${allowance} h allowance${sickAll > allowance ? ` <span class="error">(${fmtHours(sickAll - allowance)} h over, to be made up)</span>` : ` (${fmtHours(allowance - sickAll)} h left)`}.` +
        (h.ready && h.lost ? ` ${fmtHours(h.lost)} h taken off expected hours so far.` : '')
      : 'No absences recorded.';
    if (h.ready && h.extra) $('#abs-summary').innerHTML += ` Extra days: <strong>${fmtHours(h.extra)} h</strong> added.`;
    renderAttendance(s);
    $('#abs-list').innerHTML = absences.map(x => `<li><strong>${esc(fmtDate(x.date, true))}</strong> ${esc(x.type)}, ${fmtHours(x.hours)} h
      ${s.days.length && !s.days.includes(dateOf(x.date).getDay()) ? '<span class="warn">(not an attendance day, ignored)</span>' : ''}
      ${isBankHoliday(x.date) ? '<span class="warn">(bank holiday, ignored)</span>' : ''}
      <button type="button" class="link" data-abs-rm="${esc(x.id)}">remove</button></li>`).join('');
    $$('#abs-list [data-abs-rm]').forEach(btn => btn.onclick = () => { absences.splice(absences.findIndex(x => x.id === btn.dataset.absRm), 1); preview(); });
  };
  form.oninput = preview;
  form.onchange = preview;
  preview();

  $('[data-delete]', form).hidden = !existing;
  $('[data-delete]', form).onclick = () => {
    if (!confirm(`Delete ${nameOf(existing)}? Use this when a student leaves or withdraws. The record is removed now; copies in the backups folder age out over time.`)) return;
    db.students = db.students.filter(s => s.id !== id);
    dlg.close('deleted'); changed();
  };
  dlg.onclose = () => {
    form.oninput = form.onchange = null;
    if (dlg.returnValue !== 'save') return;
    const s = readForm(form, existing ?? { id: uid(), created: new Date().toISOString() });
    s.days = DAY_KEYS.filter(d => s['d' + d]);
    for (const d of DAY_KEYS) delete s['d' + d];
    s.absences = absences;
    s.extraDays = extraDays.filter(x => x.date >= (s.startDate || ''));
    s.lastName = initialOf(s.lastName);
    s.updated = new Date().toISOString();
    if (!existing) db.students.push(s);
    changed();
  };
  dlg.returnValue = '';
  dlg.showModal();
  if (focus === 'placement') {
    const first = missingDetails(base)[0];
    const el = { employer: form.employerId, 'start date': form.startDate, days: form.d1, 'hours per day': form.hoursPerDay }[first] || form.employerId;
    $('#placement-h').scrollIntoView({ block: 'start' });
    el.focus();
  } else if (focus === 'absence') {
    $('#absence-h').scrollIntoView({ block: 'start' });
  }
}
$('#btn-add-student').onclick = () => editStudent(null);

/* Month calendars from the start date to today (or the end date), newest month last. */
function renderAttendance(s) {
  const el = $('#att-cal');
  const hpd = +s.hoursPerDay || 0, days = new Set((s.days || []).map(Number));
  if (!s.startDate || !days.size || !hpd) { el.innerHTML = '<p class="muted small">Set the start date, days and hours per day to see the calendar.</p>'; return; }
  const today = todayISO();
  const last = s.endDate && s.endDate < today ? s.endDate : today;
  if (s.startDate > today) { el.innerHTML = `<p class="muted small">The placement starts ${esc(fmtDate(s.startDate, true))}. Days can be marked once it has started.</p>`; return; }
  const abs = new Map();
  for (const a of s.absences || []) { const c = abs.get(a.date) || []; c.push(a); abs.set(a.date, c); }
  const extra = new Set((s.extraDays || []).map(x => x.date));
  const months = [];
  for (let m = dateOf(s.startDate.slice(0, 8) + '01'); isoOf(m) <= last; m = new Date(m.getFullYear(), m.getMonth() + 1, 1)) months.push(new Date(m));
  el.innerHTML = months.map(m => {
    const y = m.getFullYear(), mo = m.getMonth(), n = new Date(y, mo + 1, 0).getDate();
    const lead = (m.getDay() + 6) % 7;                       // Monday first
    let cells = '<span class="dn">M</span><span class="dn">T</span><span class="dn">W</span><span class="dn">T</span><span class="dn">F</span><span class="dn">S</span><span class="dn">S</span>' + '<span></span>'.repeat(lead);
    for (let d = 1; d <= n; d++) {
      const iso = isoOf(new Date(y, mo, d));
      if (iso < s.startDate || iso > last) { cells += `<span class="att-day off">${d}</span>`; continue; }
      const sched = days.has(dateOf(iso).getDay()) && !inHoliday(iso);
      if (sched) {
        const a = abs.get(iso) || [];
        const hrs = a.reduce((t, x) => t + (+x.hours || 0), 0);
        const st = !a.length ? 'worked' : a.some(x => x.type === 'Sick') ? 'sick' : 'absent';
        const part = a.length && hrs < hpd ? ` part" title="${esc(fmtDate(iso, true))}: ${fmtHours(hrs)} h ${st}` : `" title="${esc(fmtDate(iso, true))}: ${st}`;
        cells += `<button type="button" class="att-day ${st}${part}" data-date="${iso}" data-kind="sched">${d}</button>`;
      } else {
        const hol = inHoliday(iso) ? ' hol' : '';
        cells += `<button type="button" class="att-day ${extra.has(iso) ? 'extra' : 'none'}${hol}" data-date="${iso}" data-kind="other" title="${esc(fmtDate(iso, true))}${hol ? ' (bank holiday / day off)' : ''}${extra.has(iso) ? ': extra day worked' : ''}">${d}</button>`;
      }
    }
    return `<div class="att-month"><div class="att-mname">${esc(m.toLocaleDateString('en-GB', { month: 'long', year: 'numeric' }))}</div><div class="att-grid">${cells}</div></div>`;
  }).join('');
  el.scrollTop = el.scrollHeight;
}

/* ---------- Import ----------
   Whitelist: only the columns below are ever read. Anything else in the paste
   (personal email, phone, address...) is ignored and never stored. */
const IMPORT_COLUMNS = {
  studentNumber: /^student\s*(number|no\.?|id)$|^(adno|admission\s*no\.?|upn)$/i,
  fullName:      /^(student\s*)?name$|^full\s*name$/i,
  firstName:     /^(first|fore|given)\s*name$|^forename$/i,
  lastName:      /^(last|sur|family)\s*name$|^surname$/i,
  collegeEmail:  /^(college|school|student|work)\s*e-?mail$/i,
  className:     /^(class|group|tutor\s*group|form)$/i,
};
function parseTable(text) {
  const firstLines = text.split(/\r?\n/).filter(l => l.trim()).slice(0, 5).join('\n');
  const sep = firstLines.includes('\t') ? '\t' : ',';
  const rows = []; let row = [], cell = '', q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) {
      if (c === '"' && text[i + 1] === '"') { cell += '"'; i++; }
      else if (c === '"') q = false;
      else cell += c;
    } else if (c === '"' && cell === '') q = true;
    else if (c === sep) { row.push(cell); cell = ''; }
    else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++;
      row.push(cell); rows.push(row); row = []; cell = '';
    } else cell += c;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  return rows.map(r => r.map(c => c.trim())).filter(r => r.some(Boolean));
}
function analyseImport(text) {
  const rows = parseTable(text);
  const hi = rows.findIndex(r => r.some(c => Object.values(IMPORT_COLUMNS).some(rx => rx.test(c))));
  if (hi < 0) return { error: 'No header row found. It needs headings such as "Student Number" and "Student Name".' };
  const header = rows[hi], map = {}, kept = [], ignored = [];
  header.forEach((h, i) => {
    const field = Object.keys(IMPORT_COLUMNS).find(f => IMPORT_COLUMNS[f].test(h) && !(f in map));
    if (field) { map[field] = i; kept.push(['fullName', 'lastName'].includes(field) ? h + ' (surname cut to initial)' : h); }
    else if (h) ignored.push(h);
  });
  if (!('fullName' in map) && !('firstName' in map && 'lastName' in map)) return { error: 'Need a "Student Name" column, or "First name" and "Last name".' };
  const people = rows.slice(hi + 1).map(r => {
    const get = f => f in map ? (r[map[f]] ?? '').trim() : '';
    let firstName = get('firstName'), lastName = get('lastName');
    if (!firstName && !lastName) {
      const full = get('fullName').replace(/\s+/g, ' ');
      const cut = full.lastIndexOf(' ');
      firstName = cut > 0 ? full.slice(0, cut) : full;
      lastName = cut > 0 ? full.slice(cut + 1) : '';
    }
    lastName = initialOf(lastName);        // never keep the full surname
    return { studentNumber: get('studentNumber'), firstName, lastName, collegeEmail: get('collegeEmail'), className: get('className') };
  }).filter(p => p.firstName);
  return { people, kept, ignored, hasClass: 'className' in map };
}

$('#btn-import').onclick = () => {
  const dlg = $('#dlg-import'), form = $('#form-import'), preview = $('#import-preview');
  form.reset();
  classOptions(form.classId);
  form.classId.insertAdjacentHTML('beforeend', '<option value="__new">New class…</option>');
  if (!db.classes.length) form.classId.value = '__new';
  const update = () => {
    form.newClass.hidden = form.classId.value !== '__new';
    if (!form.csv.value.trim()) { preview.textContent = ''; return; }
    const a = analyseImport(form.csv.value);
    preview.innerHTML = a.error ? `<span class="error">${esc(a.error)}</span>` :
      `Found <strong>${a.people.length}</strong> students. Keeping: ${esc(a.kept.join(', '))}.` +
      (a.ignored.length ? ` <span class="warn">Ignoring and not storing: ${esc(a.ignored.join(', '))}.</span>` : '') +
      (a.hasClass ? ' Class taken from the file where given.' : '');
  };
  form.csv.oninput = update; form.classId.onchange = update;
  form.file.onchange = async () => { if (form.file.files[0]) { form.csv.value = await form.file.files[0].text(); update(); } };
  update();
  dlg.onclose = () => {
    try {
      if (dlg.returnValue !== 'import') return;
      const a = analyseImport(form.csv.value);
      if (a.error) return alert(a.error);
      const findOrMakeClass = name => {
        let c = db.classes.find(x => x.name.toLowerCase() === name.toLowerCase());
        if (!c) { c = { id: uid(), name }; db.classes.push(c); }
        return c.id;
      };
      let defaultClass = form.classId.value;
      if (defaultClass === '__new') {
        const n = form.newClass.value.trim();
        defaultClass = n ? findOrMakeClass(n) : '';
      }
      let added = 0, updated = 0, skipped = 0;
      for (const p of a.people) {
        const classId = p.className ? findOrMakeClass(p.className) : defaultClass;
        if (!classId) { skipped++; continue; }
        const match = db.students.find(s => p.studentNumber ? s.studentNumber === p.studentNumber
          : (!s.studentNumber && s.firstName.toLowerCase() === p.firstName.toLowerCase() && s.lastName === p.lastName));
        if (match) {
          Object.assign(match, { firstName: p.firstName, lastName: p.lastName, classId, updated: new Date().toISOString() });
          if (p.collegeEmail) match.collegeEmail = p.collegeEmail;
          updated++;
        } else {
          db.students.push({ id: uid(), studentNumber: p.studentNumber, firstName: p.firstName, lastName: p.lastName,
            collegeEmail: p.collegeEmail, classId, status: 'No placement', days: [], created: new Date().toISOString() });
          added++;
        }
      }
      if (added || updated) changed();
      alert(`Added ${added}, updated ${updated}.${skipped ? ` Skipped ${skipped}: choose a class.` : ''}`);
    } finally {
      form.reset();               // don't leave pasted data (incl. ignored columns) in the page
      preview.textContent = '';
    }
  };
  dlg.returnValue = '';
  dlg.showModal();
};

/* ---------- Employers ---------- */
$('#e-search').oninput = render;
function renderEmployers() {
  const today = todayISO();
  const q = $('#e-search').value.trim().toLowerCase();
  const list = db.employers.filter(e => !q || [e.name, e.sector, e.contact, e.postcode].join(' ').toLowerCase().includes(q))
    .sort((a, b) => a.name.localeCompare(b.name));
  const el = $('#employers-table');
  if (!list.length) { el.innerHTML = `<div class="empty">${db.employers.length ? 'No employers match.' : 'No employers yet.'}</div>`; return; }
  const yearAgoISO = addDays(today, -365);
  el.innerHTML = `<table><thead><tr><th>Employer</th><th>Contact</th><th>Phone / email</th><th>Last contacted</th><th>Next due</th><th class="num">Students</th></tr></thead><tbody>${
    list.map(e => {
      const n = db.students.filter(s => s.employerId === e.id).length;
      const ci = contactInfo(e, today), lc = lastContact(e);
      return `<tr class="click" data-id="${esc(e.id)}"><td>${esc(e.name)}<br><small class="muted">${esc(e.sector)}</small></td><td>${esc(e.contact)}</td>
        <td>${esc(e.phone)}${e.email ? '<br><small>' + esc(e.email) + '</small>' : ''}</td>
        <td>${lc ? esc(fmtDate(lc, true)) : '<span class="muted">Never</span>'}</td>
        <td class="${ci?.overdue ? 'error' : ci?.soon ? 'warn' : ''}">${ci ? esc(fmtDate(ci.due, true)) : '<span class="muted">No active placement</span>'}</td>
        <td class="num">${n}</td></tr>`;
    }).join('')}</tbody></table>`;
  $$('#employers-table tr[data-id]').forEach(tr => tr.onclick = () => editEmployer(tr.dataset.id));
}
function editEmployer(id) {
  const dlg = $('#dlg-employer'), form = $('#form-employer');
  const existing = db.employers.find(e => e.id === id);
  const contacts = (existing?.contacts ?? []).map(c => ({ ...c }));   // edited copy, kept on Save
  fillForm(form, existing ?? {});
  $('#log-date').value = todayISO();
  $('#log-note').value = '';
  const drawLog = () => {
    contacts.sort((a, b) => b.date.localeCompare(a.date));
    $('#log-list').innerHTML = contacts.length ? contacts.map(c =>
      `<li><strong>${esc(fmtDate(c.date, true))}</strong> ${esc(c.note)} <button type="button" class="link" data-rm="${esc(c.id)}">remove</button></li>`).join('')
      : '<li class="muted">No contacts logged yet.</li>';
    $$('#log-list [data-rm]').forEach(b => b.onclick = () => { contacts.splice(contacts.findIndex(c => c.id === b.dataset.rm), 1); drawLog(); });
  };
  drawLog();
  $('#log-add').onclick = () => {
    const date = $('#log-date').value;
    if (!date) return;
    contacts.push({ id: uid(), date, note: $('#log-note').value.trim() });
    $('#log-note').value = '';
    drawLog();
  };
  $('[data-title]', form).textContent = existing ? 'Edit employer' : 'Add employer';
  $('[data-delete]', form).hidden = !existing;
  $('[data-delete]', form).onclick = () => {
    const n = db.students.filter(s => s.employerId === id).length;
    if (!confirm(`Delete ${existing.name}?${n ? ` ${n} student(s) will be unlinked from it.` : ''}`)) return;
    db.employers = db.employers.filter(e => e.id !== id);
    db.students.forEach(s => { if (s.employerId === id) s.employerId = ''; });
    dlg.close('deleted'); changed();
  };
  dlg.onclose = () => {
    if (dlg.returnValue !== 'save') return;
    const e = readForm(form, existing ?? { id: uid(), created: new Date().toISOString() });
    e.contacts = contacts;
    if (!existing) db.employers.push(e);
    changed();
  };
  dlg.returnValue = '';
  dlg.showModal();
}
$('#btn-add-employer').onclick = () => editEmployer(null);

/* ---------- Settings ---------- */
function renderSettings() {
  const rules = $('#form-rules');
  if (document.activeElement?.form !== rules) {
    rules.targetHours.value = db.settings.targetHours;
    rules.contactMonths.value = db.settings.contactMonths;
    rules.sickAllowance.value = db.settings.sickAllowance;
  }

  const hol = [...db.settings.holidays].sort((a, b) => a.start.localeCompare(b.start));
  $('#holidays-table').innerHTML = hol.length ? `<table><thead><tr><th>Holiday</th><th>From</th><th>To</th><th class="num">Days</th><th></th></tr></thead><tbody>${
    hol.map(h => `<tr><td>${esc(h.label)}</td><td>${esc(fmtDate(h.start, true))}</td><td>${esc(fmtDate(h.end, true))}</td>
      <td class="num">${daysBetween(h.start, h.end) + 1}</td><td class="num"><button class="danger" data-hdel="${esc(h.id)}">Remove</button></td></tr>`).join('')
  }</tbody></table>` : '<p class="muted">None added.</p>';
  const t = todayISO(), y = +t.slice(0, 4);
  const upcoming = [...bankHolidays(y), ...bankHolidays(y + 1)].filter(d => d >= t).sort().slice(0, 8);
  $('#bank-holidays').textContent = 'Next bank holidays (skipped automatically): ' + upcoming.map(d => fmtDate(d, true)).join(', ') + '.';
  $$('[data-hdel]').forEach(b => b.onclick = () => { db.settings.holidays = db.settings.holidays.filter(h => h.id !== b.dataset.hdel); changed(); });

  const el = $('#classes-table');
  el.innerHTML = db.classes.length ? `<table><thead><tr><th>Colour</th><th>Class</th><th>Hours required</th><th>Hours due by</th><th class="num">Students</th><th></th></tr></thead><tbody>${
    [...db.classes].sort((a, b) => a.name.localeCompare(b.name)).map(c =>
      `<tr><td><input type="color" class="swatch" data-colour="${esc(c.id)}" value="${esc(c.colour)}" title="Class colour"></td><td>${esc(c.name)}</td>
      <td><input type="number" min="1" step="1" class="w6" data-target="${esc(c.id)}" value="${esc(c.targetHours ?? '')}" placeholder="${esc(db.settings.targetHours)}"></td>
      <td><input type="date" class="w10" data-deadline="${esc(c.id)}" value="${esc(c.deadline ?? '')}"></td>
      <td class="num">${db.students.filter(s => s.classId === c.id).length}</td>
      <td class="num"><button data-rename="${esc(c.id)}">Rename</button> <button class="danger" data-del="${esc(c.id)}">Delete</button></td></tr>`).join('')
  }</tbody></table><p class="muted small">Leave hours blank to use the default (${esc(db.settings.targetHours)}). Early Years Educator needs 750 and Dental Nursing 600.</p>` : '<p class="muted">No classes yet.</p>';
  $$('[data-target]', el).forEach(i => i.onchange = () => { const c = cls(i.dataset.target); if (i.value) c.targetHours = +i.value; else delete c.targetHours; changed(); });
  $$('[data-colour]', el).forEach(i => i.onchange = () => { cls(i.dataset.colour).colour = i.value; changed(); });
  $$('[data-deadline]', el).forEach(i => i.onchange = () => { cls(i.dataset.deadline).deadline = i.value; changed(); });
  $$('[data-rename]', el).forEach(b => b.onclick = () => {
    const c = cls(b.dataset.rename);
    const name = prompt('New name for ' + c.name, c.name);
    if (name && name.trim()) { c.name = name.trim(); changed(); }
  });
  $$('[data-del]', el).forEach(b => b.onclick = () => {
    const c = cls(b.dataset.del);
    const n = db.students.filter(s => s.classId === c.id).length;
    if (!confirm(`Delete class ${c.name}${n ? ` and its ${n} student record(s)` : ''}? This cannot be undone (except from a backup).`)) return;
    db.students = db.students.filter(s => s.classId !== c.id);
    db.classes = db.classes.filter(x => x.id !== c.id);
    changed();
  });
}
$('#form-rules').onsubmit = e => {
  e.preventDefault();
  db.settings.targetHours = +e.target.targetHours.value || 315;
  db.settings.contactMonths = +e.target.contactMonths.value || 3;
  db.settings.sickAllowance = e.target.sickAllowance.value === '' ? 35 : +e.target.sickAllowance.value;
  e.target.querySelector('button').blur();
  changed();
};
$('#form-holiday').onsubmit = e => {
  e.preventDefault();
  const f = e.target;
  if (f.end.value < f.start.value) return alert('The end date is before the start date.');
  db.settings.holidays.push({ id: uid(), label: f.label.value.trim(), start: f.start.value, end: f.end.value });
  f.reset();
  changed();
};
$('#form-class').onsubmit = e => {
  e.preventDefault();
  const name = e.target.name.value.trim();
  if (!name) return;
  if (db.classes.some(c => c.name.toLowerCase() === name.toLowerCase())) { alert('That class already exists.'); return; }
  db.classes.push({ id: uid(), name, deadline: e.target.deadline.value });
  e.target.reset();
  changed();
};

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = Object.assign(document.createElement('a'), { href: url, download: name });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
$('#btn-export-enc').onclick = async () => download(`placements-backup-${todayISO()}.enc.json`, await encryptDb(), 'application/json');

$('#btn-restore').onclick = () => $('#restore-file').click();
$('#restore-file').onchange = async e => {
  const file = e.target.files[0];
  e.target.value = '';
  if (!file) return;
  try {
    const f = parseFile(await file.text());
    let data;
    if (f.format === 'wp-enc-v2' && f.kid === kid) data = await decryptWith(f, key);
    else {
      const pw = prompt(f.format === 'wp-enc-v1'
        ? 'This backup is from before user accounts. Enter the password that was in use then:'
        : 'This backup uses an older key. Enter the password your account had when it was made:');
      if (!pw) return;
      const r = await openFile(JSON.stringify(f), me.email, pw);
      data = r.data;
    }
    const d = migrate(data);
    if (!confirm(`Replace the current student, employer and class records with this backup?\n\nBackup has ${d.students.length} students, ${d.employers.length} employers, last changed ${new Date(d.meta.updated).toLocaleString('en-GB')}.\n\nUser accounts and the change log are kept. The current data is already in the backups folder, so this can be undone.`)) return;
    delete d.meta.truncated;
    d.accounts = db.accounts; d.log = db.log;
    db = d;
    baseline = snapshot();       // log one line, not every difference
    addLog('Restored records from backup', file.name);
    changed();
    alert('Restored.');
  } catch (err) { alert(err.message); }
};

const csvCell = v => {
  let s = String(v ?? '');
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;            // stop Excel formula injection
  return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
};
$('#btn-export-csv').onclick = () => {
  if (!confirm('The CSV file will NOT be encrypted. Continue?')) return;
  const today = todayISO();
  const head = ['Student number', 'First name', 'Surname initial', 'College email', 'Class', 'Stage', 'Employer', 'Employer contact', 'Employer phone', 'Employer email',
    'Employer last contacted', 'Start', 'End', 'Days', 'Hours per day', 'Hours from earlier placements', 'Expected hours to date', 'Hours required', 'Projected to reach',
    'Sick hours', 'Other absence hours', 'Confirmed hours', 'Confirmed on', 'Supervisor', 'Supervisor phone', 'Supervisor email', 'Agreement signed', 'Notes'];
  const rows = [...db.students].sort(sortByName).map(s => {
    const e = employer(s.employerId), h = hoursFor(s, today);
    return [s.studentNumber, s.firstName, s.lastName, s.collegeEmail, className(s.classId), stageOf(s, today), e?.name, e?.contact, e?.phone, e?.email,
      lastContact(e), s.startDate, s.endDate, daysText(s), s.hoursPerDay, s.priorHours, h.ready || h.prior ? fmtHours(h.expected) : '', h.target, h.finish,
      h.sick || '', h.otherAbsent || '', s.confirmedHours, s.confirmedOn, s.supervisor, s.supervisorPhone, s.supervisorEmail, s.parentConsent ? 'Yes' : 'No', s.notes];
  });
  download(`placements-${today}.csv`, '﻿' + [head, ...rows].map(r => r.map(csvCell).join(',')).join('\r\n'), 'text/csv');
};

$('#form-password').onsubmit = async e => {
  e.preventDefault();
  const f = e.target;
  if (f.pw.value !== f.pw2.value) { alert('New passwords do not match.'); return; }
  try {
    const entry = fileUsers.find(u => u.id === me.id);
    await openEntry(entry, f.old.value);       // proves the current password
    await saveChain;
    await setPassword(me.id, f.pw.value);
    f.reset();
    addLog('Changed own password');
    changed();
    await saveNow();
    alert('Password changed.');
  } catch (err) { alert(err.message === 'Email or password is wrong.' ? 'Current password is wrong.' : err.message); }
};

$('#btn-wipe-students').onclick = () => {
  const n = db.students.length;
  if (!n) return alert('There are no student records.');
  const typed = prompt(`This deletes all ${n} student records. Employers, classes and holidays are kept.\n\nType DELETE to confirm.`);
  if (typed !== 'DELETE') return;
  db.students = [];
  changed();
};

boot();
