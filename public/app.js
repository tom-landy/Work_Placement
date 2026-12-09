'use strict';

/* ---------- Config ---------- */
const DATA_FILE = 'placements.enc.json';
const KDF_ITERATIONS = 600000;          // PBKDF2-SHA256, OWASP 2023 guidance
const IDLE_LOCK_MS = 10 * 60 * 1000;    // auto-lock after 10 minutes idle
const KEEP_CHANGE_BACKUPS = 200;        // backups\ : one per save
const KEEP_DAILY_BACKUPS = 400;         // daily\   : one per day

// Stored statuses. "On placement" is not stored: it is Confirmed + today within the dates.
const STATUSES = ['Not started', 'Searching', 'Employer contacted', 'Awaiting paperwork', 'Confirmed', 'Completed', 'Withdrawn'];
const STAGES = [
  { key: 'Not started',        colour: '#8d96a7' },
  { key: 'Searching',          colour: '#d98b00' },
  { key: 'Employer contacted', colour: '#c26a1b' },
  { key: 'Awaiting paperwork', colour: '#7a55d1' },
  { key: 'Confirmed',          colour: '#2a8a57' },
  { key: 'On placement',       colour: '#0f6b3a' },
  { key: 'Completed',          colour: '#2456c9' },
  { key: 'Withdrawn',          colour: '#b3261e' },
];
const COLOUR = Object.fromEntries(STAGES.map(s => [s.key, s.colour]));

/* ---------- State (memory only) ---------- */
let dir = null;        // FileSystemDirectoryHandle for the data folder
let key = null;        // AES-GCM CryptoKey, non-extractable
let salt = null;
let kdfIter = KDF_ITERATIONS;
let db = null;         // decrypted data
let dirty = false;
let saveTimer = null;
let saveChain = Promise.resolve();
let idleTimer = null;
let lastSaved = null;

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const uid = () => crypto.randomUUID();
const todayISO = () => new Date().toLocaleDateString('en-CA'); // YYYY-MM-DD local
const fmtDate = d => d ? new Date(d + 'T00:00').toLocaleDateString('en-GB', { day: 'numeric', month: 'short' }) : '';

/* ---------- Handle storage (IndexedDB holds only the folder handle, never pupil data) ---------- */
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

async function deriveKey(pw, saltBytes, iterations) {
  const base = await crypto.subtle.importKey('raw', te.encode(pw), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: saltBytes, iterations, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function encryptDb() {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, te.encode(JSON.stringify(db)));
  return JSON.stringify({ format: 'wp-enc-v1', kdf: 'PBKDF2-SHA256', iter: kdfIter, salt: b64(salt), iv: b64(iv), ct: b64(new Uint8Array(ct)) });
}
async function decryptText(text, pw) {
  let f;
  try { f = JSON.parse(text); } catch { throw new Error('That is not a placement data file.'); }
  if (f.format !== 'wp-enc-v1') throw new Error('That is not a placement data file.');
  const s = unb64(f.salt);
  const k = await deriveKey(pw, s, f.iter);
  let pt;
  try { pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(f.iv) }, k, unb64(f.ct)); }
  catch { throw new Error('Wrong password.'); }
  return { data: JSON.parse(td.decode(pt)), key: k, salt: s, iter: f.iter };
}

/* ---------- Files ---------- */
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
async function listBackups(d) {
  const names = [];
  for await (const [name, h] of d.entries()) if (h.kind === 'file' && name.startsWith('placements-')) names.push(name);
  return names.sort();
}
async function prune(d, keep) {
  const names = await listBackups(d);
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
    setStatus('NOT SAVED: ' + err.message, 'error');
    alert('Saving to the data folder failed:\n\n' + err.message + '\n\nYour changes are still on screen. Check the folder is available (OneDrive running, drive connected), then make any change to retry, or use "Download encrypted backup".');
  });
  return saveChain;
}
async function doSave() {
  if (!dirty || !key) return;
  dirty = false;
  const text = await encryptDb();
  await writeText(dir, DATA_FILE, text);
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
  const sb = $('#s-backups');
  if (sb) sb.textContent = `${nB} change backups and ${nD} daily backups in the folder. Last saved ${now.toLocaleString('en-GB')}.`;
}
function setStatus(text, cls) {
  const el = $('#save-status');
  el.textContent = text;
  el.className = 'status ' + cls;
}
window.addEventListener('beforeunload', e => { if (dirty) { e.preventDefault(); e.returnValue = ''; } });

/* ---------- Lock screen ---------- */
function showLockPanel(which) {
  for (const id of ['unsupported', 'lock-choose', 'lock-unlock', 'lock-setup']) $('#' + id).hidden = id !== which;
  $('#lock-msg').textContent = '';
  if (dir) { $('#unlock-folder').textContent = dir.name; $('#setup-folder').textContent = dir.name; }
  const pw = $(`#${which} input[type=password]`);
  if (pw) pw.focus();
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

$('#lock-unlock').onsubmit = async e => {
  e.preventDefault();
  const form = e.target, msg = $('#lock-msg');
  msg.textContent = 'Unlocking…';
  try {
    if (!await ensurePermission(dir)) { msg.textContent = 'Access to the folder was not allowed.'; return; }
    const text = await readText(dir, DATA_FILE);
    if (text === null) return showLockPanel('lock-setup');
    const r = await decryptText(text, form.pw.value);
    key = r.key; salt = r.salt; kdfIter = r.iter; db = migrate(r.data);
    form.reset();
    openApp();
    if (db.meta.truncated) { delete db.meta.truncated; changed(); }
  } catch (err) {
    msg.textContent = err.name === 'NotFoundError' ? 'The data folder can no longer be found. Choose it again.' : err.message;
  }
};

$('#lock-setup').onsubmit = async e => {
  e.preventDefault();
  const form = e.target, msg = $('#lock-msg');
  if (form.pw.value !== form.pw2.value) { msg.textContent = 'Passwords do not match.'; return; }
  try {
    if (!await ensurePermission(dir)) { msg.textContent = 'Access to the folder was not allowed.'; return; }
    if (await readText(dir, DATA_FILE) !== null) return showLockPanel('lock-unlock'); // never overwrite existing data
    msg.textContent = 'Creating…';
    salt = crypto.getRandomValues(new Uint8Array(16));
    kdfIter = KDF_ITERATIONS;
    key = await deriveKey(form.pw.value, salt, kdfIter);
    db = newDb();
    form.reset();
    dirty = true;
    await saveNow();
    openApp();
  } catch (err) { msg.textContent = err.message; }
};

async function lock() {
  if (dirty) await saveNow();
  key = null; db = null; salt = null;
  clearTimeout(idleTimer);
  for (const id of ['kpis', 'working-today', 'alerts', 'class-bars', 'board', 'students-table', 'employers-table', 'classes-table']) $('#' + id).innerHTML = '';
  $$('dialog[open]').forEach(d => d.close());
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

/* ---------- Data ---------- */
function newDb() {
  const now = new Date().toISOString();
  return { version: 1, meta: { created: now, updated: now }, classes: [], students: [], employers: [] };
}
function migrate(d) {
  d.classes ??= []; d.students ??= []; d.employers ??= []; d.meta ??= {};
  for (const st of d.students) {
    const ini = initialOf(st.lastName);
    if (st.lastName !== ini) { st.lastName = ini; d.meta.truncated = true; }
  }
  return d;
}
const className = id => db.classes.find(c => c.id === id)?.name ?? '—';
const employer = id => db.employers.find(e => e.id === id);
// Data minimisation: a student is stored as first name + surname initial only.
const initialOf = v => (String(v ?? '').trim().split(/\s+/).pop() || '').charAt(0).toUpperCase();
const nameOf = s => `${s.firstName} ${s.lastName}`.trim();
const sortByName = (a, b) => (a.firstName + ' ' + a.lastName).localeCompare(b.firstName + ' ' + b.lastName);

function stageOf(s, today = todayISO()) {
  if (s.status === 'Confirmed' && s.startDate && s.startDate <= today && (!s.endDate || s.endDate >= today)) return 'On placement';
  return s.status;
}

/* ---------- App shell ---------- */
let view = 'overview';
function openApp() {
  $('#lock').hidden = true;
  $('#app').hidden = false;
  $('#s-folder').textContent = dir.name;
  fillStaticSelects();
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

function fillStaticSelects() {
  $('#f-status').innerHTML = '<option value="">All stages</option>' + STAGES.map(s => `<option>${esc(s.key)}</option>`).join('');
  $('#form-student').status.innerHTML = STATUSES.map(s => `<option>${esc(s)}</option>`).join('');
}
function classOptions(sel, allLabel) {
  const cur = sel.value;
  sel.innerHTML = (allLabel ? `<option value="">${esc(allLabel)}</option>` : '') +
    db.classes.map(c => `<option value="${esc(c.id)}">${esc(c.name)}</option>`).join('');
  if ([...sel.options].some(o => o.value === cur)) sel.value = cur;
}

function render() {
  if (!db) return;
  classOptions($('#d-class'), 'All classes');
  classOptions($('#f-class'), 'All classes');
  if (view === 'overview') renderDashboard();
  if (view === 'students') renderStudents();
  if (view === 'employers') renderEmployers();
  if (view === 'settings') renderSettings();
  // Colours are set through the CSSOM because the CSP forbids inline style attributes.
  $$('[data-c]').forEach(el => el.style.setProperty('--c', el.dataset.c));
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

function renderDashboard() {
  const today = todayISO();
  const cls = $('#d-class').value;
  const list = db.students.filter(s => !cls || s.classId === cls);
  $('#dash-date').textContent = new Date().toLocaleDateString('en-GB', { weekday: 'long', day: 'numeric', month: 'long' });

  const count = {};
  for (const st of STAGES) count[st.key] = 0;
  for (const s of list) count[stageOf(s, today)]++;

  // KPI tiles
  const inProgress = count['Searching'] + count['Employer contacted'] + count['Awaiting paperwork'];
  const tiles = [
    ['On placement', count['On placement'], 'On placement today'],
    ['Confirmed', count['Confirmed'], 'Confirmed, not started'],
    ['', inProgress, 'Still arranging', '#d98b00'],
    ['Not started', count['Not started'], 'Not started'],
    ['Completed', count['Completed'], 'Completed'],
  ];
  $('#kpis').innerHTML = tiles.map(([stage, n, label, c]) =>
    `<button class="kpi" data-stage="${esc(stage)}" data-c="${c || COLOUR[stage]}"><b>${n}</b><span>${esc(label)}</span></button>`).join('') +
    `<div class="kpi static" data-c="#1d2330"><b>${list.length}</b><span>Students${cls ? ' in ' + esc(className(cls)) : ''}</span></div>`;
  $$('#kpis button').forEach(b => b.onclick = () => goStudents(b.dataset.stage));

  // On placement today
  const working = list.filter(s => stageOf(s, today) === 'On placement').sort(sortByName);
  $('#working-today').innerHTML = working.length ? `<table><thead><tr><th>Student</th><th>Class</th><th>Employer</th><th>Supervisor</th><th>Ends</th></tr></thead><tbody>${
    working.map(s => {
      const e = employer(s.employerId);
      return `<tr class="click" data-id="${esc(s.id)}"><td>${esc(nameOf(s))}</td><td>${esc(className(s.classId))}</td>
        <td>${esc(e?.name ?? '—')}</td><td>${esc(s.supervisor)}${s.supervisorPhone ? '<br><small class="muted">' + esc(s.supervisorPhone) + '</small>' : ''}</td>
        <td>${esc(fmtDate(s.endDate))}</td></tr>`;
    }).join('')}</tbody></table>` : '<p class="muted">Nobody is on placement today.</p>';
  $$('#working-today tr[data-id]').forEach(tr => tr.onclick = () => editStudent(tr.dataset.id));

  // Alerts
  const alerts = [];
  const soon = new Date(); soon.setDate(soon.getDate() + 14);
  const soonISO = soon.toLocaleDateString('en-CA');
  const yearAgo = new Date(); yearAgo.setFullYear(yearAgo.getFullYear() - 1);
  const yearAgoISO = yearAgo.toLocaleDateString('en-CA');
  for (const s of list) {
    const name = nameOf(s);
    const st = stageOf(s, today);
    if (['Confirmed', 'On placement'].includes(st)) {
      if (!s.parentConsent) alerts.push([s.id, `${name}: no parental consent recorded`]);
      if (!s.riskAssessment) alerts.push([s.id, `${name}: risk assessment not done`]);
      if (!s.employerId) alerts.push([s.id, `${name}: confirmed but no employer set`]);
      const e = employer(s.employerId);
      if (e && (!e.hsChecked || e.hsChecked < yearAgoISO)) alerts.push([s.id, `${name}: ${e.name} H&S / insurance check missing or over a year old`]);
      if (!s.startDate) alerts.push([s.id, `${name}: confirmed but no start date`]);
    }
    if (s.status === 'Confirmed' && s.endDate && s.endDate < today) alerts.push([s.id, `${name}: placement ended ${fmtDate(s.endDate)}, mark as completed?`]);
    if (['Not started', 'Searching', 'Employer contacted'].includes(s.status) && s.startDate && s.startDate <= soonISO)
      alerts.push([s.id, `${name}: starts ${fmtDate(s.startDate)} but still "${s.status}"`]);
  }
  $('#alerts').innerHTML = alerts.length
    ? alerts.map(([id, t]) => `<li><button class="link" data-id="${esc(id)}">${esc(t)}</button></li>`).join('')
    : '<li class="muted">Nothing outstanding.</li>';
  $$('#alerts button').forEach(b => b.onclick = () => editStudent(b.dataset.id));

  // Bars per class
  const classes = cls ? db.classes.filter(c => c.id === cls) : db.classes;
  $('#class-bars').innerHTML = classes.length ? classes.map(c => {
    const ss = db.students.filter(s => s.classId === c.id);
    const cc = {}; for (const s of ss) { const k = stageOf(s, today); cc[k] = (cc[k] || 0) + 1; }
    const sorted = (cc['On placement'] || 0) + (cc['Confirmed'] || 0) + (cc['Completed'] || 0);
    const segs = STAGES.filter(st => cc[st.key]).map(st =>
      `<div title="${esc(st.key)}: ${cc[st.key]}" data-stage="${esc(st.key)}" data-flex="${cc[st.key]}" data-c="${st.colour}">${cc[st.key]}</div>`).join('');
    return `<div class="bar-row" data-class="${esc(c.id)}"><span class="label">${esc(c.name)}</span>
      <div class="bar">${segs}</div><span class="num">${sorted}/${ss.length} sorted</span></div>`;
  }).join('') : '<p class="muted">Add classes in Settings, then add or import students.</p>';
  $$('#class-bars .bar-row').forEach(row => {
    row.querySelector('.label').onclick = () => goStudents('', row.dataset.class);
    row.querySelectorAll('[data-stage]').forEach(seg => seg.onclick = () => goStudents(seg.dataset.stage, row.dataset.class));
  });
  $('#legend').innerHTML = STAGES.map(s => `<span><i data-c="${s.colour}"></i>${esc(s.key)}</span>`).join('');

  // Stage board
  const showWithdrawn = list.some(s => s.status === 'Withdrawn');
  $('#board').innerHTML = STAGES.filter(st => st.key !== 'Withdrawn' || showWithdrawn).map(st => {
    const ss = list.filter(s => stageOf(s, today) === st.key).sort(sortByName);
    return `<div class="col" data-c="${st.colour}"><h4><span>${esc(st.key)}</span><span>${ss.length}</span></h4>${
      ss.map(s => `<button class="chip" data-id="${esc(s.id)}">${esc(nameOf(s))}
        <small>${esc(className(s.classId))}${s.employerId ? ' · ' + esc(employer(s.employerId)?.name ?? '') : ''}</small></button>`).join('')}</div>`;
  }).join('');
  $$('#board .chip').forEach(b => b.onclick = () => editStudent(b.dataset.id));
}

/* ---------- Students ---------- */
['#f-class', '#f-status'].forEach(s => $(s).onchange = render);
$('#f-search').oninput = render;

function renderStudents() {
  const cls = $('#f-class').value, stage = $('#f-status').value, q = $('#f-search').value.trim().toLowerCase();
  const today = todayISO();
  const list = db.students.filter(s => {
    if (cls && s.classId !== cls) return false;
    if (stage && stageOf(s, today) !== stage) return false;
    if (q) {
      const hay = [s.studentNumber, s.firstName, s.lastName, s.notes, s.supervisor, employer(s.employerId)?.name].join(' ').toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  }).sort(sortByName);

  const el = $('#students-table');
  if (!db.classes.length) { el.innerHTML = '<div class="empty">Add a class in Settings first.</div>'; return; }
  if (!list.length) { el.innerHTML = `<div class="empty">${db.students.length ? 'No students match.' : 'No students yet. Add one or import a CSV.'}</div>`; return; }
  const tick = b => b ? '<span class="yes">✔</span>' : '<span class="no">✗</span>';
  el.innerHTML = `<table><thead><tr><th>Name</th><th>Student no.</th><th>Class</th><th>Stage</th><th>Employer</th><th>Dates</th><th>Risk ass.</th><th>Consent</th></tr></thead><tbody>${
    list.map(s => {
      const st = stageOf(s, today);
      return `<tr class="click" data-id="${esc(s.id)}"><td>${esc(nameOf(s))}</td><td>${esc(s.studentNumber)}</td><td>${esc(className(s.classId))}</td>
      <td><span class="pill" data-c="${COLOUR[st]}">${esc(st)}</span></td><td>${esc(employer(s.employerId)?.name ?? '')}</td>
      <td>${esc(fmtDate(s.startDate))}${s.endDate ? ' – ' + esc(fmtDate(s.endDate)) : ''}</td>
      <td>${tick(s.riskAssessment)}</td><td>${tick(s.parentConsent)}</td></tr>`;
    }).join('')}</tbody></table><p class="muted">${list.length} shown</p>`;
  $$('#students-table tr[data-id]').forEach(tr => tr.onclick = () => editStudent(tr.dataset.id));
}

function fillForm(form, obj) {
  for (const el of form.elements) {
    if (!el.name) continue;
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

function editStudent(id) {
  if (!db.classes.length) { alert('Add a class in Settings first.'); return showView('settings'); }
  const dlg = $('#dlg-student'), form = $('#form-student');
  const existing = db.students.find(s => s.id === id);
  classOptions(form.classId);
  form.employerId.innerHTML = '<option value="">— none yet —</option>' +
    [...db.employers].sort((a, b) => a.name.localeCompare(b.name)).map(e => `<option value="${esc(e.id)}">${esc(e.name)}</option>`).join('');
  fillForm(form, existing ?? { status: 'Not started', classId: $('#f-class').value || $('#d-class').value || db.classes[0].id });
  $('[data-title]', form).textContent = existing ? 'Edit student' : 'Add student';
  $('[data-delete]', form).hidden = !existing;
  $('[data-delete]', form).onclick = () => {
    if (!confirm(`Delete ${nameOf(existing)}? This cannot be undone (except from a backup).`)) return;
    db.students = db.students.filter(s => s.id !== id);
    dlg.close('deleted'); changed();
  };
  dlg.onclose = () => {
    if (dlg.returnValue !== 'save') return;
    const s = readForm(form, existing ?? { id: uid(), created: new Date().toISOString() });
    s.lastName = initialOf(s.lastName);
    s.updated = new Date().toISOString();
    if (!existing) db.students.push(s);
    changed();
  };
  dlg.returnValue = '';
  dlg.showModal();
}
$('#btn-add-student').onclick = () => editStudent(null);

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
  // Header row = first row where at least one cell is a known column (skips title lines).
  const hi = rows.findIndex(r => r.some(c => Object.values(IMPORT_COLUMNS).some(rx => rx.test(c))));
  if (hi < 0) return { error: 'No header row found. It needs headings such as "Student Number" and "Student Name".' };
  const header = rows[hi], map = {}, kept = [], ignored = [];
  header.forEach((h, i) => {
    const field = Object.keys(IMPORT_COLUMNS).find(f => IMPORT_COLUMNS[f].test(h) && !(f in map));
    if (field) { map[field] = i; kept.push(['fullName', 'lastName'].includes(field) ? h + ' (surname cut to initial)' : h); } else if (h) ignored.push(h);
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
          : (!s.studentNumber && s.firstName.toLowerCase() === p.firstName.toLowerCase() && s.lastName.toLowerCase() === p.lastName.toLowerCase()));
        if (match) {
          Object.assign(match, { firstName: p.firstName, lastName: p.lastName, classId, updated: new Date().toISOString() });
          if (p.collegeEmail) match.collegeEmail = p.collegeEmail;
          updated++;
        } else {
          db.students.push({ id: uid(), studentNumber: p.studentNumber, firstName: p.firstName, lastName: p.lastName,
            collegeEmail: p.collegeEmail, classId, status: 'Not started', created: new Date().toISOString() });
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
  const q = $('#e-search').value.trim().toLowerCase();
  const list = db.employers.filter(e => !q || [e.name, e.sector, e.contact, e.postcode].join(' ').toLowerCase().includes(q))
    .sort((a, b) => a.name.localeCompare(b.name));
  const el = $('#employers-table');
  if (!list.length) { el.innerHTML = `<div class="empty">${db.employers.length ? 'No employers match.' : 'No employers yet.'}</div>`; return; }
  const yearAgo = new Date(); yearAgo.setFullYear(yearAgo.getFullYear() - 1);
  const yearAgoISO = yearAgo.toLocaleDateString('en-CA');
  el.innerHTML = `<table><thead><tr><th>Employer</th><th>Sector</th><th>Contact</th><th>Phone</th><th>H&amp;S checked</th><th class="num">Students</th></tr></thead><tbody>${
    list.map(e => {
      const n = db.students.filter(s => s.employerId === e.id && s.status !== 'Withdrawn').length;
      const hs = e.hsChecked ? (e.hsChecked < yearAgoISO ? `<span class="warn">${esc(fmtDate(e.hsChecked))} (old)</span>` : esc(fmtDate(e.hsChecked))) : '<span class="warn">Not recorded</span>';
      return `<tr class="click" data-id="${esc(e.id)}"><td>${esc(e.name)}</td><td>${esc(e.sector)}</td><td>${esc(e.contact)}</td><td>${esc(e.phone)}</td><td>${hs}</td><td class="num">${n}</td></tr>`;
    }).join('')}</tbody></table>`;
  $$('#employers-table tr[data-id]').forEach(tr => tr.onclick = () => editEmployer(tr.dataset.id));
}
function editEmployer(id) {
  const dlg = $('#dlg-employer'), form = $('#form-employer');
  const existing = db.employers.find(e => e.id === id);
  fillForm(form, existing ?? {});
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
    if (!existing) db.employers.push(e);
    changed();
  };
  dlg.returnValue = '';
  dlg.showModal();
}
$('#btn-add-employer').onclick = () => editEmployer(null);

/* ---------- Settings ---------- */
function renderSettings() {
  const el = $('#classes-table');
  el.innerHTML = db.classes.length ? `<table><thead><tr><th>Class</th><th class="num">Students</th><th></th></tr></thead><tbody>${
    [...db.classes].sort((a, b) => a.name.localeCompare(b.name)).map(c =>
      `<tr><td>${esc(c.name)}</td><td class="num">${db.students.filter(s => s.classId === c.id).length}</td>
      <td class="num"><button data-rename="${esc(c.id)}">Rename</button> <button class="danger" data-del="${esc(c.id)}">Delete</button></td></tr>`).join('')
  }</tbody></table>` : '<p class="muted">No classes yet.</p>';
  $$('[data-rename]', el).forEach(b => b.onclick = () => {
    const c = db.classes.find(x => x.id === b.dataset.rename);
    const name = prompt('New name for ' + c.name, c.name);
    if (name && name.trim()) { c.name = name.trim(); changed(); }
  });
  $$('[data-del]', el).forEach(b => b.onclick = () => {
    const c = db.classes.find(x => x.id === b.dataset.del);
    const n = db.students.filter(s => s.classId === c.id).length;
    if (!confirm(`Delete class ${c.name}${n ? ` and its ${n} student record(s)` : ''}? This cannot be undone (except from a backup).`)) return;
    db.students = db.students.filter(s => s.classId !== c.id);
    db.classes = db.classes.filter(x => x.id !== c.id);
    changed();
  });
}
$('#form-class').onsubmit = e => {
  e.preventDefault();
  const name = e.target.name.value.trim();
  if (!name) return;
  if (db.classes.some(c => c.name.toLowerCase() === name.toLowerCase())) { alert('That class already exists.'); return; }
  db.classes.push({ id: uid(), name });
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
  const pw = prompt('Password for this backup (the password in use when it was made):');
  if (!pw) return;
  try {
    const r = await decryptText(await file.text(), pw);
    const d = migrate(r.data);
    if (!confirm(`Replace current data with this backup?\n\nBackup has ${d.students.length} students, ${d.employers.length} employers, last changed ${new Date(d.meta.updated).toLocaleString('en-GB')}.\n\nThe current data is already in the backups folder, so this can be undone.`)) return;
    delete d.meta.truncated;
    db = d;           // keeps the current password and key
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
  const head = ['Student number', 'First name', 'Surname initial', 'College email', 'Class', 'Stage', 'Employer', 'Start', 'End', 'Supervisor', 'Supervisor phone', 'Supervisor email', 'Risk assessment', 'Parental consent', 'Notes'];
  const rows = [...db.students].sort(sortByName).map(s => [s.studentNumber, s.firstName, s.lastName, s.collegeEmail, className(s.classId), stageOf(s), employer(s.employerId)?.name ?? '',
    s.startDate, s.endDate, s.supervisor, s.supervisorPhone, s.supervisorEmail, s.riskAssessment ? 'Yes' : 'No', s.parentConsent ? 'Yes' : 'No', s.notes]);
  download(`placements-${todayISO()}.csv`, '﻿' + [head, ...rows].map(r => r.map(csvCell).join(',')).join('\r\n'), 'text/csv');
};

$('#form-password').onsubmit = async e => {
  e.preventDefault();
  const f = e.target;
  if (f.pw.value !== f.pw2.value) { alert('New passwords do not match.'); return; }
  try {
    const text = await readText(dir, DATA_FILE);
    await decryptText(text, f.old.value);               // proves the current password
    await saveChain;
    salt = crypto.getRandomValues(new Uint8Array(16));
    kdfIter = KDF_ITERATIONS;
    key = await deriveKey(f.pw.value, salt, kdfIter);
    f.reset();
    changed();
    await saveNow();
    alert('Password changed.');
  } catch (err) { alert(err.message === 'Wrong password.' ? 'Current password is wrong.' : err.message); }
};

$('#btn-wipe-students').onclick = () => {
  const n = db.students.length;
  if (!n) return alert('There are no student records.');
  const typed = prompt(`This deletes all ${n} student records. Employers and classes are kept.\n\nType DELETE to confirm.`);
  if (typed !== 'DELETE') return;
  db.students = [];
  changed();
};

boot();
