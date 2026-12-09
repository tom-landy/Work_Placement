'use strict';
/* ---------- Import a Work Placement Agreement (.docx) ----------
   Runs entirely in this browser: the file is unzipped and read here, never uploaded.
   Only the "Parties" and "General Information" part of the agreement is read. Reading stops at
   "Job Profile" / "Student Details Sheet", so date of birth, medical information and emergency
   contacts on later pages are never read or stored. Everything found is shown for review first. */

const W_NS = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main';
const STOP_AT = /^(job profile|student details sheet)/i;

/* Minimal zip reader: find one file inside a .docx/.xlsx and inflate it with the browser's own DecompressionStream. */
async function zipEntries(file) {
  const buf = new Uint8Array(await file.arrayBuffer());
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) {
    if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) return null;
  const count = dv.getUint16(eocd + 10, true), entries = new Map();
  let p = dv.getUint32(eocd + 16, true);
  for (let n = 0; n < count && dv.getUint32(p, true) === 0x02014b50; n++) {
    const method = dv.getUint16(p + 10, true), size = dv.getUint32(p + 20, true);
    const nameLen = dv.getUint16(p + 28, true), extraLen = dv.getUint16(p + 30, true), commentLen = dv.getUint16(p + 32, true);
    const offset = dv.getUint32(p + 42, true);
    entries.set(td.decode(buf.subarray(p + 46, p + 46 + nameLen)), { method, size, offset });
    p += 46 + nameLen + extraLen + commentLen;
  }
  return async name => {
    const entry = entries.get(name);
    if (!entry) return null;
    const s = entry.offset + 30 + dv.getUint16(entry.offset + 26, true) + dv.getUint16(entry.offset + 28, true);
    const data = buf.subarray(s, s + entry.size);
    if (entry.method === 0) return td.decode(data);
    if (entry.method === 8) return new Response(new Blob([data]).stream().pipeThrough(new DecompressionStream('deflate-raw'))).text();
    throw new Error('This file uses an unsupported compression method.');
  };
}
async function readDocxParagraphs(file) {
  const read = await zipEntries(file);
  if (!read) throw new Error('This is not a Word (.docx) file.');
  const xml = await read('word/document.xml');
  if (xml === null) throw new Error('No Word document found inside this file.');

  const doc = new DOMParser().parseFromString(xml, 'application/xml');
  const paras = [];
  for (const pEl of doc.getElementsByTagNameNS(W_NS, 'p')) {
    let t = '';
    for (const n of pEl.getElementsByTagNameNS(W_NS, '*')) {
      if (n.localName === 't') t += n.textContent;
      else if (n.localName === 'tab' || n.localName === 'br') t += ' ';
    }
    t = t.replace(/\s+/g, ' ').trim();
    if (!t) continue;
    if (STOP_AT.test(t)) break;          // never read past the placement details
    paras.push(t);
  }
  return paras;
}

/* ---------- Field parsers ---------- */
const MONTH_NUM = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12 };
function parseDates(text) {
  const out = [];
  const re = /(\d{1,2})(?:st|nd|rd|th)?\s+(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?,?\s+(\d{4}|\d{2})\b|\b(\d{1,2})[\/.\-](\d{1,2})[\/.\-](\d{4}|\d{2})\b/gi;
  let m;
  while ((m = re.exec(text))) {
    let d, mo, y;
    if (m[1]) { d = +m[1]; mo = MONTH_NUM[m[2].toLowerCase().slice(0, 3)]; y = +m[3]; }
    else { d = +m[4]; mo = +m[5]; y = +m[6]; }
    if (y < 100) y += 2000;
    if (mo >= 1 && mo <= 12 && d >= 1 && d <= 31) out.push(`${y}-${pad(mo)}-${pad(d)}`);
  }
  return out;
}
function parseDays(text) {
  const re = /\b(mon(?:day)?|tue(?:s(?:day)?)?|wed(?:nesday)?|weds|thu(?:r(?:s(?:day)?)?)?|fri(?:day)?|sat(?:urday)?|sun(?:day)?)s?\b/gi;
  const num = w => ({ sun: 0, mon: 1, tue: 2, wed: 3, thu: 4, fri: 5, sat: 6 })[w.toLowerCase().slice(0, 3)];
  const hits = [...text.matchAll(re)].map(m => ({ day: num(m[1]), start: m.index, end: m.index + m[0].length }));
  const days = new Set();
  hits.forEach((h, i) => {
    days.add(h.day);
    const next = hits[i + 1];
    if (next && /^[\s’']*(to|-|–|—|until|through)\s*$/i.test(text.slice(h.end, next.start))) {
      for (let d = h.day; d !== next.day; d = (d + 1) % 7) days.add(d);   // "Monday to Friday"
    }
  });
  return [...days].sort();
}
function parseDailyHours(text) {
  const m = text.match(/(\d{1,2})(?:[:.](\d{2}))?\s*(am|pm)?\s*(?:-|–|—|to)\s*(\d{1,2})(?:[:.](\d{2}))?\s*(am|pm)?/i);
  if (!m) return null;
  let a = +m[1] + (+m[2] || 0) / 60, b = +m[4] + (+m[5] || 0) / 60;
  if (m[3]?.toLowerCase() === 'pm' && a < 12) a += 12;
  if (m[6]?.toLowerCase() === 'pm' && b < 12) b += 12;
  if (!m[6] && b <= a) b += 12;
  let hours = b - a;
  const lunch = text.match(/(\d+(?:\.\d+)?)\s*(min|minute|hour|hr)s?\s*(?:unpaid\s*)?(?:lunch|break)/i) || text.match(/(?:lunch|break)\D{0,15}(\d+(?:\.\d+)?)\s*(min|minute|hour|hr)/i);
  if (lunch) hours -= /^min/i.test(lunch[2]) ? +lunch[1] / 60 : +lunch[1];
  return hours > 0 && hours <= 12 ? Math.round(hours * 4) / 4 : null;
}
function parseWeeklyHours(text) {
  const vals = [...text.matchAll(/(\d+(?:\.\d+)?)\s*(?:hours|hrs|hr|h)\b/gi)].map(m => +m[1]).filter(v => v > 0 && v <= 60);
  return vals[0] ?? null;
}
const POSTCODE_RE = /\b([A-Z]{1,2}\d[A-Z\d]?)\s*(\d[A-Z]{2})\b/i;

const LABEL_RES = [/^dates of the placement/i, /^address of (the )?workplace/i, /^total (work )?hours per week/i, /^working pattern/i,
  /^workplace line manager/i, /^teacher responsible/i, /^appropriate dress code/i, /^minimum frequency/i, /^general information/i];
const isLabel = t => LABEL_RES.some(re => re.test(t)) || /:\s*$/.test(t);

function parseAgreement(paras, fileName) {
  const after = re => {
    const i = paras.findIndex(t => re.test(t));
    if (i < 0) return '';
    const inline = paras[i].replace(re, '').replace(/^[^:]*:\s*/, '').trim();
    if (inline && paras[i].includes(':') && !/:\s*$/.test(paras[i])) return inline;
    const next = paras[i + 1] ?? '';
    return isLabel(next) ? '' : next;       // a blank answer: don't take the next question as the value
  };
  const inline = re => (paras.find(t => re.test(t)) || '').replace(re, '').trim();

  const r = { raw: {} };
  r.employerName = inline(/^employer:\s*/i);
  r.studentName = inline(/^student:\s*/i) || (fileName || '').split(/\s*[-–]\s*|_-_/)[0].replace(/_/g, ' ').trim();
  r.raw.dates = after(/^dates of the placement/i);
  r.raw.address = after(/^address of (the )?workplace/i);
  r.raw.weekly = after(/^total (work )?hours per week/i);
  r.raw.pattern = after(/^working pattern/i);
  r.raw.manager = after(/^workplace line manager name/i);
  r.raw.phone = after(/^workplace line manager contact number/i);
  r.raw.email = after(/^workplace line manager (contact )?email/i);

  const dates = parseDates(r.raw.dates);
  r.startDate = dates[0] || '';
  r.endDate = /onwards|ongoing/i.test(r.raw.dates) ? '' : (dates[1] || '');
  const pc = r.raw.address.match(POSTCODE_RE);
  r.postcode = pc ? `${pc[1]} ${pc[2]}`.toUpperCase() : '';
  r.address = r.raw.address.replace(POSTCODE_RE, '').replace(/[,\s]+$/, '').trim();
  r.days = parseDays(r.raw.pattern);
  const daily = parseDailyHours(r.raw.pattern);
  const weekly = parseWeeklyHours(r.raw.weekly + ' ' + r.raw.pattern);
  r.hoursPerDay = daily ?? (weekly && r.days.length ? Math.round(weekly / r.days.length * 4) / 4 : null);
  const [mgrName, ...title] = r.raw.manager.split(/\s+[–—-]\s+|\s*,\s*/);
  r.contact = (mgrName || '').trim();
  r.contactTitle = title.join(', ').trim();
  r.phone = r.raw.phone.trim();
  r.email = (r.raw.email.match(/[^\s@<>()]+@[^\s@<>()]+\.[^\s@<>()]+/) || [''])[0];
  return r;
}

/* ---------- Matching ---------- */
function matchStudentByName(full) {
  const words = (full || '').replace(/\s+/g, ' ').trim().split(' ');
  if (words.length < 2) return null;
  const first = words.slice(0, -1).join(' ').toLowerCase(), ini = initialOf(words[words.length - 1]);
  const pool = db.students.filter(s => s.lastName === ini);
  const firstWord = x => x.toLowerCase().split(/[\s-]/)[0];
  return pool.find(s => s.firstName.toLowerCase() === first) || pool.find(s => firstWord(s.firstName) === firstWord(first)) || null;
}
function matchEmployer(name) {
  const n = (name || '').toLowerCase().trim();
  if (!n) return null;
  return db.employers.find(e => e.name.toLowerCase().trim() === n)
    || db.employers.find(e => e.name.toLowerCase().includes(n) || n.includes(e.name.toLowerCase())) || null;
}

/* ---------- Review dialog ---------- */
let agreementQueue = [];
async function importAgreements(files) {
  const docs = [...files].filter(f => /\.docx$/i.test(f.name));
  if (!docs.length) return alert('Choose a Word (.docx) placement agreement.');
  if (!db) return;
  agreementQueue.push(...docs);
  if (!$('#dlg-agreement').open) nextAgreement();
}
async function nextAgreement() {
  const file = agreementQueue.shift();
  if (!file || !db) return;
  let r;
  try { r = parseAgreement(await readDocxParagraphs(file), file.name); }
  catch (err) { alert(`${file.name}: ${err.message}`); return nextAgreement(); }
  showAgreement(r, file.name);
}

function showAgreement(r, fileName) {
  const dlg = $('#dlg-agreement'), f = $('#form-agreement');
  f.reset();
  $('#ag-file').textContent = fileName + (agreementQueue.length ? ` (${agreementQueue.length} more after this)` : '');

  const student = matchStudentByName(r.studentName);
  f.studentId.innerHTML = '<option value="">— choose student —</option>' + [...db.students].sort(sortByClassName)
    .map(s => `<option value="${esc(s.id)}">${esc(nameOf(s))} (${esc(className(s.classId))})</option>`).join('');
  f.studentId.value = student?.id || '';
  $('#ag-student-note').textContent = r.studentName
    ? (student ? `Matched from the agreement.` : `Couldn't match "${initialOnly(r.studentName)}" to a student. Pick them from the list.`) : 'No student name found. Pick them from the list.';

  const emp = matchEmployer(r.employerName);
  f.employerId.innerHTML = `<option value="__new">New employer</option>` + [...db.employers].sort((a, b) => a.name.localeCompare(b.name))
    .map(e => `<option value="${esc(e.id)}">${esc(e.name)}</option>`).join('');
  f.employerId.value = emp?.id || '__new';
  f.empName.value = r.employerName || emp?.name || '';
  f.address.value = r.address || emp?.address || '';
  f.postcode.value = r.postcode || emp?.postcode || '';
  f.contact.value = r.contact || emp?.contact || '';
  f.phone.value = r.phone || emp?.phone || '';
  f.email.value = r.email || emp?.email || '';
  f.startDate.value = r.startDate;
  f.endDate.value = r.endDate;
  for (const d of DAY_KEYS) f['a' + d].checked = r.days.includes(d);
  f.hoursPerDay.value = r.hoursPerDay ?? '';
  f.confirmed.checked = true;

  // What was and wasn't found, with the agreement's own wording where it needs a human
  const notes = [];
  if (!r.hoursPerDay) notes.push(`<strong>Hours per day not found.</strong> Agreement says: "${esc(r.raw.weekly || '—')}"${r.raw.pattern ? ` / "${esc(r.raw.pattern)}"` : ''}`);
  if (!r.days.length) notes.push(`<strong>Attendance days not found.</strong> Working pattern: "${esc(r.raw.pattern || '—')}"`);
  if (!r.startDate) notes.push(`<strong>Start date not found.</strong> Dates: "${esc(r.raw.dates || '—')}"`);
  if (r.contactTitle) notes.push(`Line manager's role: ${esc(r.contactTitle)}`);
  if (emp) notes.push(`Employer matched to existing record "${esc(emp.name)}". Blank fields won't overwrite what's already saved.`);
  $('#ag-notes').innerHTML = notes.map(n => `<div>${n}</div>`).join('') || 'All details found. Check them, then save.';

  f.employerId.onchange = () => {
    const e = employer(f.employerId.value);
    if (e) for (const [k, v] of [['empName', e.name], ['address', e.address], ['postcode', e.postcode], ['contact', e.contact], ['phone', e.phone], ['email', e.email]]) if (!f[k].value) f[k].value = v || '';
  };

  dlg.onclose = () => {
    if (dlg.returnValue === 'save') saveAgreement(f);
    setTimeout(nextAgreement, 0);
  };
  dlg.returnValue = '';
  dlg.showModal();
}
// For messages only: show first name + initial, never the full surname
const initialOnly = full => { const w = full.trim().split(/\s+/); return w.length > 1 ? `${w.slice(0, -1).join(' ')} ${initialOf(w[w.length - 1])}` : full; };

function saveAgreement(f) {
  const s = db.students.find(x => x.id === f.studentId.value);
  if (!s) return alert('No student chosen, so nothing was saved.');
  const val = k => f[k].value.trim();
  let e = employer(f.employerId.value);
  if (!e) {
    e = { id: uid(), created: new Date().toISOString(), name: val('empName') || 'Unnamed employer', contacts: [] };
    db.employers.push(e);
  }
  for (const [k, fk] of [['name', 'empName'], ['address', 'address'], ['postcode', 'postcode'], ['contact', 'contact'], ['phone', 'phone'], ['email', 'email']]) {
    if (val(fk)) e[k] = val(fk);       // fill or update, never blank out
  }
  if (f.confirmed.checked) e.hsChecked = todayISO();   // coordinator has confirmed insurance and risk assessment
  const days = DAY_KEYS.filter(d => f['a' + d].checked);
  Object.assign(s, {
    employerId: e.id,
    startDate: val('startDate') || s.startDate || '',
    endDate: val('endDate') || s.endDate || '',
    days: days.length ? days : (s.days || []),
    hoursPerDay: val('hoursPerDay') || s.hoursPerDay || '',
    supervisor: val('contact') || s.supervisor || '',
    supervisorPhone: val('phone') || s.supervisorPhone || '',
    supervisorEmail: val('email') || s.supervisorEmail || '',
    parentConsent: f.signed.checked || !!s.parentConsent,
    riskAssessment: f.confirmed.checked || !!s.riskAssessment,
    status: s.status === 'Completed' ? 'Completed' : 'Arranged',
    updated: new Date().toISOString(),
  });
  changed();
  const missing = missingDetails(s);
  toast(`${nameOf(s)} linked to ${e.name}.${missing.length ? ` Still missing: ${missing.join(', ')}.` : ''}`, [
    missing.length && ['Complete details', () => editStudent(s.id, 'placement')],
    ['Open student', () => editStudent(s.id)],
  ].filter(Boolean));
}

/* ---------- Entry points: buttons, file picker, drag a .docx onto the page ---------- */
$$('.btn-agreement').forEach(b => b.onclick = () => $('#agreement-file').click());
$('#agreement-file').onchange = e => { const files = [...e.target.files]; e.target.value = ''; importAgreements(files); };
document.addEventListener('dragover', e => { if (db && e.dataTransfer?.types?.includes('Files')) { e.preventDefault(); document.body.classList.add('file-over'); } });
document.addEventListener('dragleave', e => { if (!e.relatedTarget) document.body.classList.remove('file-over'); });
document.addEventListener('drop', e => {
  document.body.classList.remove('file-over');
  if (!db || !e.dataTransfer?.files?.length) return;
  e.preventDefault();
  const files = [...e.dataTransfer.files];
  const sheets = files.filter(f => /\.xlsx$/i.test(f.name));
  if (sheets.length) importTracker(sheets[0]);
  if (files.some(f => /\.docx$/i.test(f.name)) || !sheets.length) importAgreements(files.filter(f => !/\.xlsx$/i.test(f.name)));
});
