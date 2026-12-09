'use strict';
/* User accounts and the change log. Shares state with app.js (db, me, fileUsers, key). */

const LOG_MAX = 20000;                 // oldest entries are dropped past this
const LOG_MERGE_MS = 15 * 60 * 1000;   // edits to the same record by the same person within 15 min become one entry
let baseline = null;                   // JSON of the records as last saved, to work out what changed

/* ---------- Change log ---------- */
const snapshot = () => JSON.stringify({ students: db.students, employers: db.employers, classes: db.classes, settings: db.settings });

function addLog(act, subj = '', fields) {
  db.log.push({ id: uid(), at: new Date().toISOString(), by: me?.initials || '?', act, subj, ...(fields?.length ? { fields } : {}) });
  if (db.log.length > LOG_MAX) db.log.splice(0, db.log.length - LOG_MAX);
}
function logEdit(subj, fields) {
  const last = db.log[db.log.length - 1];
  if (last && last.act === 'Changed' && last.subj === subj && last.by === (me?.initials || '?') && Date.now() - Date.parse(last.at) < LOG_MERGE_MS) {
    last.fields ??= [];
    for (const n of fields) {
      const old = last.fields.find(f => f.l === n.l);
      if (!old) last.fields.push(n);
      else if (old.d?.includes(' → ') && n.d?.includes(' → ')) old.d = old.d.split(' → ')[0] + ' → ' + n.d.split(' → ').pop();
      else old.d = n.d;
    }
    last.at = new Date().toISOString();
    return;
  }
  addLog('Changed', subj, fields);
}
const mergeLogs = (a = [], b = []) => {
  const m = new Map([...a, ...b].map(x => [x.id, x]));
  return [...m.values()].sort((x, y) => x.at.localeCompare(y.at));
};

const STUDENT_LABELS = {
  studentNumber: 'student number', firstName: 'first name', lastName: 'surname initial', collegeEmail: 'college email', classId: 'class',
  status: 'stage', employerId: 'employer', startDate: 'start date', endDate: 'end date', days: 'days', hoursPerDay: 'hours per day',
  priorHours: 'earlier hours', confirmedHours: 'confirmed hours', confirmedOn: 'confirmed on', supervisor: 'supervisor',
  supervisorPhone: 'supervisor phone', supervisorEmail: 'supervisor email',
  parentConsent: 'agreement signed', notes: 'notes', absences: 'absences', extraDays: 'extra days',
};
const EMPLOYER_LABELS = { name: 'name', sector: 'sector', address: 'address', postcode: 'postcode', contact: 'contact', phone: 'phone', email: 'email', notes: 'notes', contacts: 'contact log' };
const CLASS_LABELS = { name: 'name', colour: 'colour', targetHours: 'hours required', deadline: 'deadline' };
const SETTING_LABELS = { targetHours: 'hours required', contactMonths: 'contact reminder months', sickAllowance: 'sick hours allowed', holidays: 'other days off' };
const IGNORE_KEYS = new Set(['id', 'created', 'updated']);
const blankish = v => v === undefined || v === null || v === '' || v === false || (Array.isArray(v) && !v.length) ? null
  : typeof v === 'string' && v.trim() !== '' && !isNaN(v) ? Number(v) : v;   // '7' and 7 are the same
const same = (a, b) => JSON.stringify(blankish(a)) === JSON.stringify(blankish(b));
const shown = v => (v === undefined || v === null || v === '') ? 'blank' : String(v);

function describeField(labels, k, a, b, ctx) {
  const l = labels[k] || k;
  if (typeof a === 'boolean' || typeof b === 'boolean') return { l, d: b ? 'ticked' : 'unticked' };
  if (k === 'status') return { l, d: `${STAGE_LABEL[a] || shown(a)} → ${STAGE_LABEL[b] || shown(b)}` };
  if (k === 'employerId') return { l, d: `${ctx.emp(a)} → ${ctx.emp(b)}` };
  if (k === 'classId') return { l, d: `${ctx.cls(a)} → ${ctx.cls(b)}` };
  if (k === 'absences' || k === 'extraDays' || k === 'contacts' || k === 'holidays') {
    const n = (b || []).length - (a || []).length;
    return { l, d: n > 0 ? `${n} added` : n < 0 ? `${-n} removed` : 'edited' };
  }
  if (k === 'notes' || k === 'address') return { l };   // no free text in the log
  if (['startDate', 'endDate', 'hoursPerDay', 'priorHours', 'confirmedHours', 'targetHours', 'contactMonths', 'sickAllowance', 'deadline'].includes(k))
    return { l, d: `${shown(a)} → ${shown(b)}` };
  return { l };
}

function diffList(kind, before, after, nameOf, labels, ctx) {
  const bm = new Map(before.map(x => [x.id, x])), am = new Map(after.map(x => [x.id, x]));
  const added = after.filter(x => !bm.has(x.id)), removed = before.filter(x => !am.has(x.id));
  if (added.length > 5) addLog('Added', `${added.length} ${kind}s`); else added.forEach(x => addLog('Added', `${kind} ${nameOf(x)}`));
  if (removed.length > 5) addLog('Deleted', `${removed.length} ${kind}s`); else removed.forEach(x => addLog('Deleted', `${kind} ${nameOf(x)}`));
  for (const x of after) {
    const o = bm.get(x.id);
    if (!o) continue;
    const fields = [];
    for (const k of new Set([...Object.keys(o), ...Object.keys(x)])) {
      if (!IGNORE_KEYS.has(k) && !same(o[k], x[k])) fields.push(describeField(labels, k, o[k], x[k], ctx));
    }
    if (fields.length) logEdit(`${kind} ${nameOf(x)}`, fields);
  }
}

/* Called by doSave: compare with the last saved records and log what changed. */
function logChanges() {
  if (!baseline || !db) return;
  const now = snapshot();
  if (now === baseline) return;
  const was = JSON.parse(baseline), cur = JSON.parse(now);
  const allEmp = [...was.employers, ...cur.employers], allCls = [...was.classes, ...cur.classes];
  const ctx = {
    emp: id => id ? (allEmp.find(e => e.id === id)?.name || 'unknown') : 'none',
    cls: id => id ? (allCls.find(c => c.id === id)?.name || 'unknown') : 'none',
  };
  diffList('class', was.classes, cur.classes, c => c.name, CLASS_LABELS, ctx);
  diffList('employer', was.employers, cur.employers, e => e.name, EMPLOYER_LABELS, ctx);
  diffList('student', was.students, cur.students, st => `${st.firstName} ${st.lastName}`.trim(), STUDENT_LABELS, ctx);
  const sf = [];
  for (const k of new Set([...Object.keys(was.settings), ...Object.keys(cur.settings)]))
    if (!same(was.settings[k], cur.settings[k])) sf.push(describeField(SETTING_LABELS, k, was.settings[k], cur.settings[k], ctx));
  if (sf.length) logEdit('settings', sf);
  baseline = now;
}

const logText = x => `${x.act}${x.subj ? ' ' + x.subj : ''}${x.fields?.length ? ': ' + x.fields.map(f => f.l + (f.d ? ' ' + f.d : '')).join(', ') : ''}`;

function renderLog() {
  const sel = $('#log-who'), cur = sel.value;
  const people = [...new Set(db.log.map(x => x.by))].sort();
  sel.innerHTML = '<option value="">Everyone</option>' + people.map(p => `<option>${esc(p)}</option>`).join('');
  if (people.includes(cur)) sel.value = cur;
  const q = $('#log-q').value.trim().toLowerCase();
  const rows = [];
  for (let i = db.log.length - 1; i >= 0 && rows.length < 500; i--) {
    const x = db.log[i];
    if (sel.value && x.by !== sel.value) continue;
    const t = logText(x);
    if (q && !t.toLowerCase().includes(q)) continue;
    rows.push(`<tr><td class="nowrap">${esc(new Date(x.at).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' }))}</td><td><strong>${esc(x.by)}</strong></td><td>${esc(t)}</td></tr>`);
  }
  $('#log-table').innerHTML = rows.length
    ? `<table><thead><tr><th>When</th><th>Who</th><th>What</th></tr></thead><tbody>${rows.join('')}</tbody></table>`
      + (rows.length === 500 ? '<p class="muted">Showing the newest 500 matching entries.</p>' : '')
    : '<p class="muted">No changes logged yet.</p>';
}
$('#log-who').onchange = () => renderLog();
$('#log-q').oninput = () => renderLog();
$('#btn-log-csv').onclick = () => {
  const head = ['When', 'Who', 'What'];
  const rows = db.log.map(x => [x.at, x.by, logText(x)]);
  download(`change-log-${todayISO()}.csv`, '﻿' + [head, ...rows].map(r => r.map(csvCell).join(',')).join('\r\n'), 'text/csv');
};

/* ---------- Users ---------- */
function renderUsers() {
  const rows = [...db.accounts].sort((a, b) => a.initials.localeCompare(b.initials)).map(a => {
    const self = a.id === me.id;
    return `<tr><td><strong>${esc(a.initials)}</strong></td><td>${esc(a.email)}${self ? ' <span class="muted">(you)</span>' : ''}</td>
      <td>${a.mustChange ? '<span class="warn">Temporary password</span>' : 'Active'}</td>
      <td class="muted">${esc(a.added ? fmtDate(a.added.slice(0, 10), true) : '')}${a.addedBy ? ' by ' + esc(a.addedBy) : ''}</td>
      <td class="nowrap">${self ? '' : `<button data-reset="${esc(a.id)}">Reset password</button> <button class="danger" data-remove="${esc(a.id)}">Remove</button>`}</td></tr>`;
  });
  $('#users-table').innerHTML = `<table><thead><tr><th>Initials</th><th>Email</th><th>Status</th><th>Added</th><th></th></tr></thead><tbody>${rows.join('')}</tbody></table>`;
}

const tempPasswordOk = pw => pw && pw.length >= 12;

$('#form-user').onsubmit = async e => {
  e.preventDefault();
  const f = e.target;
  const email = f.email.value.trim(), initials = cleanInitials(f.initials.value), pw = f.pw.value;
  if (!initials) return alert('Enter initials.');
  if (!tempPasswordOk(pw)) return alert('The temporary password needs 12 or more characters.');
  const id = await userId(email);
  if (fileUsers.some(u => u.id === id)) return alert('There is already a user with that email.');
  if (db.accounts.some(a => a.initials === initials) && !confirm(`${initials} is already used by someone else. The change log would not tell you apart. Add anyway?`)) return;
  const btn = f.querySelector('button'); btn.disabled = true;
  try {
    await setPassword(id, pw);
    db.accounts.push({ id, email, initials, added: new Date().toISOString(), addedBy: me.initials, mustChange: true });
    addLog('Added user', `${initials} (${email})`);
    f.reset();
    changed();
    alert(`${initials} can now sign in with ${email} and the temporary password. They will be asked to choose their own password.\n\nGive them the temporary password in person or by phone, not in the same email as the link.\n\nThey also need access to the shared data folder.`);
  } finally { btn.disabled = false; }
};
$('#btn-gen-pw').onclick = () => {
  const words = 'amber,birch,cedar,delta,ember,fjord,grove,harbour,island,juniper,kestrel,lantern,meadow,nectar,orchard,pebble,quartz,river,saffron,thistle,umber,valley,willow,yarrow'.split(',');
  const r = crypto.getRandomValues(new Uint32Array(4));
  $('#form-user').pw.value = `${words[r[0] % words.length]}-${words[r[1] % words.length]}-${words[r[2] % words.length]}-${10 + r[3] % 90}`;
};

$('#users-table').onclick = async e => {
  const reset = e.target.closest('[data-reset]'), remove = e.target.closest('[data-remove]');
  if (reset) {
    const a = db.accounts.find(x => x.id === reset.dataset.reset);
    const pw = prompt(`New temporary password for ${a.initials} (12+ characters). They will be asked to change it when they sign in.`);
    if (pw === null) return;
    if (!tempPasswordOk(pw)) return alert('The temporary password needs 12 or more characters.');
    await setPassword(a.id, pw);
    a.mustChange = true;
    addLog('Reset password for', a.initials);
    changed();
    alert(`Password reset. Give ${a.initials} the temporary password in person or by phone.`);
  }
  if (remove) {
    const a = db.accounts.find(x => x.id === remove.dataset.remove);
    if (!confirm(`Remove ${a.initials} (${a.email})?\n\nThe data will be locked with a new key so their password stops working on the live file.\n\nOlder backup files can still be opened with their old password, and they keep any copies they made. Remove their access to the shared folder too.`)) return;
    await saveChain;
    fileUsers = fileUsers.filter(u => u.id !== a.id);
    db.accounts = db.accounts.filter(x => x.id !== a.id);
    await rotateDataKey();
    addLog('Removed user', `${a.initials} (${a.email})`);
    changed();
  }
};
