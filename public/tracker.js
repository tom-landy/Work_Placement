'use strict';
/*
  Import the placement coordinator's tracker spreadsheet (.xlsx).
  Row colour in the Student column gives the stage:
    orange = arranged, going through checks    green = arranged and confirmed
    no colour = no placement yet (nothing is changed)
  Only these columns are read: Student (name only), Placement, Placement Contact Details,
  ELI / H&S on file, Placement Agreement, Placement Day, Due out.
  Never read: Notes, and the age and town under each student's name.
*/

/* ---------- .xlsx reading ---------- */
const XL_NS = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main';
const xmlDoc = text => new DOMParser().parseFromString(text, 'application/xml');
const xlEls = (el, tag) => [...el.getElementsByTagNameNS(XL_NS, tag)];
const xlText = el => xlEls(el, 't').map(t => t.textContent).join('');

function colourKind(hex) {
  if (!hex) return '';
  const h = hex.slice(-6), r = parseInt(h.slice(0, 2), 16) / 255, g = parseInt(h.slice(2, 4), 16) / 255, b = parseInt(h.slice(4, 6), 16) / 255;
  const max = Math.max(r, g, b), min = Math.min(r, g, b), d = max - min;
  if (d < 0.15) return '';                                   // white, grey, black
  let hue = max === r ? ((g - b) / d) % 6 : max === g ? (b - r) / d + 2 : (r - g) / d + 4;
  hue = (hue * 60 + 360) % 360;
  if (hue >= 15 && hue < 65) return 'orange';               // orange, amber, yellow
  if (hue >= 65 && hue < 170) return 'green';
  return '';
}

async function readXlsxRows(file) {
  const read = await zipEntries(file);
  if (!read) throw new Error('This is not an Excel (.xlsx) file. If it is .xls, open it in Excel and Save As .xlsx.');
  // First sheet's path from the workbook
  const wb = xmlDoc(await read('xl/workbook.xml') || '');
  const first = xlEls(wb, 'sheet')[0];
  if (!first) throw new Error('No worksheet found in this file.');
  const rid = first.getAttributeNS('http://schemas.openxmlformats.org/officeDocument/2006/relationships', 'id');
  const rels = xmlDoc(await read('xl/_rels/workbook.xml.rels') || '<x/>');
  const target = [...rels.getElementsByTagName('Relationship')].find(r => r.getAttribute('Id') === rid)?.getAttribute('Target') || 'worksheets/sheet1.xml';
  const sheetPath = target.startsWith('/') ? target.slice(1) : 'xl/' + target.replace(/^\.\//, '');
  const sheet = xmlDoc(await read(sheetPath) || '');
  const ssText = await read('xl/sharedStrings.xml');
  const shared = ssText ? xlEls(xmlDoc(ssText), 'si').map(xlText) : [];
  // Cell style -> fill colour
  const stylesText = await read('xl/styles.xml');
  let xfFill = [];
  if (stylesText) {
    const st = xmlDoc(stylesText);
    const fills = xlEls(xlEls(st, 'fills')[0] || st, 'fill').map(f => {
      const pf = xlEls(f, 'patternFill')[0];
      if (!pf || (pf.getAttribute('patternType') || 'none') === 'none') return '';
      return xlEls(pf, 'fgColor')[0]?.getAttribute('rgb') || '';
    });
    const cellXfs = xlEls(st, 'cellXfs')[0];
    xfFill = cellXfs ? xlEls(cellXfs, 'xf').map(x => fills[+x.getAttribute('fillId') || 0] || '') : [];
  }
  const colIndex = ref => [...ref.replace(/\d+/g, '')].reduce((n, ch) => n * 26 + ch.charCodeAt(0) - 64, 0) - 1;
  const rows = [];
  for (const row of xlEls(sheet, 'row')) {
    const cells = [], fills = [];
    for (const c of xlEls(row, 'c')) {
      const i = colIndex(c.getAttribute('r') || 'A1');
      const t = c.getAttribute('t'), v = xlEls(c, 'v')[0]?.textContent;
      cells[i] = t === 's' ? shared[+v] ?? '' : t === 'inlineStr' ? xlText(c) : v ?? '';
      fills[i] = colourKind(xfFill[+c.getAttribute('s') || 0]);
    }
    rows.push({ n: +row.getAttribute('r'), cells, fills });
  }
  return rows;
}

/* ---------- Interpreting the tracker ---------- */
const TRACKER_COLS = {
  student: /^student\b/i, placement: /^placement$/i, contact: /contact/i, checks: /\beli\b|h\s*&\s*s/i,
  agreement: /agreement/i, days: /\bday/i, due: /due/i,
};
const firstLine = v => String(v ?? '').split('\n')[0].trim();
const ticked = v => /[✓✔☑√]|^\s*(yes|y|done)\s*$/i.test(String(v ?? ''));

function parseDue(v) {
  const s = String(v ?? '');
  if (/^\d{5}(\.\d+)?$/.test(s.trim())) return isoOf(new Date(Date.UTC(1899, 11, 30) + Math.round(+s) * 864e5));   // Excel date number
  const m = s.match(/\b(\d{1,2})(?:st|nd|rd|th)?[\s./-]+([A-Za-z]{3,9}|\d{1,2})[\s./-]+(\d{2}(?:\d{2})?)\b/);
  if (!m) return '';
  const mon = /\d/.test(m[2]) ? +m[2] : MONTH_NUM[m[2].slice(0, 3).toLowerCase()];
  const yr = m[3].length === 2 ? 2000 + +m[3] : +m[3];
  if (!mon || mon > 12 || +m[1] > 31) return '';
  return `${yr}-${String(mon).padStart(2, '0')}-${String(m[1]).padStart(2, '0')}`;
}
function parseContact(v) {
  const lines = String(v ?? '').split('\n').map(x => x.trim()).filter(Boolean);
  const out = { contact: '', phone: '', email: '' };
  for (const l of lines) {
    const em = l.match(/[\w.+'-]+@[\w-]+(\.[\w-]+)+/);
    if (em && !out.email) { out.email = em[0]; continue; }
    if (/^[+\d][\d\s()\/-]{8,}$/.test(l) && !out.phone) { out.phone = l.replace(/\s+/g, ' '); continue; }
    if (!out.contact) out.contact = l.split(/\s+[-–]\s+/)[0].trim();
  }
  return out;
}

function interpretTracker(rows) {
  const hi = rows.findIndex(r => r.cells.some(c => TRACKER_COLS.student.test(String(c ?? '').trim())));
  if (hi < 0) throw new Error('Could not find the heading row (a column called "Student").');
  const col = {};
  rows[hi].cells.forEach((h, i) => {
    const t = String(h ?? '').trim();
    for (const [k, re] of Object.entries(TRACKER_COLS)) if (col[k] === undefined && re.test(t)) col[k] = i;
  });
  if (col.student === undefined || col.placement === undefined) throw new Error('The sheet needs "Student" and "Placement" columns.');
  const get = (r, k) => col[k] === undefined ? '' : r.cells[col[k]] ?? '';
  const out = [];
  let group = '';
  for (const r of rows.slice(hi + 1)) {
    const raw = firstLine(get(r, 'student'));
    if (!raw) continue;
    if (/^group\b/i.test(raw) || (!get(r, 'placement') && !get(r, 'days') && /\bstudents?\b/i.test(raw))) { group = raw.split(/\s+[-–]\s+/)[0].trim(); continue; }
    const name = raw.replace(/\([^)]*\)/g, ' ').replace(/\s+/g, ' ').trim();     // drops age and nickname
    const kind = r.fills[col.student] || '';
    const row = { line: r.n, group, name, kind };
    if (kind) {
      const placement = firstLine(get(r, 'placement'));
      row.employerName = placement.replace(/\s+[-–]\s+(tbc|tbd)\s*$/i, '').trim();
      const pLines = String(get(r, 'placement')).split('\n').map(x => x.trim()).filter(Boolean);
      row.town = pLines.length > 1 && pLines[1].length < 40 && !/[@\d]/.test(pLines[1]) ? pLines[1] : '';
      Object.assign(row, parseContact(get(r, 'contact')));
      row.checksOk = ticked(get(r, 'checks'));
      row.checksNote = row.checksOk ? '' : firstLine(get(r, 'checks'));
      row.signed = ticked(get(r, 'agreement'));
      row.days = parseDays(firstLine(get(r, 'days')));
      row.startDate = parseDue(get(r, 'due'));
    }
    out.push(row);
  }
  return out;
}

/* ---------- Review dialog ---------- */
let trackerRows = [];
async function importTracker(file) {
  if (!db) return;
  try { trackerRows = interpretTracker(await readXlsxRows(file)); }
  catch (err) { return alert(`${file.name}: ${err.message}`); }
  for (const r of trackerRows) r.studentId = matchStudentByName(r.name)?.id || '';
  showTracker(file.name);
}

function trackerChanges(r, s) {
  if (!s) return [];
  const ch = [];
  const e = employer(s.employerId);
  if (s.status === 'No placement') ch.push('stage → Arranged');
  if (r.employerName && (!e || e.id !== matchEmployer(r.employerName)?.id)) ch.push(`employer → ${r.employerName}${matchEmployer(r.employerName) ? '' : ' (new)'}`);
  if (r.startDate && r.startDate !== s.startDate) ch.push(`start → ${fmtDate(r.startDate, true)}`);
  if (r.days.length && JSON.stringify(r.days) !== JSON.stringify([...(s.days || [])].sort())) ch.push(`days → ${r.days.map(d => DAY_NAMES[d]).join(', ')}`);
  if (r.checksOk && !s.riskAssessment) ch.push('risk assessment + insurance done');
  if (r.signed && !s.parentConsent) ch.push('agreement signed');
  if (r.contact && r.contact !== s.supervisor) ch.push('supervisor details');
  return ch;
}

function showTracker(fileName) {
  const placed = trackerRows.filter(r => r.kind);
  const others = trackerRows.filter(r => !r.kind);
  const opts = [...db.students].sort(sortByClassName).map(s => `<option value="${esc(s.id)}">${esc(nameOf(s))} (${esc(className(s.classId))})</option>`).join('');
  const body = placed.map((r, i) => {
    const s = db.students.find(x => x.id === r.studentId);
    const ch = trackerChanges(r, s);
    const checks = r.checksOk ? 'ELI / H&S ✓' : `<span class="warn">${esc(r.checksNote || 'ELI / H&S not on file')}</span>`;
    return `<tr data-i="${i}">
      <td><input type="checkbox" data-apply ${s && ch.length ? 'checked' : ''}></td>
      <td><strong>${esc(initialOnly(r.name))}</strong><br><small class="muted">${esc(r.group || '')}</small></td>
      <td><select data-student><option value="">Not matched: choose…</option>${opts}</select></td>
      <td><span class="pill ${r.kind}">${r.kind === 'green' ? 'Confirmed' : 'Checks in progress'}</span></td>
      <td>${esc(r.employerName || '')}<br><small class="muted">${esc(r.contact || '')}</small></td>
      <td><small>${checks}${r.signed ? '<br>Agreement ✓' : ''}</small></td>
      <td class="tr-changes"><small>${ch.length ? esc(ch.join('; ')) : (s ? '<span class="muted">Already up to date</span>' : '')}</small></td></tr>`;
  }).join('');
  // Students the app has as arranged but the sheet shows without a placement
  const mismatch = others.map(r => db.students.find(s => s.id === r.studentId)).filter(s => s && s.status !== 'No placement');
  $('#tracker-summary').textContent = `${fileName}: ${placed.length} with a placement (orange or green), ${others.length} with no placement yet (left unchanged).`;
  $('#tracker-table').innerHTML = placed.length
    ? `<table><thead><tr><th></th><th>In sheet</th><th>Student in app</th><th>Sheet status</th><th>Employer</th><th>Checks</th><th>Will change</th></tr></thead><tbody>${body}</tbody></table>`
    : '<p class="muted">No orange or green rows found.</p>';
  $('#tracker-warn').innerHTML = mismatch.length
    ? `<p class="warn">In the app as arranged or completed, but no placement in the sheet: ${mismatch.map(s => esc(nameOf(s))).join(', ')}. Not changed; check with the coordinator.</p>` : '';
  $$('#tracker-table tr[data-i]').forEach(tr => {
    const r = placed[+tr.dataset.i], sel = tr.querySelector('[data-student]');
    sel.value = r.studentId;
    sel.onchange = () => {
      r.studentId = sel.value;
      const ch = trackerChanges(r, db.students.find(x => x.id === r.studentId));
      tr.querySelector('.tr-changes').innerHTML = `<small>${ch.length ? esc(ch.join('; ')) : '<span class="muted">Already up to date</span>'}</small>`;
      tr.querySelector('[data-apply]').checked = !!(r.studentId && ch.length);
    };
  });
  const dlg = $('#dlg-tracker');
  dlg.returnValue = '';
  dlg.onclose = () => { if (dlg.returnValue === 'apply') applyTracker(placed); };
  dlg.showModal();
}

function applyTracker(placed) {
  const today = todayISO();
  let n = 0;
  const newEmployers = [];
  $$('#tracker-table tr[data-i]').forEach(tr => {
    const r = placed[+tr.dataset.i];
    if (!tr.querySelector('[data-apply]').checked || !r.studentId) return;
    const s = db.students.find(x => x.id === r.studentId);
    if (!s) return;
    let e = r.employerName ? matchEmployer(r.employerName) : employer(s.employerId);
    if (!e && r.employerName) {
      e = { id: uid(), created: new Date().toISOString(), name: r.employerName, contacts: [] };
      db.employers.push(e); newEmployers.push(e.name);
    }
    if (e) {
      if (r.town && !e.address) e.address = r.town;
      if (r.contact) e.contact = r.contact;
      if (r.phone) e.phone = r.phone;
      if (r.email) e.email = r.email;
      if (r.checksOk && !e.hsChecked) e.hsChecked = today;     // coordinator has ELI / H&S on file
    }
    Object.assign(s, {
      employerId: e ? e.id : s.employerId,
      status: s.status === 'Completed' ? 'Completed' : 'Arranged',
      startDate: r.startDate || s.startDate || '',
      days: r.days.length ? r.days : (s.days || []),
      supervisor: r.contact || s.supervisor || '',
      supervisorPhone: r.phone || s.supervisorPhone || '',
      supervisorEmail: r.email || s.supervisorEmail || '',
      riskAssessment: r.checksOk || !!s.riskAssessment,
      parentConsent: r.signed || !!s.parentConsent,
      updated: new Date().toISOString(),
    });
    n++;
  });
  if (!n) return;
  changed();
  toast(`Updated ${n} student${n === 1 ? '' : 's'} from the coordinator sheet${newEmployers.length ? `. New employers: ${newEmployers.join(', ')}` : ''}.`);
}

$$('.btn-tracker').forEach(b => b.onclick = () => $('#tracker-file').click());
$('#tracker-file').onchange = e => { const f = e.target.files[0]; e.target.value = ''; if (f) importTracker(f); };
