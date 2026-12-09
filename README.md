# Work Placements

A single-page tool for managing T Level industry placements (315 hours minimum for most routes).

For each student it records the employer, which days they attend, hours per day and start date, then works out the hours they should have done to date and when they will reach their target. It flags anyone who won't make it by the class deadline, and reminds you to contact each employer every 3 months.

## What's on the dashboard

- **Counts:** on placement, arranged but not started, no placement yet, won't meet hours in time, employer contacts due.
- **Employer contacts due:** employers with students on placement whose last contact was 3+ months ago (or never, counted from the placement start). "Contacted today" logs it. "Add reminders to Outlook" downloads a calendar file with one reminder per employer. It holds employer names and contact details only, no student data. Download it again after logging contacts; Outlook updates the existing reminders.
- **Needs attention:** missing agreement or risk assessment, employer H&S check over a year old, won't reach hours before the end date or deadline, confirmed timesheet hours well behind expected, starting soon but not confirmed.
- **Placements table:** expected hours to date with a progress bar, projected date the target is reached, employer contact details and when they were last contacted.
- **Progress by class** bars and a **stage board** (No placement yet, Arranged, On placement, Completed), with a coloured bar on each card showing the class. Set class colours in Settings > Classes. When a student leaves, open them and press Delete. "On placement" is automatic once the start date passes.

## Moving students and recording sickness

- **Drag a card** on the stage board to another column to change the stage. A message offers Undo. Cards in Arranged or On placement show **Complete details** until employer, start date, days and hours are filled in.
- Dropping on **On placement** sets the start date to today if there isn't one (or asks before moving a future start date). Dragging back to **Arranged** asks before clearing the start date.
- **Sickness:** open a student and press **Mark sick today**, or add any date under Absences (Sick or Other absence, with hours). Up to 35 sick hours still count towards the target (DfE guidance, changeable in Settings). Sick hours over that, and other absences, are taken off expected hours and push the finish date back. Record the date and hours only, not the illness.

## Importing placement agreements

Press **Import agreement** (Dashboard or Students) or drag one or more `.docx` agreements onto the page. The file is read in the browser on this PC and is never uploaded. The app picks out the employer, student, placement dates, workplace address and postcode, working days, hours (from start and finish times, or weekly hours), and the line manager's name, phone and email. It shows them in a form to check before saving. Saving creates or updates the employer, never blanking existing details, links the student and sets them to Arranged.

Reading stops at the "Job Profile" heading, so the Student Details Sheet (date of birth, medical information, emergency contacts) is never read, even when filled in.

## How hours are worked out

Expected hours = hours from earlier placements + (each attendance day from the start date to today × hours per day). England and Wales bank holidays are skipped automatically (worked out from the standard rules, checked against GOV.UK for 2021 to 2029). Every other attendance day counts, including college holidays. One-off extra bank holidays can be added in Settings > Other days off. Hours only count once the stage is Arranged. This is an estimate from the pattern, not a timesheet. Put confirmed hours in the student record when you get timesheets and the dashboard flags any that are more than two days behind.

Set in Settings: default hours required (315), contact interval (3 months), other days off, and per class an hours target (for example 750 for Early Years Educator) and a "hours due by" deadline.

## How the data is protected

- **Nothing is stored on Render or any server.** Render only serves the page's code. The page's security policy (`connect-src 'none'`) stops it from sending data anywhere, even by mistake.
- **Data lives in one encrypted file** (`placements.enc.json`) in a folder you choose on your PC. It is encrypted with AES-256-GCM. The key comes from your password (PBKDF2-SHA256, 600,000 iterations). Without the password the file is unreadable, so a copied or lost file exposes nothing.
- **No password reset.** If you forget the password, the data is gone. Keep it in a password manager.
- **Auto-lock** after 10 minutes idle, plus a Lock button. Locking clears the data from memory.
- **Minimal student record.** Only student number, first name, surname initial, college email and class are kept. Surnames are cut to one letter on import, on manual entry and in any older data when it is next opened. Every other column, including personal email, is dropped before anything is saved.
- The browser keeps only a pointer to the folder. No student data goes into browser storage or cache.

## Saving and backups

Every change is saved within half a second to:

1. `placements.enc.json`: the live data
2. `backups\placements-<date-time>.enc.json`: one copy per save, newest 200 kept
3. `daily\placements-<date>.enc.json`: one per day, newest 400 kept

Put the folder inside your **college OneDrive** (for example `OneDrive - <College>\Work Placements`). Then every save is also uploaded off the PC and versioned by OneDrive, under the college's own data agreements. Settings also has **Download encrypted backup** and **Restore from backup file**.

If a save fails (OneDrive stopped, drive unplugged), a red **NOT SAVED** message appears and the page warns you before closing.

## Using it on a Windows work PC

1. Open the Render URL in **Microsoft Edge** (or Chrome). Firefox can't save to folders, so it won't work.
2. Click **Choose data folder** and pick or create a folder in your college OneDrive.
3. Set a password (12+ characters).
4. Settings → add your classes, then Students → **Import students** and paste your list straight from the spreadsheet, heading row included.
5. Pin the tab or add it to favourites. Next time: open it, type the password, and Edge may ask you to allow folder access again.

You can also run it without Render: copy the `public` folder to the PC and open `index.html` in Edge. Hosting on Render just means updates arrive without copying files.

## Deploying to Render

1. In Render: **New → Blueprint**, pick this repository. It reads `render.yaml`.
2. Or **New → Static Site**: publish directory `public`, build command blank. Then add the headers from `render.yaml` under Settings → Headers.

## Before using live data

Check with your college's Data Protection Officer. Things they will likely ask:
- Lawful basis (normally public task / safeguarding duties around placements)
- That storage is on college systems (college OneDrive, not personal cloud)
- Retention: use Settings → Retention to delete records at the end of the year, and delete old files in `backups\` and `daily\`
- Who else has access: nobody but you unless you share the password
