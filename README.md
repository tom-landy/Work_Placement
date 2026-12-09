# Work Placements

A single-page tool for managing T Level industry placements (315 hours minimum for most routes).

For each student it records the employer, which days they attend, hours per day and start date, then works out the hours they should have done to date and when they will reach their target. It flags anyone who won't make it by the class deadline, and reminds you to contact each employer every 3 months.

## What's on the dashboard

- **Counts:** on placement, arranged but not started, no placement yet, won't meet hours in time, employer contacts due.
- **Employer contacts due:** employers with students on placement whose last contact was 3+ months ago (or never, counted from the placement start). "Contacted today" logs it. "Add reminders to Outlook" downloads a calendar file with one reminder per employer. It holds employer names and contact details only, no student data. Download it again after logging contacts; Outlook updates the existing reminders.
- **Needs attention:** agreement not signed, won't reach hours before the end date or deadline, confirmed timesheet hours well behind expected, starting soon but not confirmed.
- **Placements table:** expected hours to date with a progress bar, projected date the target is reached, employer contact details and when they were last contacted.
- **Progress by class** bars and a **stage board** (No placement yet, Arranged, On placement, Completed), with a coloured bar on each card showing the class. Set class colours in Settings > Classes. When a student leaves, open them and press Delete. "On placement" is automatic once the start date passes.

## Moving students and recording days out

- **Drag a card** on the stage board to another column to change the stage. A message offers Undo. Cards in Arranged or On placement show **Complete details** until employer, start date, days and hours are filled in.
- Dropping on **On placement** sets the start date to today if there isn't one (or asks before moving a future start date). Dragging back to **Arranged** asks before clearing the start date.
- **Attendance calendar:** open a student to see every month of their placement up to today. Each placement day counts as worked unless you change it, so you can fill it in after the fact. Click a day to switch it between green (attended) and red (out). Click a day they don't normally attend (including a bank holiday) to add it as an extra day worked. Use **Part day out** for an afternoon off.
- **Days out:** click the day in the calendar, or press **Out today**. Hours out are taken off the hours to date and push the finish date back. (DfE guidance lets up to 35 hours of absence count towards the target; the app doesn't apply that, so its figures are on the cautious side.) Record the date only, not the reason.

## Importing the coordinator's tracker sheet

**Import coordinator sheet** (Dashboard or Students, or drag the .xlsx onto the page) reads the coordinator's spreadsheet in the browser. The file never leaves the PC.

- Rows coloured **orange** (being arranged) or **green** (confirmed) set the student to Arranged. They show as On placement once the start date is reached. Uncoloured rows are left alone.
- From each coloured row it takes the employer (a trailing "- TBC" is dropped), the contact name, phone and email, the days, and the start date from "Due out" (for example "10 NOV 26 onwards").
- A tick in the agreement column marks the agreement signed. A note there (such as "sent out") does not.
- Students are matched by first name and surname initial. Unmatched rows can be matched by hand in the review table. Nothing is applied until you click **Apply ticked rows**, and nothing is blanked out.
- It warns about students the app has as arranged but the sheet shows with no placement. It doesn't change them.
- **Not read:** the ELI / H&S column, the Notes column, and the age and town under each student's name. Hours per day aren't in the sheet, so set them per student.
- Columns are found by their headings (Student, Placement, Placement Contact Details, Placement Agreement…, Placement Day, Due out), so the order can change.

## Importing placement agreements

Press **Import agreement** (Dashboard or Students) or drag one or more `.docx` agreements onto the page. The file is read in the browser on this PC and is never uploaded. The app picks out the employer, student, placement dates, workplace address and postcode, working days, hours (from start and finish times, or weekly hours), and the line manager's name, phone and email. It shows them in a form to check before saving. Saving creates or updates the employer, never blanking existing details, links the student and sets them to Arranged.

Reading stops at the "Job Profile" heading, so the Student Details Sheet (date of birth, medical information, emergency contacts) is never read, even when filled in.

## How hours are worked out

Expected hours = hours from earlier placements + (each attendance day from the start date to today × hours per day). England and Wales bank holidays are skipped automatically (worked out from the standard rules, checked against GOV.UK for 2021 to 2029). Every other attendance day counts, including college holidays. One-off extra bank holidays can be added in Settings > Other days off. Hours only count once the stage is Arranged. This is an estimate from the pattern, not a timesheet. Put confirmed hours in the student record when you get timesheets and the dashboard flags any that are more than two days behind.

Set in Settings: default hours required (315), contact interval (3 months), other days off, and per class an hours target (for example 750 for Early Years Educator) and a "hours due by" deadline.

## How the data is protected

- **Nothing is stored on Render or any server.** Render only serves the page's code. The page's security policy (`connect-src 'none'`) stops it from sending data anywhere, even by mistake.
- **Data lives in one encrypted file** (`placements.enc.json`) in a folder you choose, such as a secure shared drive. It is encrypted with AES-256-GCM using a random data key. Without a user's email and password the file is unreadable, so a copied or lost file exposes nothing.
- **User accounts.** Each user signs in with their email and their own password. The data key is locked separately for each user: an RSA key pair per user, with the private key protected by their password (PBKDF2-SHA256, 600,000 iterations). Every user can see and change everything.
- **Change log.** Every save records who (initials), when and what changed, for example "Changed student Alex A: stage No placement yet → Arranged, start date blank → 2026-09-09". Notes and addresses are logged as "changed" without their text. The log is inside the encrypted file and has its own tab, with a filter and CSV export.
- **Password resets.** Any user can reset another user's password to a temporary one, which must be changed at next sign-in. If every user forgets their password, the data is gone, so keep at least two users.
- **Auto-lock** after 10 minutes idle, plus a Lock button. Locking clears the data from memory.
- **Minimal student record.** Only student number, first name, surname initial, college email and class are kept. Surnames are cut to one letter on import, on manual entry and in any older data when it is next opened. Every other column, including personal email, is dropped before anything is saved.
- The browser keeps only a pointer to the folder. No student data goes into browser storage or cache.

## Users and sharing

- **First user:** on an empty folder you create the first account (email, initials, password). A data file from before user accounts asks for its old password once, then you create your account and the old password stops working on the live file.
- **Adding a user:** Settings → Users. Enter their college email, initials and a temporary password (**Suggest** makes one). Give them the temporary password in person or by phone. They also need access to the shared folder.
- **Removing a user:** Settings → Users → Remove. The data is re-encrypted with a new data key, so their password stops working on the live file and any open session of theirs is signed out. Backup files made before the removal still open with their old password, and they keep any copies they made, so also remove their folder access.
- **Two people at once:** before each save the app checks whether someone else saved since you opened the data. If they did, your version is downloaded as a backup file and you choose to load theirs (recommended) or overwrite with yours. When you come back to the tab with nothing unsaved, it loads other people's changes automatically.
- **What the log can't prove:** the app writes the log. Anyone with folder access and a valid password could in principle edit the file with their own tools, so treat the log as a working record, not tamper-proof evidence. Your shared drive's own access logs are the backstop.

## Saving and backups

Every change is saved within half a second to:

1. `placements.enc.json`: the live data
2. `backups\placements-<date-time>.enc.json`: one copy per save, newest 200 kept
3. `daily\placements-<date>.enc.json`: one per day, newest 400 kept

Put the folder on the college's **secure shared drive** (or college OneDrive). On a network drive, Edge needs the drive reachable, so from home connect to the VPN before signing in. If the drive drops mid-session, saves fail with a red **NOT SAVED** message and your changes stay on screen until it is back. Settings also has **Download encrypted backup** and **Restore from backup file**.

If a save fails (OneDrive stopped, drive unplugged), a red **NOT SAVED** message appears and the page warns you before closing.

## Using it on a Windows work PC

1. Open the Render URL in **Microsoft Edge** (or Chrome). Firefox can't save to folders, so it won't work.
2. Click **Choose data folder** and pick or create the folder on the shared drive (use the drive letter it's mapped to, e.g. `S:\Work Placements`).
3. Create your account: college email, initials, password (12+ characters). Then add colleagues in Settings → Users.
4. Settings → add your classes, then Students → **Import students** and paste your list straight from the spreadsheet, heading row included.
5. Pin the tab or add it to favourites. Next time: open it, sign in, and Edge may ask you to allow folder access again. From home, connect to the VPN first.

You can also run it without Render: copy the `public` folder to the PC and open `index.html` in Edge. Hosting on Render just means updates arrive without copying files.

## Deploying to Render

1. In Render: **New → Blueprint**, pick this repository. It reads `render.yaml`.
2. Or **New → Static Site**: publish directory `public`, build command blank. Then add the headers from `render.yaml` under Settings → Headers.

## Before using live data

Check with your college's Data Protection Officer. Things they will likely ask:
- Lawful basis (normally public task / safeguarding duties around placements)
- That storage is on college systems (the secure shared drive, not personal cloud)
- Retention: use Settings → Retention to delete records at the end of the year, and delete old files in `backups\` and `daily\`
- Who has access: the users listed in Settings → Users, who also need access to the shared folder. Review the list each term.
- The change log holds student names (first name and surname initial). Deleting a student doesn't remove past log lines about them; the log keeps the newest 20,000 entries.
