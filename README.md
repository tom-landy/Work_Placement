# Work Placements

A single-page tool for tracking student work placements: who is on placement today, what stage everyone else is at, employers, risk assessments and consent.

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
