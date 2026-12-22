title: VM Backups & Disaster Recovery
group: Everyday
lead: Full, incremental, differential and "new full" backups of whole machines, compressed and encrypted, kept wherever you choose on Storage. Look inside a backup, find a file across every backup you have, or restore by overwriting a machine or by bringing it back as a new one, including on a different server.

**VM Backups & Disaster Recovery** is in the left menu. Looking at the page needs only the signed-in console. **Every change asks for the admin password** (or an open admin window, see [Developers](topic:developers)), and is written to the log. The Public Preview cannot reach this page.

!!! tip "Guided or manual, your choice"
    Everything on this page -- setting up the plan, and restoring a backup -- can be done two ways: step by step with the **Guided setup…** and **Guided restore…** buttons, which explain each choice in plain words as you go, or directly on the **Plan** card and the per-backup **Restore…** dialog described below. Both end up calling the same plan and the same restore -- pick whichever suits you.

## The page at a glance

![The VM Backups page](shot:49-vmbackup)

The page has three parts: **Destinations**, the one **Plan**, and a card for each machine in the plan with its own backup history.

## Turn on a destination

A backup needs somewhere to live. The **Destinations** card lists every place Storage knows about -- this server's own drive, and any pool, NAS or cloud connection you have set up on [Storage](topic:storage) -- with a switch for each one. Nothing is backed up anywhere until you turn its switch on.

A destination that is read-only, or an iSCSI connection (a drive, not a folder), cannot be turned on; the reason is shown next to it.

!!! tip "Off this server is the point"
    This server's own drive is always offered, but it protects you only against losing a machine, not against losing the server itself. A NAS or cloud connection that is off this server is what makes this a *disaster recovery* feature rather than just an undo button -- turn on at least one if you can.

If Storage has nothing set up yet (no pools, no NAS, no cloud connection), the page says so and links straight to [Storage](topic:storage) to add one.

## Set up the plan

There is one backup plan. In the **Plan** card, choose:

- **Machines to back up** -- tick as many as you like.
- **Destination** -- only destinations you turned on above are offered.
- **Keep backups for** -- a retention policy, in days. After every backup, whole backup chains older than this are removed automatically. The newest chain is never removed, so there is always at least one backup to fall back on.
- **Between full backups, keep** -- either **incremental** (small and quick, but a restore replays every step since the last full, in order) or **differential** (bigger over time, but a restore only ever needs the full backup plus the single latest differential).

Press **Save plan** and give the admin password.

## Run it on its own

Below the plan's own fields, **Back up automatically on a schedule** turns on a schedule for the whole plan: every day, every week on a day you choose, or every month on a day you choose, all at a time you choose. Once it is on, every machine in the plan is backed up on its own, with no password asked at the time -- only changing the schedule itself needs one. A line next to it reads the schedule back in plain words ("Every Saturday at 02:00") as you set it, so there is no need to guess what the fields mean together.

**Start a fresh full backup automatically after** does for the whole plan what **New full (destroy earlier backups)** does by hand: once the newest full backup at a destination is this many days old, the *next* backup -- scheduled or by pressing **Back up now** -- starts a fresh chain on its own instead of continuing the old one. Leave it at 0 to never do this automatically.

!!! tip "The server was off when a scheduled backup was due"
    If the server was not running at the time, the schedule does not try to catch up hours later at a surprising moment -- it waits quietly for the next scheduled time instead.

## Back up a machine

Once a machine is in the plan and a destination is turned on, its own card appears with two buttons:

- **Back up now** -- makes a backup. The first one is always a **full** backup; after that, it follows whichever kind the plan says to keep (incremental or differential).
- **New full (destroy earlier backups)** -- starts over: a fresh full backup, and every earlier backup of this machine at this destination is removed. Use it to stop a long chain from growing, or just to start clean.

| Kind | What it holds | What a restore needs |
|---|---|---|
| **Full** | Every bit of the machine's disks, on its own | Just itself |
| **Incremental** | Only what changed since the last backup of any kind | The full backup, then every incremental since it, in order |
| **Differential** | Everything that has changed since the last full backup | The full backup, then only the single latest differential |
| **New full** | A fresh full backup; every earlier backup here is removed | Just itself -- it starts a new chain |

Each backup is listed under the machine with how long ago it finished and its kind, newest first.

## Look inside a backup without restoring it

Sometimes you want one file back, not the whole machine. Press **Browse files…** next to any backup to look inside it: Yado One rebuilds that backup's disks on the side (nothing on the real machine is touched), and you can open volumes and folders and download any single file straight from the dialog, the same way you would from a machine's own **File transfer** page. Close the dialog when you are done -- it cleans up after itself either way, but closing it frees the space sooner.

This needs no restore, overwrites nothing, and does not need the machine to be off. Every time you look inside a backup, and every file you download from one, is written to the log.

!!! tip "Why there is no file system to browse"
    A few backups hold a disk Yado One does not recognize a file system on -- an unusual partition layout, or a disk that was never formatted inside the machine. The dialog says so plainly rather than showing an empty folder.

## Find a file across your backups

Press **Find a file…**, above the machine cards, to search by name across backups instead of opening them one at a time. Choose:

- **Everywhere**, or **This machine** -- search every machine in the plan, or pick one.
- **From** / **To** -- an optional date range. Leave both blank to search the newest backups first.
- the file or folder name to look for.

Results are grouped by machine and by which backup they were found in, newest first, with a **Download** button on each file -- no need to open **Browse files…** separately first. A search only looks at complete backups at the destination the plan uses, and only at names (it does not search file contents).

!!! tip "A search can stop early, on purpose"
    Looking inside many backups takes real time, so a search looks at a bounded number of the newest matching backups and stops after a little while either way, rather than running without limit. If it stopped before covering everything, it says so -- narrow the machine or the date range and search again to look further back.

## Restore a backup

Press **Restore…** next to any backup to open the restore dialog, which reminds you in plain words what that kind of backup holds. Choose:

- **Overwrite `<machine>` as it is** -- the machine must be switched off first. Everything on its disks is replaced with the backup's content.
- **Create a new machine** -- leaves the original untouched. This is the usual way to test a backup actually works, or to bring a machine back on a different server (restore this server's own [Backup/Restore Config](topic:developers) onto the other server first, then restore the VM Backup there).

![Choosing how to restore a backup](shot:49-vmbackup-restore)

Give the admin password to confirm. A restore to a new machine finishes with the machine ready to start; an overwrite finishes with the original machine's disks replaced.

!!! warning "Overwriting cannot be undone"
    Restoring onto an existing machine replaces its disks with the backup's content for good. If you are not sure, restore to a new machine first and check it, then decide.
