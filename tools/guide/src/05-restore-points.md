title: Restore points
group: Everyday
lead: A rewind button for each machine's disk. Make one before you try something risky.

![Restore points](shot:11-restore)

Yado One keeps the **four most recent** restore points for each machine. Each shows when it was made. You can **lock** one so it is never thrown away.

## Make a restore point

1. Open **Restore points** and pick the machine from the row of names under the title. It starts on the awake machine. Private machines belong to their person and are not listed.
2. Press **Make a restore point**.
3. It appears in the first free slot. If all four are used, the oldest unlocked one is replaced.

## Go back to one

1. Press **Restore** on the point you want.
2. Read the message: the disk goes back to that moment and everything done since is rolled back. If the machine is running it is suspended first.
3. Confirm. Yado One first saves a **Before a rollback** point, so you can undo the undo.
4. Watch the progress box that appears above the points. It shows the step Yado One is on (checking the saved changes, keeping the disk as it is now, putting the old contents back, making sure it is on the drive, updating the file list), a percentage bar, how long it has been going and **about how long is left**. The time left says "Working out how long this takes…" for the first few seconds, then follows the real speed, and it is corrected as it goes (putting the contents back is the slow part, so the estimate can grow a little when that step starts).
5. When the box says the machine is back at that moment, press **Start** (or start it from Machines). A machine restored this way starts fresh (it boots from its disk) rather than carrying on from a frozen moment.

A disk that changed a lot since the point (for example a Windows Server after a big update) can take many minutes. You can leave the page: the rollback carries on, and the box is there again when you come back. The machine cannot be started, and no other restore point can be made for it, until it has finished. Only one machine is rolled back at a time. Please do not switch the server off meanwhile. If that happens anyway, open Restore points again and roll back to the same point or to **Before a rollback**; everything is checked before anything is written, so a damaged restore point changes nothing and the box says so.

## Lock a point

Press the **lock** on a point to keep it. A locked point is never replaced by itself. If the oldest point is locked and a new one is needed, Yado One stops and tells you. You can unlock it, or choose **Override…** (needs the admin password) to discard that oldest point.

!!! tip "Good moments to make one"
    Before installing software, before a big update, and before testing anything on [Security and Vulnerabilities](topic:sec-vulns) that patches a machine (patching offers to make one for you).
