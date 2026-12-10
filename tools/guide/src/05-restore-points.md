title: Restore points
group: Everyday
lead: A rewind button for each machine's disk. Make one before you try something risky.

![Restore points](shot:11-restore)

VMOS keeps the **four most recent** restore points for each machine. Each shows when it was made. You can **lock** one so it is never thrown away.

## Make a restore point

1. Open **Restore points** and pick the machine from the row of names under the title. It starts on the awake machine. Private machines belong to their person and are not listed.
2. Press **Make a restore point**.
3. It appears in the first free slot. If all four are used, the oldest unlocked one is replaced.

## Go back to one

1. Press **Restore** on the point you want.
2. Read the message: the disk goes back to that moment and everything done since is rolled back. If the machine is running it is suspended first.
3. Confirm. VMOS first saves a **Before a rollback** point, so you can undo the undo.
4. Start the machine to continue. A machine restored this way starts fresh (it boots from its disk) rather than carrying on from a frozen moment.

## Lock a point

Press the **lock** on a point to keep it. A locked point is never replaced by itself. If the oldest point is locked and a new one is needed, VMOS stops and tells you. You can unlock it, or choose **Override…** (needs the admin password) to discard that oldest point.

!!! tip "Good moments to make one"
    Before installing software, before a big update, and before testing anything on [Security and Vulnerabilities](topic:sec-vulns) that patches a machine (patching offers to make one for you).
