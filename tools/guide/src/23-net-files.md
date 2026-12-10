title: Share & network: Files & windows
group: Share & network
lead: Send a file from the awake machine to a sealed one, or open a short network window for a one-off job.

![Files & windows](shot:46-sharefiles)

Machines are kept apart, and anything that crosses needs **your admin password** and is written to the activity log. This tab is where you do those crossings on purpose.

## Send a file between machines

From the machine that is awake, to a machine that is sealed. The file lands in the destination's inbox.

1. Put the file in the **outbox** folder of the awake machine (on Linux `/var/spool/vmos/outbox`). This one step needs the optional helper inside the machine: see [Screen](topic:screen). From a machine that is switched off or frozen you do not need it: see the last line below.
2. On this tab, under **Send a file between machines**, choose the **File from the awake machine** and **Send to** the destination machine.
3. Press **Approve and send** and type the admin password.
4. A message says where it arrives inside the destination.

To send from a machine that is switched off or frozen, use [Find files](topic:find-files): find the file and press **Send to another machine**. Nothing has to be installed. The file lands in the destination's `vmos-transfers` folder, written straight into its disk when it is off.

## Open a network window

A window lets the running machine reach **exactly one address** for a few seconds, whatever the rules say, then it closes by itself. It is handy for a one-off job. For something lasting, add a rule.

1. Type the **Address** and **Port** the machine needs (the port starts at 445, file sharing).
2. Choose **TCP** or **UDP**, and slide the duration (5 to 60 seconds).
3. Press **Open the window** and type the admin password.
4. A message says *Open to address:port for N seconds, then it closes by itself*.

## How machines are kept apart

The bottom of the tab repeats the three promises: **only one machine is awake and decrypted at a time**, a **walled-off network** (what machines may reach is decided by your zones and rules; anything not allowed is blocked), and **you approve crossings** (admin password plus the activity log).
