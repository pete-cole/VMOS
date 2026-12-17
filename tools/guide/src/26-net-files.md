title: Share & network: Files & windows
group: Share & network
lead: Send a file from the awake machine to a sealed one, or open a short network window for a one-off job.

![Files & windows](shot:46-sharefiles)

Machines are kept apart, and anything that crosses needs **your admin password** and is written to the activity log. This tab is where you do those crossings on purpose.

## Send a file between machines

From any machine to another one. Nothing has to be installed in either machine, and the file is read from the source machine's disk.

1. Open [Find files](topic:find-files) and find the file.
2. Press **Send to another machine**, choose the destination and press **Approve and send**, then type the admin password.
3. The file lands in the destination's `vmos-transfers` folder. It is written straight into the destination's disk when that machine is switched off; otherwise it waits under **Edits and transfers** and is written when the machine is switched off.

To put a file from your own computer into a machine, use [File transfer](topic:file-transfer) in the machine's ⋮ menu.

## Open a network window

A window lets the running machine reach **exactly one address** for a few seconds, whatever the rules say, then it closes by itself. It is handy for a one-off job. For something lasting, add a rule.

1. Type the **Address** and **Port** the machine needs (the port starts at 445, file sharing).
2. Choose **TCP** or **UDP**, and slide the duration (5 to 60 seconds).
3. Press **Open the window** and type the admin password.
4. A message says *Open to address:port for N seconds, then it closes by itself*.

## How machines are kept apart

The bottom of the tab repeats the three promises: **a machine is only decrypted in memory while it is awake**, a **walled-off network** (what machines may reach is decided by your zones and rules; anything not allowed is blocked), and **you approve crossings** (admin password plus the activity log).
