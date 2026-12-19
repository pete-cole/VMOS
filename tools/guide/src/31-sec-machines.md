title: Security: Machines & software
group: Security and Vulnerabilities
lead: See what is installed on each machine, how recently it was read, and what is waiting.

![Machines & software](shot:56-vuln-machines)

Yado One keeps a list of what is installed on each machine, read straight from its disk (nothing is installed inside the machine). The list is compared with new public vulnerabilities every day, **even for machines that are switched off**. Refresh the list from time to time by checking the machine.

## Computers outside Yado One

Real computers that you enrolled on the [Seclusion](topic:net-seclusion) tab appear here too, marked **Outside Yado One**. They are read by the small check-in program on each one (not from a disk), and compared with the same lists. Yado One cannot patch them from here: the card has a **Seclusion and Begin Remediation** button instead, which opens the tab where you can ask the computer to fix itself. A weakness being used in attacks that such a computer has not fixed cuts it off from Yado One.

## Each machine's card

* **How many programs were checked**, how many weaknesses and how many are being exploited.
* **Updates waiting in Windows** for Windows machines.
* **When it was last read.**
* Buttons: **Check now** (reads just this machine), **Patch**, and **Restart** if an update is waiting for one.

A sleeping machine is read **from its disk, without starting it**. A machine whose disk cannot be read from outside (an encrypted or unusual disk) is listed as unreadable, with the reason; Yado One never starts a machine or asks anything inside it to read it.

## Look through the software

1. Open a machine's **Software** list.
2. Type in **Search installed software** to find a program.
3. The list shows each program and its version. If a program matters and Yado One does not recognise it, teach it the name (see [Sources & alerts](topic:sec-sources)).

![The installed software](shot:57-vuln-software)

## The computer Yado One runs on

The server itself is listed as the last card. **Yado One does not patch the computer it runs on**: changing the system underneath a running control program is a job to do deliberately.

1. Press **Show update commands**.
2. Run the commands in a terminal on the server.
3. Press **Check now** on that card. Yado One reads the server again and tells you what is left.

## Private machines

A machine that belongs to one person is not listed for reading here: only its owner can open it. Patch a machine made from the **template**, copy it into a new template and give people new copies, or ask the person to run the updates inside their machine.
