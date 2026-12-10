title: Security: Sources & alerts
group: Security and Vulnerabilities
lead: Where the information comes from, when VMOS checks, how you are told, and how to teach it a program's name.

![Sources & alerts](shot:59-vuln-sources)

## Where the information comes from

Several independent public sources are read, because none of them knows everything. **Only the names and versions of software ever leave VMOS** (to ask "is this version known to be vulnerable?"). Nothing about your files or users. Each source shows when it was last read, how many records it gave, and why it failed if it did. If the oldest source is more than a day and a half old, the first page warns you.

## When it checks

1. Choose whether the **daily check** is on, and the **time**: pick a time when nobody is working. If switched off, it checks only when you ask.
2. Choose **Also read sleeping machines**. VMOS already reads every machine from its disk without starting it; this switch matters only for a machine whose disk cannot be read from outside. If nothing is awake, VMOS starts that machine for a minute or two, asks the optional helper inside it, and puts it back.
3. Between checks, the stored list is compared with every new vulnerability, so a weakness published tonight is flagged tomorrow even for machines that were off.

## What patching does by default

* **Make a restore point first**: leave it on so you can rewind a machine if an update breaks something.
* **Restart afterwards when an update needs it**: kernel and Windows updates protect a machine only after a restart.

## How you are told

Alerts always appear on the [Alerts & history](topic:sec-history) tab and as a badge on the menu. You can also be sent a message when a check finds something new.

1. Choose the **smallest severity to be told about**. Alerts about weaknesses already being exploited always go out.
2. **E-mail:** fill the server, port, user name (if the server needs one), password, the **Send to** addresses (separate several with commas) and the security setting. Press **Save and send a test e-mail**.
3. **Web hook:** for chat tools and monitoring systems that accept a simple JSON message (Slack, Teams, Discord and others do, sometimes through a small adapter). Paste its address and press **Save and send a test message**.
4. Passwords and keys are saved and never shown again: leave the box empty to keep them.

## Optional: a faster public database

The US government's database (NVD) answers anyone, but faster with a **free key from nvd.nist.gov**. Paste it in **Public database key**. It is used only to look up programs on Windows machines.

## Teaching VMOS a program's name

Programs are recognised by name. If VMOS does not recognise one you care about, tell it which **vendor** and **product** the public database uses. Find them on nvd.nist.gov, in the program's "CPE" entry, for example vendor `videolan`, product `vlc_media_player`. Type part of the name on the machine, and the vendor and product, and save.

Press **Save settings** at the bottom to keep your changes.
