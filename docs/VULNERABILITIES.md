# Security and Vulnerabilities

VMOS keeps a list of the software installed on each machine, compares it every day with public vulnerability databases, tells the administrator which
machines are affected, patches them with one click, and then **reads each machine again to prove the weakness is gone**.

The screen is *Security and Vulnerabilities* in the left menu. A red number on the menu means a weakness is being exploited by attackers right now or is critical;
an amber number means something can be patched. The ✦ button at the top starts a three-minute tour of the screen.

## The six tabs

| Tab | What it is for |
|---|---|
| **Vulnerabilities** | Every known weakness, worst first: the ones attackers are using now, then the newest, then by severity. Each card says which machines have which software installed, what version fixes it, and has **Patch**, **Details** and **Set aside**. Filters: needs attention, being exploited, new, can be patched, waiting for restart, set aside. |
| **Machines & software** | One card per machine (and one for the VMOS server itself): how recently it was read, what is installed, its weaknesses, and buttons to **Check now**, **Patch this machine** and **Restart**. |
| **Alerts & history** | Alerts that were sent, every patch with its proof, every daily check and which sources answered. |
| **Sources & alerts** | Where the information comes from and whether each source answered; when the daily check runs; patching defaults; e-mail and web hook alerts; program-name aliases. |
| **Passwords & backups** | The volume and admin passwords, backups, *Lock vault now*. (This was the old Security page.) |
| **Activity log** | The tamper-evident record of everything done in VMOS, including every patch, restart and setting changed here. |

## How it knows what is installed: the helper, version 2

Each machine is read by the **helper**, the small program you install inside the machine once. Version 2 of the helper can do exactly three things for the host,
and nothing else: **read** what is installed, **install a list of updates** the host worked out, and **restart**. It does not run arbitrary commands, and the update list is
checked strictly (package names or KB numbers only) before anything runs.

- **New machines** get it from the normal helper steps (Help → *What is the helper?*).
- **Machines that already have the helper** need the new file once. Copy `agent/vmos_agent.py` into the machine and run the installer again
  (`agent/install-linux.sh`, or `agent\install-windows.ps1` from an elevated PowerShell); both now restart the helper so the new version takes over. Checking a machine whose helper is too old
  stops with a message saying so.
- **Linux:** the helper reads the package database (`dpkg`) and patches with `apt-get install --only-upgrade`. Debian, Ubuntu and Mint are fully supported; other families
  (RPM-based) are listed in the inventory but cannot be matched or patched yet.
- **Windows:** the helper reads the registry, installed updates and the Windows Update agent, and patches through Windows Update. See *Limits* below: this is written but untested on real Windows.

## The daily check

At the chosen hour (03:00 by default) VMOS asks the public sources about the software it has on file, matches the answers against every machine, and records what is
**new**. Because it matches against the stored list, a new CVE published today is found for machines that are switched off as well; the list is only as fresh as the last time each machine was read.

Besides the daily check:

- The machine that is awake is quietly read again when its last reading is more than six hours old (with a 30-minute back-off if it fails).
- **Check now** reads the awake machine and refreshes the feeds.
- **Check every machine** (admin password) also starts each sleeping machine in turn, reads it and puts it back. The daily check does this too if you leave *Also read sleeping machines* on, but only when nothing is awake.
- The check runs while the vault is unlocked. After a server restart, unlock once; a check that was missed runs then.

### Sources

| Source | What it gives | Used for |
|---|---|---|
| **CISA Known Exploited Vulnerabilities** | The list of weaknesses attackers are using now | Putting those first; marks ransomware use and CISA's due date |
| **OSV.dev** (Ubuntu and Debian security data) | The exact package version that fixed each weakness | Linux matching, which must follow the distribution's own version numbers |
| **Microsoft Security Update Guide** | Every Windows and .NET fix and the build that contains it | Windows, IIS and .NET |
| **NIST National Vulnerability Database** | The reference CVE list with affected versions | Ordinary software on any system (an optional free API key makes it faster) |
| **FIRST EPSS** | The chance a weakness will be exploited soon | Ranking |

Only **public** information is downloaded, only from these addresses over HTTPS, and only what is needed. What VMOS asks is limited to software names, versions and the operating system release
(for example "openssl 3.0.2-0ubuntu1.12 on Ubuntu 22.04" or "IIS on Windows Server 2019 build 17763.5122"). **Machine names, addresses and files are never sent to a source.** Alerts you set up do contain machine names and CVE numbers,
and go only to the mail server or web hook you give.

A source that cannot be reached is shown with the reason; the check goes on with the rest. A weakness is only ever called **fixed** after the machine was read again and the
fix was seen; a source being down never makes a weakness disappear.

## Patching, and how it is proved

**Patch** (on one weakness, on one machine, or *Patch everything*) shows a preview first: for each machine, exactly which packages or updates will be installed, whether a restart will be needed,
and which items cannot be patched automatically and why. Then, with your **admin password**:

1. The plan is built from the machine's own latest reading (never from the feed alone). On Windows, only updates Windows Update actually offers to that machine are included; if the fix is not offered yet, the item says so instead of pretending.
2. A **restore point** is made (you can untick this), so a bad update can be rolled back from *Restore points*.
3. The awake machine is patched in place. A sleeping machine is started, patched and put back; whole jobs hold the single awake slot so nobody else is pushed out half way.
4. If an update needs a restart, the machine is restarted (you can untick this; the weakness then stays *waiting for restart* until you do it).
5. The machine is **read again**. Every item gets one of: *Fixed and confirmed*, *Fixed after restart*, *Still vulnerable* (with the reason, for example "the fix is not in this machine's software sources yet") or *Could not be checked*.
6. The result is recorded in *Alerts & history* and the activity log, with the before and after versions.

Machines that belong to one person (**private** machines) are never read or patched from the console, because the operator has no key to them. Patch the **template** they are made from: copies built from it afterwards start up to date. A machine that was already built from it stays as it is, and its owner
updates it themselves. The VMOS server itself is read-only here: the screen shows the exact `apt-get` commands to run in a terminal on the server.

Jobs run one at a time, can be cancelled, and survive a closed browser tab: the job card shows progress, and the proof dialog opens when it finishes.

### Setting aside

**Set aside** hides a weakness for one machine or all of them, for a time you choose, with a reason (for example "mitigated by the firewall"). It is recorded, counted separately, and can be undone with *Stop setting aside*.

## Alerts

Under *Sources & alerts*: an **e-mail** (your own SMTP server, with a *Save and send a test* button) and/or a **web hook** (the same message as JSON, for chat tools and ticket systems), and the smallest
severity to be told about. A message is sent when a check finds something **new**, and it names the machines and software, for example:
"3 new weaknesses on 2 machines, 1 being exploited in attacks. Web server (IIS) has IIS 10.0.17763.5122 installed. Fixed in 10.0.17763.6532."

**Program-name aliases** teach VMOS that a program you installed by hand is the same product a database knows by another name.

## Limits you should know about

- **Feeds are tested against sample data, not the live sites.** The formats of CISA, OSV, Microsoft and NVD were written from their published documentation and checked against stored samples (the CISA file's shape was confirmed against the live file). If a vendor changes its format, that one source shows "unavailable" with the reason; send that text and the reader can be fixed quickly.
- **Windows is untested.** The Windows reader and patcher, and the IIS / .NET matching, have only been run against a simulated machine. No real Windows machine has been read or patched yet.
- **Not run in a real guest yet.** The helper's three requests are tested over a simulated link and against a real `dpkg` database; a full run inside a real virtual machine through virtio-serial has not been done.
- **Fixes that need a subscription** (for example Ubuntu Pro / ESM) are shown as "no fix published yet", because they are not in the ordinary update sources.
- **Patching needs the machine to reach its update servers.** If a zone rule blocks the Internet for that machine, the proof will say the fix is still missing.
- **RPM-based Linux** (Fedora, RHEL…) is inventory only. Software installed outside the package manager (copied folders, portable programs) is only found on Windows, where it registers itself.
- **Matching is as good as the data.** A weakness that no source has described yet cannot be found. *Vulnerabilities* lists what is known and what is installed; it is not a substitute for a penetration test.

## Settings

| Setting | Default | Notes |
|---|---|---|
| Check every day / hour | On, 03:00 | Off means it only checks when you ask |
| Also read sleeping machines | On | Needs the single awake slot, so it only runs when nothing is awake |
| Restore point before patching | On | |
| Restart after patching when needed | On | |
| Smallest severity to be told about | Medium | |
| NVD key | none | Optional; free from NIST; raises the request limit |
| `VMOS_VULN_AUTO=0` (environment) | automatic | Switches off the automatic daily check and background reading (used by the tests); manual checks still work |

## For developers

- Engine: `vmos/vuln/` (`versions`, `inventory`, `aliases`, `cvss`, `db`, `match`, `net`, `sources/`, `store`, `plan`, `notify`, `service`, `patching`).
- API: `vmos/vulnapi.py` (`/api/vuln/…`; every change needs the admin password and the `X-VMOS` header).
- Helper: `agent/vmos_agent.py` (`VERSION = 2`, capabilities `scan`, `patch`, `restart`).
- Tests: `tests/test_vuln_engine.py`, `test_agent_survey.py`, `test_vuln_service.py`, `test_vuln_patch.py`, `test_vuln_admin.py`, with a simulated Linux and Windows guest in `tests/vulnkit.py`.
