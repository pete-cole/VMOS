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

## How it knows what is installed: from the disk, with nothing inside the machine

VMOS reads each machine **straight from its disk**, with the same reader that powers *Find files* (The Sleuth Kit over the decrypted blocks). Nothing is installed in the machine, and a switched-off or frozen machine is not started.

- **Linux:** the package list is `/var/lib/dpkg/status`, the operating system comes from `os-release`. Debian, Ubuntu, Mint and Kali are supported; other families (RPM-based) are listed in the inventory but cannot be matched or patched yet. Symbolic links are followed inside the disk, never outside it. The running kernel is assumed to be the newest one installed.
- **Windows:** the registry's `SOFTWARE` hive is read through NTFS by a small reader written for this (it was compared with an independent reader on a real 37 MB Windows 7 hive: 117,488 keys and 193,870 values, no real differences), giving the Windows build, installed programs, .NET and IIS, and the installed hotfixes from the component store. What Windows has downloaded but not installed, and whether it is waiting for a restart, cannot be known from the disk.
- **As last written.** A machine that is running may not yet have written its latest changes; the reading is labelled as read from the disk, and shutting the machine down gives the most accurate one. A hive marked "dirty" (Windows did not close it cleanly) is noted.
- **What the reader cannot open:** encrypted disks, logical volumes (LVM), XFS and Btrfs. Such a machine is listed as one VMOS cannot read, with the reason.

### Updating

- **Linux** machines are updated **from outside, while switched off**: VMOS opens the disk with libguestfs and runs the machine's own `apt-get update` and `apt-get dist-upgrade` (a **full upgrade**: every package is brought up to what the machine's sources offer, because naming only the packages in a weakness cannot move a kernel, whose packages carry their version in their name) inside its file system (`virt-customize`), then reads the disk again to prove the fix. A machine that is open is asked to shut down by its power button first and started again afterwards; a frozen one is resumed only to shut it down properly, and stays off. The package names are checked strictly before anything runs. The updates are downloaded over the **server's** Internet connection.
- **Windows** installs its own updates, so VMOS asks it to, with a **one-time job** that nothing has to be installed for (`vmos/winjob.py`). While the machine is completely off, VMOS writes a short PowerShell script and a start entry onto its disk, then starts the machine. Windows runs the script once: it asks the normal Windows Update interface for the updates Windows itself would install (not feature upgrades, nothing that needs a person), installs them, restarts when they ask for it, writes a small result file (`C:\ProgramData\VMOS\job-<id>.json` and a `.log`), removes its own start entry and switches the machine off. VMOS sees the machine switch itself off, reads the result and the registry from the disk, and proves the fix from the new build number. The script is fixed text; only an 8-character job number and a mode word are filled in, both checked first.
  - **Two ways to make Windows run it**, tried in this order (the setting *How Windows is told to run its update job* can pin one): a **start-up script** in the machine's local Group Policy (plain files: `gpt.ini`, `scripts.ini` merged with whatever the machine already has, and a `.cmd` that only starts the job as a one-time task, so the long update does not hold up start-up), or a **service entry** in the SYSTEM registry file. If, after fifteen minutes, there is no sign of the job on the machine's disk and the machine has hardly written to it for five minutes, it is asked to shut down, the first way is taken away and the other is tried (a machine that is busy writing is never interrupted early). A job that did start is never started a second time.
  - **A practice run** does everything except install: Windows reports what it would install and the machine is switched off again. It makes no restore point and changes nothing but the temporary files.
  - Afterwards VMOS removes the script, the start entry and the service entry from outside, whether or not the job removed them itself. The small result file and log stay in `C:\ProgramData\VMOS\`. `gpt.ini` keeps the line that says start-up scripts exist and a higher version number; that is harmless without a `scripts.ini`.
  - A machine that is open is shut down first and started again afterwards; a frozen one is switched off and stays off. It takes 30 to 90 minutes on a server with hardware virtualization (the Home page's *Speed* tile says *Fast mode*; in *Slow mode* it can take hours), nobody can use it meanwhile, and it **cannot be cancelled once Windows has started** (stopping an update halfway is like pulling the plug).
  - **Windows is switched on while it installs.** The job is written while the machine is off (the only time its disk can be written from outside); Windows then runs it with the machine on, restarts as often as the updates need (at most four starts), and switches the machine off by itself. Linux machines are the ones that are updated while off.
  - **Waiting is never a reason to cut an update off.** `wait["patch"]` (2 hours) is the usual limit; a machine that is still writing to its disk (at least 4 MB in 5 minutes) is given more time, up to `wait["patch_max"]` (6 hours). A quiet machine past the usual limit is asked to shut down (the power button); if it ignores that, or if the long limit is over while it is still busy, `_run_guest` returns `running`: the machine is left running (not shut down, not frozen), the job stays noted in `winjobs`, and the result says that VMOS stopped waiting. `tick()` reaps a machine that has switched itself off while a job is noted, and `recover_jobs` then removes the job, **reads the disk again** (`_read_disk`, `rematch`, audit `vuln.patch.reread`) so the page shows the true state.
  - **Progress and timing.** While it waits, the job's text shows the minutes and the gigabytes written to the machine's disk so far. Afterwards `winjob.timing` turns the job's time-stamped log and result into one sentence ("Windows took 1 h 52 min in all: looking for updates 2 min, downloading 9 min, installing 14 min, restarting and finishing off 1 h 27 min."), kept as `timing` on the machine's result and shown in the results window.
  - **Memory.** A Windows machine that updates uses all the memory it was given. Before anything is changed VMOS checks that the server has that much free (plus about half a GB), and if not it says so instead of starting; otherwise Linux's out-of-memory killer stops the machine in the middle of the update. If a machine is killed from outside anyway, the update says so (and the activity log records `vm.killed`), the service keeps running (`OOMPolicy=continue` in its unit file), and the next try starts Windows once to shut down properly before the job is written.
  - **The restore point is kept.** The automatic five-minute saves of an awake machine do not push out the restore point made before an update (for three days).
  - **If VMOS itself is cut off in the middle** (the service restarts, the server loses power), the job is noted in VMOS's own store before anything is written. As soon as the machine is completely off, VMOS removes the job's script and start entries from outside (and any job files an older, cut-off run left); the small result file and log stay. The job's start-up entry always replaces a leftover one, so a stale entry cannot run an old script. A clean-up that fails (for example because Windows was not shut down completely) is tried again every half hour; starting the machine once and switching it off from the Start menu makes it work.

### No program inside the machine

There is no helper: VMOS used to offer an optional program to put inside a machine, and it was removed. Everything above is done from outside, so nothing is installed on a machine that belongs to someone else. What only a running machine knows (what Windows has downloaded but not installed, whether a restart is waiting) is therefore not known, and the report says so instead of guessing.

## The daily check

At the chosen hour (03:00 by default) VMOS asks the public sources about the software it has on file, matches the answers against every machine, and records what is
**new**. Because it matches against the stored list, a new CVE published today is found for machines that are switched off as well; the list is only as fresh as the last time each machine was read.

Besides the daily check:

- The machine that is awake is quietly read again when its last reading is more than six hours old (with a 30-minute back-off if it fails).
- **Check now** reads every machine from its disk (nothing is started, frozen or asked anything, and no password is needed) and refreshes the feeds. The daily check does the same for any machine not read in the last day.
- **How the check is kept fast.** (1) Feed downloads keep their HTTPS connections open per host (`vuln/net.py`, 20 s idle limit, one retry on a stale connection, redirects re-checked against the allowed-hosts list as before) and OSV is asked for 8 advisories at a time in batches of 64. (2) A disk is not read again when its fingerprint is unchanged: for each `disk.xts` the name, size, modification time, change time and inode, plus a hash of the reader's own source files (so a changed reader re-reads everything). The fingerprint is taken *before* reading, so a write during the reading shows up as a change next time. A failed last attempt is never treated as unchanged, and the **Read again** button and patching always read. (3) The feeds are refreshed in a helper thread (`_Beside`) while the disks are read; sources already tried with the same queries are not asked again afterwards, only ones that now have new software names to look up. (4) Once the disks are read the check matches them against what is already stored, bumps the job's `data_rev`, and the Security page (which polls the job) reloads and shows it while the remaining downloads continue.
- The check runs while the vault is unlocked. After a server restart, unlock once; a check that was missed runs then.

### Sources

| Source | What it gives | Used for |
|---|---|---|
| **CISA Known Exploited Vulnerabilities** | The list of weaknesses attackers are using now | Putting those first; marks ransomware use and CISA's due date |
| **OSV.dev** (Ubuntu and Debian security data) | The exact package version that fixed each weakness | Linux matching, which must follow the distribution's own version numbers |
| **Microsoft Security Update Guide** | Every Windows and .NET fix and the build that contains it | Windows, IIS and .NET |
| **NIST National Vulnerability Database** | The reference CVE list with affected versions | Ordinary software on any system (an optional free API key makes it faster) |
| **FIRST EPSS** | The chance a weakness will be exploited soon | Ranking |
| **Microsoft Windows release health** | The problems Microsoft says its Windows updates have (the "Known issues" table of each release's page) | **Problem KB** flags: the update a problem started in, whether it is open, and the update that fixes it |
| **AskWoody patch lists** | Problems with each month's Windows updates, as written up in AskWoody's patch-list articles | **Problem KB** flags (best effort, see below) |

### Problem KBs: Windows updates that are known to cause trouble

Three sites are used, because none lists everything. The result is a flat list of entries `{kb, problem, site, url, state, fixed_in, advice}` (`VulnService.kb_issues()`, `GET /api/vuln/kbissues`), joined by KB number on the page.

- **Microsoft Windows release health** (`sources/mshealth.py`): the "Known issues" table of the page of each Windows release that a machine uses (Server 2016, 2019, 2022, 2025, Windows 10 22H2 and Windows 11 23H2, 24H2, 25H2, chosen by build number). Rows with a *Resolved* status are `fixed` (with the update that fixes them, shown as "install that one instead"); everything else (Confirmed, Investigating, Mitigated) is `open`: skip it. Microsoft publishes no feed for these pages, so the HTML table is read with the standard library parser (`sources/htmlkit.py`); a page without the table is reported on the Sources tab and flags nothing, and what was read before is kept when a page cannot be read.
- **AskWoody patch lists** (`sources/askwoody.py`): the newest patch-list articles linked from AskWoody's Windows patch category (at most three, none older than four months) are read, and only the sentences that name an update and say something is wrong with it ("failed", "error", "hold off", an error code...) are kept, quoted with a link to the article. Sentences that say there is no problem, that something is fixed, or that list more than six updates are dropped. These are articles written by a person, so this is a best-effort reading and a quoted sentence is a pointer to the article, not a verdict.
- **patchmanagement.org** is a mailing list. Its old archive stopped in 2019 and the current one is a web application, so there is no feed to read. What the administrator finds there is added by hand on the Sources & alerts tab (KB number, what goes wrong, where it is listed, an optional https link); it needs the admin password and is written to the activity log.

Both automatic readers run in the same check as the other feeds, once every six hours at most, and only when a Windows machine is present. They are *advice sources*: a failure is shown on the Sources tab but never fails a check, and never counts toward "the sources have not been reachable for two days". Every address on a page is cleaned before it reaches the screen: text is shown as text, and a link is made only from an https address.

Where a flag is shown: in the patch box (for the updates that fix the weaknesses on each machine), in the result of a practice run (for what Windows says it would install) and of a patch (for what was installed), in a machine's software list (for updates waiting and updates already installed), and on the Sources tab (the whole list).

**Rejecting an update.** Only an update that one of the three sites lists can be rejected, and the reasons listed for it (problem, site, link) are copied into the decision, so they stay readable if the site stops listing it. The decision is one list for all machines: the vault store document `kbblock` (`[{kb, reasons, at}]`). It is set with `POST /api/vuln/kbissues/decide` (`{choices: [{kb, reject}], admin_password}`; `VulnService.kb_decide()`, admin password, activity log `vuln.kb.reject` / `vuln.kb.approve`) or together with the patch (`kb_choices` in `POST /api/vuln/patch`, applied before the plan is made). In the patch box each flagged update is a `Reject` (preselected when a site recommends skipping it, or when it is already rejected) / `Install anyway` choice; after a practice run each flagged offered update has a `Reject this update` button; the Sources tab lists the rejected updates with `Approve again`.

The install honours it in two places. The plan (`plan.build(..., held=...)`) takes a weakness whose fixing KB is rejected out of the update list and reports it as held back (`plan.held_kbs`, `held_cves`); when that leaves nothing to install, nothing is started and the page says why. And the Windows job (`winjob.script(jid, mode, skip)`) gets the rejected KB numbers as `$Skip`, a list of quoted digits only (6 to 8 digits each, at most 200; anything else is refused before the script is written), and `Get-Offered` leaves out every offered update whose `KBArticleIDs` contain one of them. The job records what it left out (`skipped`: KB and title) in its state and result; the machine's result shows it as `left_out` (KB, title, the weaknesses it would have fixed, the listed reasons) with the weaknesses still open. A practice run applies the same list, so it shows both what would be installed and what would be left out. Limits: an update that is already installed is too late to reject; leaving out an update that others depend on makes those fail (Windows reports it); a cumulative update is all or nothing and next month's is a different KB; Linux packages are not covered.

Only **public** information is downloaded, only from these addresses over HTTPS, and only what is needed. What VMOS asks is limited to software names, versions and the operating system release
(for example "openssl 3.0.2-0ubuntu1.12 on Ubuntu 22.04" or "IIS on Windows Server 2019 build 17763.5122"). **Machine names, addresses and files are never sent to a source.** Alerts you set up do contain machine names and CVE numbers,
and go only to the mail server or web hook you give.

A source that cannot be reached is shown with the reason; the check goes on with the rest. A weakness is only ever called **fixed** after the machine was read again and the
fix was seen; a source being down never makes a weakness disappear.

## Patching, and how it is proved

**Patch** (on one weakness, on one machine, or *Patch everything*) shows a preview first: for each machine, exactly which packages or updates will be installed, whether a restart will be needed,
and which items cannot be patched automatically and why. Then, with your **admin password**:

1. The plan is built from the machine's own latest reading (never from the feed alone). A Windows machine asks Windows Update itself during the update job, so what it offers is only known afterwards.
2. A **restore point** is made (you can untick this), so a bad update can be rolled back from *Restore points*.
3. A Linux machine is switched off if it is not already (an open one by its power button, a frozen one is resumed only to shut it down), updated from outside, and started again if it had been open. A Windows machine runs the one-time update job. A job holds the machine bay, so nobody else is pushed out half way.
4. If an update needs a restart, the machine is restarted (you can untick this; the weakness then stays *waiting for restart* until you do it).
5. The machine is **read again**. Every item gets one of: *Fixed and confirmed*, *Fixed after restart*, *Still vulnerable* (with the reason, for example "the fix is not in this machine's software sources yet") or *Could not be checked*.
6. The result is recorded in *Alerts & history* and the activity log, with the before and after versions.

Machines that belong to one person (**private** machines) are never read or patched from the console, because the operator has no key to them. Patch the **template** they are made from: copies built from it afterwards start up to date. A machine that was already built from it stays as it is, and its owner
updates it themselves. The VMOS server itself is read-only here: the screen shows the exact `apt-get` commands to run in a terminal on the server.

Patch and restart jobs run one at a time. **Reading** is different: up to a few machines' disks are read at once, each reader at a lower priority than the rest of the program; a machine asked for while others are being read joins them, and one asked for later is read as soon as the current job ends. Jobs can be cancelled, and survive a closed browser tab: the job card shows progress, and the proof dialog opens when it finishes.

### Setting aside

**Set aside** hides a weakness for one machine or all of them, for a time you choose, with a reason (for example "mitigated by the firewall"). It is recorded, counted separately, and can be undone with *Stop setting aside*.

## Alerts

Under *Sources & alerts*: an **e-mail** (your own SMTP server, with a *Save and send a test* button) and/or a **web hook** (the same message as JSON, for chat tools and ticket systems), and the smallest
severity to be told about. A message is sent when a check finds something **new**, and it names the machines and software, for example:
"3 new weaknesses on 2 machines, 1 being exploited in attacks. Web server (IIS) has IIS 10.0.17763.5122 installed. Fixed in 10.0.17763.6532."

**The pop-up on Home.** Separately from those messages, the console opens a box on the **Home** page (on a computer and in the phone app) when a weakness that attackers are using, or that is rated critical or high, is still open on a machine. It lists the machines with their counts and has **Review the patches**, which opens the Security page and then the patch list already worked out for those machines (`/api/vuln/plan`); nothing is installed without the admin password. The data is `alert` in `/api/vuln/summary` (`VulnService._alert`); the page logic is `static/js/valert.js`, and each browser keeps `vmos.valert` in its own storage: what it last saw and when it may speak again (a day, or at once for something newer). Tested in `tests/test_valert_ui.py` and `tests/test_vuln_admin.py`.

**Program-name aliases** teach VMOS that a program you installed by hand is the same product a database knows by another name.

## Limits you should know about

- **Feeds are tested against sample data, not the live sites.** The formats of CISA, OSV, Microsoft and NVD were written from their published documentation and checked against stored samples (the CISA file's shape was confirmed against the live file). If a vendor changes its format, that one source shows "unavailable" with the reason; send that text and the reader can be fixed quickly.
- **Windows is only partly tested.** Reading a Windows disk was checked against a real Windows registry file placed on a real NTFS volume, and the update job's files and registry entry were written into and removed from real NTFS volumes and real Windows registry files. **No Windows has run the job yet**: Windows itself was pretended in the tests (a function that writes the result the script would write). Use the practice run first on a machine you can afford to lose.
- **Updating from outside was tested with real libguestfs, a stand-in package manager and no Internet.** The machine's real `apt-get` reaching real package servers over the server's connection has not been run. A Windows machine that used Fast Startup cannot be written to until it has been restarted once; the machine must be completely off.
- **Fixes that need a subscription** (for example Ubuntu Pro / ESM) are shown as "no fix published yet", because they are not in the ordinary update sources.
- **Patching needs the machine to reach its update servers.** If a zone rule blocks the Internet for that machine, the proof will say the fix is still missing. A Windows machine also needs its **names** to resolve: it asks VMOS's name server, which asks the servers under *Name servers machines use* (Network page, Overview tab; built in: 9.9.9.9 and 149.112.112.112). Before a Windows machine is shut down for an update, VMOS asks those servers one real question (`vmos/vuln/dnsprobe.py`, `download.windowsupdate.com`) and stops with the machine untouched if none answers. If Windows still cannot reach Windows Update (error `0x8024402C` and a few similar ones), the result says what the code usually means and what to check (`winjob.explain_error`). Not exercised: the check against a real network that blocks those servers, and the plain-word messages against a real Windows.
- **RPM-based Linux** (Fedora, RHEL…) is inventory only. Software installed outside the package manager (copied folders, portable programs) is only found on Windows, where it registers itself.
- **Matching is as good as the data.** A weakness that no source has described yet cannot be found. *Vulnerabilities* lists what is known and what is installed; it is not a substitute for a penetration test.

## Settings

| Setting | Default | Notes |
|---|---|---|
| Check every day / hour | On, 03:00 | Off means it only checks when you ask |
| Restore point before patching | On | |
| Restart after patching when needed | On | |
| Smallest severity to be told about | Medium | |
| NVD key | none | Optional; free from NIST; raises the request limit |
| `VMOS_VULN_AUTO=0` (environment) | automatic | Switches off the automatic daily check and background reading (used by the tests); manual checks still work |

## For developers

- Engine: `vmos/vuln/` (`versions`, `inventory`, `aliases`, `cvss`, `db`, `match`, `net`, `sources/`, `store`, `plan`, `notify`, `service`, `patching`).
- API: `vmos/vulnapi.py` (`/api/vuln/…`; every change needs the admin password and the `X-VMOS` header).
- Reading from the disk: `vmos/vuln/offline.py` (file systems, `dpkg`, Windows) and `vmos/vuln/hive.py` (the registry reader). Changing a switched-off machine: `vmos/maint.py` and `vmos/maint_worker.py` (libguestfs); the patch path is in `vmos/vuln/patching.py` (`_first_look`, `_switch_off`, `_install_from_outside`, `_install_via_job`, `_run_guest`), and the Windows update job (script text, start entries, result checking) is `vmos/winjob.py`.
- The readers of a package list and of the Windows registry: `vmos/vuln/collect.py`.
- Tests: `tests/test_vuln_engine.py`, `test_collect.py`, `test_vuln_service.py`, `test_vuln_patch.py`, `test_vuln_admin.py`, with made-up Linux and Windows machines in `tests/vulnkit.py`; and for the real-disk path `test_offline_scan.py`, `test_maint.py`, `test_maint_core.py`, `test_vuln_outside.py`, `test_winjob.py` and `test_winjob_run.py` (real libguestfs, skipped where it is not installed), with `tests/hivekit.py` building registry files.


### Keeping up (what is not done twice)

- A package at one version is matched against the advisories once, and again only when new advisories for that one package arrive (`match.findings_for(cache=)`, `db.key_rev`). A machine read again with the same packages writes nothing and rebuilds nothing.
- What was looked up about a CVE is kept until that CVE is written again (`VulnDB.get`). The long list of weaknesses is built once and, while a check is reading and advisories arrive many times a second, kept for a few seconds rather than built for every page request.
- A machine's page carries its most urgent weaknesses (200), not all of them: `machine_detail(vid, findings=)`.
- **A fix that did not exist before**: when a weakness that had no fix gets one that can be installed, one alert says so (kind `fix`, in the alerts and sent by e-mail or web hook like the others), names the machines, the version that fixes it and whether Yado One can install it, and has an *Apply the fix…* button that opens the patch dialog for exactly those machines and CVEs. Each is told once.
- **Advisories are read in the background.** A check or a reading spends at most `OSV_NOW` (45 seconds) on reading advisories itself; what is left on the to-do list (`osv:pending`) is read on by a thread of its own (`_catchup_run`, `CATCH_SLICE` 120 seconds a stretch, lower priority), which matches the machines again after each stretch, so what has arrived shows while the rest comes in. Nothing waits for it: a machine can be read, a check started or an update installed meanwhile. Only one reading of advisories runs at a time (`osv.LOCK`); a check that finds it busy carries on. The ones for weaknesses on the list of those being exploited are read first, then the newest. What turns up is told once when it has finished (as a baseline after the very first check). The Security page says "Still reading the details of N advisories in the background" while it runs (`catchup` in `/api/vuln`).
- **Files of a kernel that is not running** (`linux-azure-tools-5.15.0-1005`, `linux-azure-6.8-headers-…`, `linux-headers-5.15.0-208`) are listed but never counted, whatever the flavour's naming (`collect.KERNEL_PKG`); the matching sets them aside again at every match, so a reading made before the rule was this wide needs no new reading. No update can change them (their names hold the version), so *Updating this server* offers an optional `sudo apt-get purge …` for them instead.
- **This server** is never patched by Yado One. Its commands are `sudo apt-get update`, `sudo apt-get dist-upgrade`, and `sudo reboot` when a kernel was involved or a newer kernel is installed than the one running.
