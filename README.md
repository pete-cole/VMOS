# VMOS

A private "computer inside a computer", used from your web browser. Each **machine** (Linux, Windows…) lives in an encrypted file.
Only one machine is awake at a time; the rest stay sealed. Freeze, resume, rewind, search and share, all with a point-and-click interface.

**New here? Open `docs/START-HERE.html` in any browser.** It walks through everything with screenshots.
**Using VMOS? Every screen has a *How to use this page* link at the top right** (it opens that page of the How-To Guide in a new tab, and follows the tab on Share & network and Security and Vulnerabilities), and a **Guide** button that downloads the whole guide as a PDF. The guide is also at `https://<server>:8443/guide/`, readable without signing in.

**Tired of typing the admin password, or of the console locking?** The **key button** in the top bar opens an *admin window* (admin changes stop asking) or a *lock window* (the console stays unlocked) for 15 minutes, 30 minutes, 1 hour or 24 hours. Both are opened by typing the admin password once and ended with *Back to normal*; they live in the server's memory only, belong to that one browser sign-in, and every action in them is still in the activity log. Changing a password always asks.
**Deploying for several people? Read [`docs/DEPLOY.md`](docs/DEPLOY.md):** install, the one sign-in address, first administrator, roles, templates and the browser-only kiosk machine.

## Quick start

```bash
./deploy/preflight.sh          # optional: checks this computer, changes nothing
sudo ./deploy/install.sh       # installs and starts everything; prints the address and a one-time setup code
sudo ./deploy/install.sh --lan # the same, for other computers and the phone app: HTTPS, and Tailscale installed and set up for you
```
Open the printed address. A wizard checks the server, helps you choose two passwords, and boots a tiny test machine from your new
vault to prove it works. Needs Ubuntu 22.04/24.04 or Debian 12 (x86-64), about 8 GB RAM, and virtualization switched on for speed.
`sudo ./deploy/uninstall.sh` removes the program and keeps your vault (`--purge` deletes everything).

## What is in the box

| Path | What it is |
|---|---|
| `vmos/static/guide/` | The in-app **How-To Guide**: a page for every screen and tab, plus `Yado-One-How-To-Guide.pdf`. Built from `tools/guide/src/*.md` by `python tools/build_guide.py` (needs `pip install markdown pillow playwright`); a test fails if the pages are out of date |
| `docs/START-HERE.html` | Visual guide: install, first run, daily use, troubleshooting (works offline) |
| `docs/DEPLOY.md` | Deploying for several people: install, addresses, sign-in, roles, templates, kiosk |
| `docs/VULNERABILITIES.md` | Daily vulnerability checks, one-click patching with proof, alerts, sources and limits |
| `docs/FIREWALL.md` | The firewall: zones, rules, publishing, filtering, VPN |
| `android/` | Source of the VMOS **phone app** (a small framework-only Android app) and `build.sh` that rebuilds `vmos/phoneapp/vmos-admin-template.apk`; VMOS stamps and signs a copy per QR code (see `docs/DEPLOY.md` section 13) |
| `tools/stage.py`, `tools/demosite.py` | Push a **preview** of a change (with pictures of the pages it changes) to the `staging` branch; the **Developers** page (DEV) shows it in the **Hot Staging Zone** and publishes it when you approve (see `docs/DEPLOY.md` section 14 and `CLAUDE.md`) |
| `tools/kiosk/` | Builds the **VMOS Kiosk Browser** ISO (a locked-down full-screen browser as an operating system) |
| `vmos/` | The engine: vault, encrypted disks, QEMU control, search, snapshots, firewall, web API |
| `vmos/static/` | The web interface (bundled fonts and noVNC; no internet needed) |
| `deploy/` | Installer, uninstaller, preflight, systemd units (including the firewall helper), PXE image builder |
| `selftest/` | Source of the 512-byte test guest used by the built-in self-test |
| `tests/` | 700+ automated tests, including ones that boot real QEMU guests |

## How it works (short)

- **Two passwords.** The volume password (Argon2id) unlocks AES-256-XTS encrypted disks. A separate admin password (Ed25519 key) approves
  saving edits, deleting, cross-machine transfers, network windows and protecting restore points. A hash-chained, encrypted audit log records it all.
- **One awake machine.** QEMU/KVM runs the guest; its disk is decrypted block by block over NBD, never written to disk in the clear.
  Switching freezes the guest's RAM through an AES-GCM stream into the vault. Frozen machines resume where they stopped.
- **Download an operating system.** *New machine → Download an operating system* scans the vendors' own download sites when you open it and
  lists what is available: Ubuntu, Debian, Fedora, Rocky, AlmaLinux, openSUSE, Linux Mint, Kali, Arch and Alpine, each with its versions and editions.
  Pick one and VMOS downloads it (https only, checked against the publisher's SHA-256 where one is published), seals it into the encrypted vault,
  and deletes the plain installer file. After you finish installing, **Installation finished…** removes the install disc from the machine and
  deletes its sealed copy too. Windows Server 2022 and 2025 evaluation editions download directly from Microsoft's permanent shortcut links. Windows 11 and 10 come from Microsoft's own page: VMOS guides you to copy the link, because those links
  are generated per visit and expire after 24 hours. For Windows 11, if you tick the box, VMOS attaches a small **setup disc** (volume `VMOS_SETUP`) holding a Setup answer file that switches off the TPM / Secure Boot / RAM / CPU checks; nothing else is on it and nothing is installed in the machine. Press *Installation finished…* when Setup is done: it removes the discs. *Something else* accepts any https link. Add your own entries in `/etc/vmos/catalog-extra.json`:
  `[{"family":"My distro","version":"1.0","edition":"Server","url":"https://…/x.iso","sha256":"…"}]`. A site that is down shows as "unavailable" and never blocks the others.
- **Several people, one server (new).** *People → Add a person* creates an account; *New machine → Who is it for?* makes a **private machine**
  for that person. Each person signs in at `/portal` with their own password and lands on their own machine, shown in the browser like a terminal
  to a shared host. A private machine has its own random key. That key is stored only in sealed form, one copy for each person who holds it
  (X25519 + AES-GCM), and a person's private key is itself locked by their password (Argon2id). Nobody else can open it, and nor can the operator:
  the operator console cannot start, watch, snapshot, restore, search or transfer files to or from it. **Locking or signing out freezes the machine
  (its memory is written to the vault, encrypted under that machine's key) and wipes the key from the server's memory;** an idle session locks itself
  (`VMOS_PORTAL_IDLE_S`, default 10 minutes of no keyboard or mouse). There is room for **one awake machine at a time**, so when a second person
  asks, they wait in line and are handed the slot the moment the first locks, signs out or goes idle. A person is never told who is using it.
  An optional **recovery code** per machine (shown once at creation, kept offline) is the break-glass way in if a password is lost: using it
  needs the admin password and is logged. Machines made before this feature are unchanged and stay on the operator console. A machine the operator
  has set up as an ordinary machine can be **assigned to a person afterwards** (Machines → ⋮ → Assign to a person…): its disk, restore points and
  waiting files are re-sealed under a new key that only that person holds (copied beside the old one and swapped in, so an interruption never leaves
  it half done), and its entries are removed from the shared search index. One person can hold several machines.
- **Search without waking.** The Sleuth Kit reads ext2/3/4, NTFS and FAT filesystems straight from the encrypted blocks; text, PDF and Office files are indexed.
- **Nothing is installed inside a machine.** VMOS changes a machine's disk from outside, while the machine is switched off, with **libguestfs** (the same tool virt-customize and virt-v2v use): it starts a small throw-away Linux, hands it the disk over VMOS's own encrypted disk server, and that Linux mounts the machine's file systems with its own drivers. Edited files and files sent from another machine are written in this way (atomic replace, a `.vmos-conflict-vN` copy instead of an overwrite when the file changed meanwhile, paths that climb out of their folder refused); Linux updates run the machine's own `apt-get` inside its file system. Only a machine that is completely off can be changed; an open machine is shut down by its power button first, a frozen one is switched off. The disk on the host stays encrypted throughout.
- **Typing from your clipboard.** Ctrl+V over the screen types your computer's clipboard into the machine as keystrokes (US layout), so it works at any login screen in any machine with nothing installed in it. After a Ctrl+C inside the machine Ctrl+V goes to the machine instead, and Ctrl+Shift+V / Ctrl+Alt+V choose for you. There are no paste buttons on a computer; on a phone the key strip has a Paste key. It has a stop button, a slow mode (Ctrl+Alt+Shift+V), and asks above 3,000 characters.
- **File transfer, for every machine** (Machines → ⋮ → File transfer). Browse a machine's folders and download files, or upload files into a folder you choose, from the browser, with nothing installed in the machine. Browsing reads the machine's disk from outside (The Sleuth Kit over the decrypting disk store, read-only, any state the machine is in; it shows what is saved on disk), downloads are audit-logged, and an upload (admin password, up to `VMOS_MAX_UPLOAD_MB` = 512 and 200 files; a name that exists is never replaced unless you say so) is written into the machine's disk by libguestfs while the machine is completely off, like the other edits above. A machine that is running or frozen keeps the upload waiting; it is written when the machine is switched off. Private machines are excluded.
- **Files from your computer, into a running machine.** Drag files onto the screen, or copy files and press Ctrl+V over it. VMOS builds a small ISO in memory (Joliet and Rock Ridge names, up to `VMOS_MAX_DROP_MB`, default 512, and 200 files) and hot-plugs it as a read-only USB CD drive called `VMOS_DROP` (a `usb-storage` device at USB 3 speed with a `media=cdrom` drive: the simpler `usb-bot` runs at full speed, which the xHCI controller never reports to a running guest, and a test that boots a real Linux machine guards against that). Open the drive in the machine and copy the files out. A new drop replaces the old disc; the drive is unplugged before a freeze and wiped when the machine stops; each drop is audit-logged with file names, sizes and SHA-256. Computer browsers only.
- **Network and firewall.** Each machine gets its own tap port in a **zone** (a separate bridged network with its own DHCP and address range). Out of the box machines reach the
  internet and nothing else; IPv6 is off, a machine cannot use an address that isn't its own, and `VMOS_VPN_IF` still gives an optional VPN kill-switch. *Share & network* is a firewall console in the style of a SonicWall:
  zones, zone-to-zone access rules (allow / block / drop, schedules, hit counters), address / service / schedule objects, port forwards, a connection tester, live connections and a
  30-step history. **Roles create their own rules** (which zone, Internet all / web only / none, who they may talk to, extra places they may reach). Admin-approved windows that expire
  on their own in the kernel remain. **Network services:** chosen machine addresses, local names and per-domain DNS forwarding, download/upload speed limits per machine, role, zone or everyone, and
  **web filtering** by category (open-source Block List Project lists, your own allow/block lists, safe search, schedules; DNS-level, so it filters names, not page contents; see its limits in `docs/FIREWALL.md`). **Threat blocking:** public lists of known attackers, country blocking (or "only these countries"), flood (DoS) protection with automatic quarantine, and a never-block list (limits in `docs/FIREWALL.md`). **VPN:** WireGuard remote access (one QR code per device, what a person reaches follows their role, switched off with the person) and site-to-site tunnels, each a zone for the rules (WireGuard only; see the limits in `docs/FIREWALL.md`).
  If the network is down, machines still start (offline, with a notice). See `docs/FIREWALL.md`.
- **Browser screen.** noVNC in the page, relayed over an authenticated, origin-checked WebSocket to QEMU's VNC server. The bundled noVNC has one change: its start-up check for H.264 decoding gives up after 1.5 seconds (`core/util/browser.js`), because on some phone browsers that check never answers and the screen would otherwise never load. If the screen stalls, the message now says which step it stopped at.

## Settings

`/etc/vmos/vmos.env` (created by the installer): bind address and port, TLS certificate, memory-only workspace (`VMOS_RAM`), image library folder,
Argon2 cost, how long a person's session may sit idle before it locks (`VMOS_PORTAL_IDLE_S`, default 600) and how long it may last in all (`VMOS_PORTAL_MAX_S`, default 12 hours), optional VPN interface (`VMOS_VPN_IF`), the catalog cache (`VMOS_CACHE`) and extra download entries (`VMOS_CATALOG_EXTRA`). Downloads: `VMOS_MAX_DOWNLOADS` (how many OS downloads run at once, default 2; the rest wait in a queue) and `VMOS_DL_MBIT` (optional cap on all downloads together, in megabits per second; 0 = none). Downloads share the line fairly: a fast one is held back just enough that a slow one is not starved, and two big downloads cannot both be promised the same free disk space. After editing: `sudo systemctl restart vmos`.

## Backups and restore

Backups run once a week (and on demand): only changed blocks are copied, still encrypted. They form a chain, so use the sets together, oldest first. VMOS keeps the last two weeks (`VMOS_BACKUP_KEEP_DAYS`, default 14): older sets are merged into the next one and removed, so the oldest set that stays holds everything before it. A backup that did not finish is not retried for six hours (`VMOS_BACKUP_RETRY_S`) and one that would leave the disk almost full is refused. Keep every set that is in the folder, and copy them to another disk.
Restoring replaces the whole vault, so it is a terminal job; **Security → Backups → How do I restore?** shows the exact commands with your real backup names.

## Tests

```bash
pip install pytest httpx websockets
python -m pytest tests -q          # real-QEMU tests are skipped automatically if QEMU is missing
```

## Verified, and not yet verified

Verified with real QEMU 8.2 on Ubuntu 24.04 (software emulation): guests boot from the encrypted vault; RAM freeze and resume (with continuity
proven from the guest's own video memory); Windows-compatible hardware profile; qcow2/vmdk import; ISO attach; the in-browser console over WebSocket
(HTTP and HTTPS); crash and orphan cleanup; restore points with Non-Deletion; search and offline edits (against ext4); the real firewall ruleset and
its self-expiring windows; the firewall in network namespaces with real packets (zone rules, roles, port forwards, schedules, anti-spoofing, DHCP with reserved addresses); the installer, run as the unprivileged service user; the
setup code; and three scripted browser journeys covering the wizard, every screen, the tour, light theme and a phone-sized layout.

**Several people, checked here (software emulation, no KVM):** invitation, first sign-in, the per-person machine build, the wake-and-wait line, idle and longest-session limits, and the
administrator / auditor landings were driven through a real browser against a real QEMU guest. The **Kiosk Browser** disc was built from scratch, booted in real QEMU as the unprivileged
`kiosk` user with the web engine's own sandbox active, showed the bookmarks from a configuration disc, refused an off-list site by mouse click, ignored about 30 escape key combinations
(including Ctrl+Alt+F2, Alt+F4, Alt+Tab, the Windows key, Ctrl+Alt+Delete) with the screen unchanged, and powered itself off from an ACPI request. The built-in tests cover the same rules at the code level.

**Vulnerability checks and patching, checked here:** matching a machine's software against advisories (Ubuntu and Debian package versions, Windows and .NET builds, NVD ranges, exploited-in-the-wild priority), the machine's disk read from outside (a Linux `dpkg` database on a real ext4 disk, and a Windows registry file, real-format, on a real NTFS volume: 117,000 keys compared with an independent reader), patching a Linux disk from outside with real libguestfs (a stand-in package manager, since the lab has no Internet), the readers of a package list and of the Windows registry over made-up data (and this machine's real `dpkg` database), the plan that is built per machine, the second reading that decides *fixed* or *still vulnerable*, restart handling, set-aside rules, alerts by
e-mail and web hook against local test servers, and the whole screen in a real browser (desktop and phone) with its tour. The shape of CISA's exploited-vulnerability file was confirmed against the live file.

**UEFI:** some installer discs have no old-style BIOS boot record and only start with UEFI firmware. VMOS detects this from the disc itself and gives that machine OVMF firmware automatically (needs `sudo apt install ovmf`; the installer does it). The firmware's settings are kept in their own encrypted store inside the vault. Checked with real QEMU 6.2 and 8.2 and Ubuntu 22.04's OVMF using a synthetic disc; not yet checked with a real Windows installer.

**Look-alike Microsoft discs:** Microsoft also publishes "Features on Demand / Language Pack" discs (volume label contains `FOD_LP`). They are data, not installers, and cannot boot; VMOS rejects them and flags them in the Image library. `tools/discinfo.py <iso>` prints a disc's volume label, boot records and UDF layout.

**Not verified** (please confirm on your hardware; the System page and self-test check most of it):
- Fast mode with KVM (the test machine had none).
- A real guest receiving an address from the DHCP service and reaching the internet through the private network (the firewall was tested with real packets between network namespaces, and with a real DHCP client, but not with a real guest).
- The firewall under real systemd on Ubuntu 22.04 (the helper service, bridges per zone, `ufw` forwarding), and its screens against a live ruleset (they were driven in a browser against the saved-but-not-enforced mode).
- Several machines running at once (needed for machine-to-machine traffic between running machines) and intrusion prevention: planned. The VPN is built; remote access was run on real WireGuard on an Ubuntu 22.04 server, while site-to-site tunnels and a real phone app are not yet verified (see `docs/FIREWALL.md`).
- **The Developers page and Hot Staging Zone** (section 14 of `docs/DEPLOY.md`): tested here with real git against a local stand-in for GitHub, the real helper with a fake `systemctl`, the installer step with fake system programs, and the page in a real browser. Not tested on a real systemd, with a real GitHub deploy key, or under Hyper-V. The **Update VMOS now** button and the **terminal** on that page (also section 14) were tested with a stand-in SSH server and a real browser, not with OpenSSH's own `sshd` or a real `install.sh` run from the button.
- Any Windows guest (Windows support is written, untested). File transfer was run against a real ext4 disk with real libguestfs; uploading into a real Windows (NTFS) disk was not.
- **Changing a machine from outside on your server.** It was run here with real libguestfs, but not with a real Ubuntu Server's package manager reaching the real Internet, and not as the unprivileged `vmos` service under systemd (the installer builds libguestfs's small Linux once as root for that reason). It needs the machine to be completely off; a Windows machine that used Fast Startup cannot be written to until it has been restarted once from the Start menu. Windows updates are installed by Windows itself, started by a one-time job VMOS writes onto the switched-off disk (`vmos/winjob.py`); that job has run only against a pretend Windows so far.
- **Vulnerability feeds against the live sites** (OSV, Microsoft, NVD, EPSS): the sites could not be reached from where this was built, so they were tested against sample data in the published formats. **Reading and patching a real Windows machine** (including IIS and .NET) is untested. Ubuntu Pro / ESM-only fixes show as "no fix published yet", and RPM-based systems are inventory only. See `docs/VULNERABILITIES.md`.
- NTFS/FAT path mapping on a real guest (ext4 mapping by UUID is tested).
- Starting under real systemd on a fresh server, and the PXE image builder.
- The kiosk disc and the Add-a-person / Roles screens for it **on your hardware**: the whole path (role, person, sign-in, noVNC showing the browser) has not been run end to end with the real disc through the app, only each half separately. Boot speed with KVM, Hyper-V's display and the mouse/keyboard path through the in-browser console are untested; keyboard layout in the kiosk is US.
- **Anything Windows.** No Windows machine has been run through VMOS. Reading a Windows disk from outside was checked against a real Windows registry file on a real NTFS volume, not a full install. The one-time update job that Windows runs from its switched-off disk (VMOS never installs anything in a machine) is tested against a real NTFS volume with a stand-in for what Windows itself would do, and the Windows 11 setup disc is tested for what is on it, not for how Setup reacts to it.
- **The online catalog against the live vendor sites.** The sites could not be reached from where this was built, so every source was tested against
  sample data in the formats the vendors publish, plus a local mock server for the download, checksum, sealing and cleanup. If a vendor changed its
  layout, that one family shows "unavailable" with the reason; send that text and the parser can be fixed in minutes.
- The install-disc removal after a real operating-system installation, and that each installer boots under QEMU 6.2 (Ubuntu 22.04's version).

## Several people: what is and is not there yet

**There now:** one sign-in page (`/portal`) for everyone; the person's **role** decides what they land on (their own machine, the admin console, or the read-only audit log).
Local accounts with their own passwords; a private key per machine, wrapped for each holder; lock, idle lock (per role), longest session (per role), sign-out and **Shut down**;
the wake-and-wait line for the single awake slot; the operator's **People**, **Roles** and **Templates** screens. *Add a person* creates an invitation: the person chooses their own
password at first sign-in (only then is their key made, so what the administrator typed can never open their machine), and their machine is built then, from the role's template
(each person gets their own re-encrypted copy) or from the **Kiosk Browser** disc (below). Recovery codes can be made in advance and are logged break-glass.
Administrators sign in once at `/portal` and reach the console from there; ordinary people can never reach it; auditors only read the log.

**VMOS Kiosk Browser.** A role can build a *browser-only* machine: the person sees one full-screen browser with preset bookmarks (a pool of pages set on the role,
chosen per person when they are added) and nothing else: no address bar, tabs or desktop, no way to minimise or leave it with the mouse or keyboard,
no downloads, a refusal of every site that is not on their list if the role says so. Lock, Shut down and Sign out are in the VMOS bar outside the machine.
`sudo ./tools/kiosk/build.sh` builds the disc into the Image library (see `docs/DEPLOY.md`).

**Recorded, not yet applied:** the software list and folder grants on a role (the Roles screen says so).

**Not there yet (planned, in this order):** sign-in with a passkey or security key, and with AD / LDAP / OIDC; RDP and SPICE (clipboard, audio, printing)
alongside the browser screen; "request access → approve → logged, time-limited" for one person to reach another's machine; several machines awake at once
(with a separate network per machine and process confinement); installing a role's software and mounting its folders; search, restore points and file transfer on private machines (today the shared search
index would otherwise expose their file names, so private machines are left out of it).

**Be clear-eyed about what "private" means.** It protects a machine's data on disk, in backups and in frozen memory, and keeps it from other people and
from the operator's console. It does not stop someone with root on the server from reading a *running* machine's memory (the key is in memory while it is awake),
nor from replacing the VMOS program itself. Treat root on the host as trusted. Private machines are skipped by the operator's backups, because a backup needs the key;
the owner's machine is not in a backup until a ciphertext-level backup is added. After a restart the operator must unlock the vault once before anyone can sign in.
Removing a person's access does not revoke a key they already used: to cut someone off for good, re-create the machine's key (not built yet).

## Known limits

- Login lockout counters live in memory (they reset on restart); Argon2 cost still applies.
- The operator's console is one session-holder at a time and idles out after 15 minutes.
- Frozen-machine thumbnails and the memory image are encrypted at rest, but a memory dump of a *running* host can expose keys: Python cannot reliably wipe them.
- XTS gives confidentiality, not tamper detection, for disk blocks; snapshots, backups and the audit log are authenticated.
