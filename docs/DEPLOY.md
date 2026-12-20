# Deploying VMOS and signing in

This is the whole path from a fresh Ubuntu to "people sign in at one address and land on their own machine".
It assumes the setup you described: **Ubuntu 22.04 desktop running in Hyper-V on a Windows laptop**, VMOS installed inside that Ubuntu.

**Starting again on a new, empty server?** Follow [First steps on a new server](FIRST-STEPS.md): it takes you from the first page through your own administrator account, the Oracle cloud hub and pairing your phone, with what to click at each step. The sections below are the reference for each part.

Two words used throughout:

- **The server** is the Ubuntu machine VMOS is installed on (your Hyper-V VM).
- **The console** is the administrator's screen. **The portal** is the one sign-in page everyone uses.

## 1. One-time preparation on the Windows side (for speed)

VMOS runs its machines with QEMU inside your Ubuntu VM. Without hardware help they still work, but slowly (a Windows machine would be painful).
Nested virtualization gives the speed. With the Ubuntu VM **switched off**, in an administrator PowerShell on Windows:

```powershell
Set-VMProcessor -VMName "YourUbuntuVMName" -ExposeVirtualizationExtensions $true
Set-VMMemory   -VMName "YourUbuntuVMName" -DynamicMemoryEnabled $false      # fixed memory: VMOS reasons about free RAM
```

Give the VM at least 8 GB of RAM (12 or more is better on your 16 GB laptop; 24 GB when it arrives). Start it again.
Inside Ubuntu, `ls /dev/kvm` should now exist. (If it doesn't, VMOS still runs; the System page says it is in slow mode.)

## 2. Install (on the server)

```bash
git clone https://github.com/pete-cole/VMOS.git ~/VMOS      # first time; later: cd ~/VMOS && git pull
cd ~/VMOS
./deploy/preflight.sh                  # optional: checks the computer, changes nothing
sudo ./deploy/install.sh --lan         # --lan: other computers (your Windows laptop) can open it, over HTTPS
```

`--lan` makes a certificate on the server, listens on port 8443 for the network, and gets the server ready for the phone app: it installs **Tailscale** (if it is not there yet), starts it and lets VMOS control it. `--local` (the default on a first install) listens only on the server itself and touches nothing else. Running the installer again keeps the setup it finds, so an update never switches `--lan` back to local. `--no-tailscale` with `--lan` leaves Tailscale alone.
The installer prints:

- **the address**, for example `https://192.168.x.y:8443`, and
- **a one-time setup code** such as `K7QM-4XNP`. (Lost it? `sudo grep VMOS_SETUP_CODE /etc/vmos/vmos.env`.)

Running the installer again later is safe: it updates the program and keeps your vault, your passwords and your settings.

**If step 1 stops with "Release file … is not valid yet"**: the virtual machine's clock is hours behind the real time (common after Hyper-V restores a checkpoint or the VM has been paused), so `apt` refuses every package list. Fix the clock and run the installer again:

```bash
sudo timedatectl set-ntp true && sudo systemctl restart systemd-timesyncd && sleep 10 && timedatectl
```

`System clock synchronized: yes` and a time that matches your phone (in UTC) means it worked. If it stays wrong, tick **Time synchronization** under the VM's **Integration Services** in Hyper-V Manager, or set it once by hand with `sudo date -s "YYYY-MM-DD HH:MM:SS UTC"`.

## 3. Open it from Windows

Open the printed address in any browser on the laptop, for example `https://192.168.x.y:8443`.

- **Your browser will warn** that the certificate is not from a known authority. That is expected: the certificate was made on the server.
  Choose *Advanced* → *Continue*. (The connection is still encrypted.)
- **To stop that warning on a Windows PC, once:** open `https://<address>:8443/trust` (the link is under the unlock and sign-in boxes) and follow the page: download the file,
  compare its fingerprint with the one the installer printed, and paste the PowerShell commands. The installer makes a small certificate authority for the server
  (`/etc/vmos/tls/ca.pem`, its key `ca.key` readable by root only) and a server certificate signed by it (`cert.pem`, `key.pem`) that names the host, `host.mshome.net`, `host.local`,
  `localhost` and each address of the computer. Chrome and Edge do not accept a plain self-signed certificate as trusted, so the PC trusts the authority.
  A second run of the installer keeps both. `sudo ./deploy/install.sh --lan --new-cert` makes a new server certificate under the same authority (PCs keep trusting it) and keeps the old
  files in `/etc/vmos/tls.old-<date>`; `VMOS_CERT_NAMES="vmos.lan 10.0.0.9"` adds names or addresses. **The phone app pins the server certificate's fingerprint**, so phones paired
  before a new certificate must be paired again.
- **Finding the address later:** in Ubuntu run `hostname -I`. With Hyper-V's *Default Switch* the address can change after a restart; Windows can usually also
  reach the VM by name, as `https://<ubuntu-hostname>.mshome.net:8443`. For a fixed address, give the VM a static IP or use an *External* virtual switch.
- **From inside Ubuntu itself** (its own browser): `https://127.0.0.1:8443` with `--lan`, or `http://127.0.0.1:8443` with `--local`.
- **Nothing answers?** `systemctl status vmos` and `journalctl -u vmos -n 40` on the server. If Ubuntu's firewall (ufw) is on, the installer opens port 8443 for `--lan`.

## 4. First run (once)

The page asks for the setup code, checks the server, and has you choose **two passwords**:

| Password | What it does | Where you type it |
|---|---|---|
| **Volume password** | Unlocks the encrypted vault. Without it nothing can be read. | The console's unlock page (`/`) |
| **Admin password** | Approves sensitive actions: adding people, creating roles, deleting, restoring. | A pop-up, each time |

Then it boots a tiny test machine from your new vault to prove everything works. **Write both passwords down somewhere safe: nobody can recover them.**

## 5. The addresses (this is the part to keep)

| Address | Who | What happens there |
|---|---|---|
| **`/portal`** (for example `https://192.168.x.y:8443/portal`) | **Everyone**: staff, administrators, auditors | The one sign-in page. The person's role decides where they land (below). |
| `/` (for example `https://192.168.x.y:8443/`) | Whoever knows the volume password | The console's **unlock** page. Needed **once after the server starts**. After that, administrators reach the console from the portal with no second sign-in. |

What each kind of person sees after signing in at `/portal`:

- **A person** lands on **their own machine** (it wakes, or they wait in line: one machine is awake at a time).
  The bar above the screen has **Lock**, **Shut down** and **Sign out**.
- **An administrator** lands on a card, **Open the admin console**, plus their own machine if they have one. Sensitive actions still ask for the admin password.
- **An auditor** lands on the **audit log** (read-only, with an "is the chain intact" check). They can never open a machine.

**The How-To Guide** is built in. At the top right of every screen (the console, the portal, and the sign-in and unlock pages) there are two links: **How to use this page** opens the matching page of the guide in a new tab (on *Share & network* and *Security and Vulnerabilities* it follows the tab, so Firewall, VPN, Web filtering and so on each have their own page), and **Guide** downloads the whole guide as one PDF. The guide is also readable without signing in at `/guide/` (for example `https://192.168.x.y:8443/guide/`). It ships with the program, so updating VMOS (`git pull`, then `sudo ./deploy/install.sh`) updates the guide too.

If `/portal` says **"The system is sealed"**, the server was restarted: open `/` once and type the volume password.

## 6. Your first people

Everything is done in the console (sign in at `/portal` as an administrator, or open `/`).

1. **Make your own administrator account.** *People → Add a person*: user name, role **Administrator**. VMOS shows a **first password** once.
   Open `/portal` in a private window, sign in with it, and choose your own password. (Do this once so you are not working as "the operator".)
2. **Decide what people get.** *Roles* has four built in: **Administrator**, **Auditor**, **Person**, and **Web apps only** (the locked-down browser, section 8).
   Add your own: a role says which machine is built, how much memory, how long before the idle lock, and which software and folders should be there.
3. **Make a template** (for roles that need a full desktop). Build a machine the way you want it, switch it off, then *Templates → Make a template*.
   Each person gets their **own re-encrypted copy**, under their own key. Personal data inside the template is copied to everyone, so keep it clean.
4. **Add the person.** *People → Add a person*: user name, role, (for the browser role) tick their web sites, and optionally **make a recovery code**.
   VMOS shows the sign-in address, user name and a **first password** once. **Copy the message for them** and send it privately.
5. **They sign in** at `/portal` with the first password and are asked to **choose their own** straight away. Only then is their key made, so nothing you typed can ever open
   their machine. Their machine is built right after and appears when it is ready. The first password stops working after 7 days (*New first password* makes another).

**Setting a machine up before the person exists.** Build and configure any machine as an ordinary one, then *Machines → ⋮ → Assign to a person…*. The machine must be completely off; VMOS re-seals it under a key only that person holds (a few minutes for a large disk, with a progress bar), and from then on the operator cannot open, watch, search or back it up. Tick *recovery code* in the dialog if you want one: it is shown once at the end. One person can be given several machines.

**About recovery.** A forgotten password cannot be reset: the password protects the machine's key. If you ticked *recovery code* when adding the person, you hold a code that
opens the machine (it needs your admin password and is logged). If not, a lost password means that machine can never be opened again.

## 7. What is applied today, honestly

| In a role | Today |
|---|---|
| Kind of person (person / administrator / auditor) | **Applied** |
| Which machine is built (template copy, or the browser kiosk), memory, CPUs | **Applied** |
| Idle lock and longest session | **Applied** |
| Network: zone, Internet (all / web only / none), who they may talk to, extra places they may reach | **Applied**: becomes firewall rules (see section 9) |
| Software list, folder access | **Recorded only.** Shown on the Roles screen, not yet installed or mounted into machines. |

Not built yet: sign-in with passkeys / AD / LDAP / OIDC, RDP/SPICE, "request access" for one person to reach another's machine, several machines awake at once.

## 8. The locked-down browser machine ("Web apps only")

For people who only need your intranet and web apps. They sign in and see **one full-screen browser with their bookmarks and nothing else**:
no address bar, no tabs, no desktop underneath. The keys and mouse actions that would normally close, minimise or leave the browser do nothing
(Ctrl+W, Ctrl+Q, Alt+F4, F11, Ctrl+N/T, Alt+Tab, the Windows key, the developer tools, printing, saving, opening files, downloads), and a link that wants a new
window opens in the same window. **Lock, Shut down and Sign out** are in the VMOS bar above the screen, outside the machine.

**Build the disc once on the server** (roughly 10 to 20 minutes depending on your connection and CPU; it downloads a few hundred MB of Ubuntu packages from `archive.ubuntu.com` and needs 4 GB free):

```bash
cd ~/VMOS && sudo ./tools/kiosk/build.sh
```

It writes `VMOS-Kiosk-Browser.iso` into the **Image library** (*Machines → Image library*) and you will see it listed there.
Until it exists, *Roles* says it isn't built and nobody can be given the machine.

Then:

1. *Roles → Web apps only → Edit* (or a new role with **Machine to build: Browser only**). List the **pool** of sites, one per line as `Name | address`.
   Tick **Only these sites** to refuse every other address. Set memory (1 GB is comfortable) and the idle lock.
   Web apps often send people through other addresses (for example `office.com` goes on to `m365.cloud.microsoft`, and company sign-in pages live elsewhere).
   With "Only these sites" on, such a hop is refused and the screen says *That site isn't available here* and names the address. Add that address
   under **Also allow these addresses**; it takes effect the next time each person opens their machine. An address also covers its sub-domains.
   To reach an **internal site** (an intranet on a private address such as 192.168.1.20), give the role a network grant: *Roles → Edit → Network → Also allow reaching*,
   pick the saved address of that server (make it first on *Share & network → Objects*) and the service (for example HTTPS). Without a grant, machines reach the Internet but not your own network.
2. *People → Add a person*, choose that role. The pool appears as tick-boxes: tick the ones this person needs and add more just for them.
   Each person ends up with **their own list**; later changes to the pool don't move anyone already added.
3. Change a person's sites any time with **Sites** on their card (needs your admin password). It takes effect the next time they open their machine;
   a machine that was frozen with the old list starts fresh instead of resuming.

Each person's browser machine is private like any other: its own key, its own sealed copy of the kiosk disc, a 512 MB blank disk that is never used, and a tiny configuration disc carrying their bookmarks.
Nothing is kept between sessions inside the browser (no cookies, history or downloads survive a shutdown), so a web app that needs a sign-in will ask again each time the machine is started.

Rebuilding the disc (for example for newer security updates) is the same command; machines already created keep the copy they were built with.

## 9. The firewall: who may talk to whom (*Share & network*)

Machines live in **zones**, separate networks with their own address range. Out of the box there is one zone, *Machines*: its machines can talk to each other and reach the Internet, and nothing else
(not VMOS, not your own network). Everything below is optional, and nothing changes until you change it.

1. **Open *Share & network*.** *Overview* shows each zone, its machines (a lit dot is the awake one) and what the zone may reach. The first time you change something it asks for your **admin password**;
   choose *After this, stop asking for* (15 minutes, 30 minutes, 1 hour or 24 hours) if you are making several changes. That opens an **admin window**: the key button at the top counts it down and *Back to normal* ends it. The same button can keep the console unlocked longer than its usual 15 minutes (a **lock window**). Both are explained in the guide page *Admin and lock windows*.
2. **Make a zone** (*Zones → New zone*) for a team that should be kept apart, such as *Finance*. Pick a name; VMOS suggests a free address range. Leave *Machines in this zone may talk to each other* on, or turn it off for strict separation.
3. **Choose a zone per role** (*Roles → Edit → Network*): the zone its machines live in, whether they get the Internet (everything, **web only**, none), and whether they talk to their own role only, everyone, or nobody.
   VMOS writes the matching rules for you; they appear, locked, under *Access rules → From roles*.
4. **Add your own rules** (*Access rules → Add rule*). The grid at the top shows what each zone may reach; click a square to see just those rules. A rule reads like a sentence
   ("Allow SSH from Machines to Finance"); the first matching rule wins and everything else is blocked. Switch a rule off without deleting it, or limit it to office hours with a schedule.
5. **Check before you trust** (*Test*): pick two machines (or type an address) and a port. It tells you, with the rule responsible, what would happen.
6. **Publish a service** (*Publish*) to let someone from outside reach one service on one machine. The rule that lets it through is made for you.
7. **Undo** (*History*): the last 30 versions are kept. Going back is itself a change.

8. **Addresses, names and speed** (*Addresses & names*, *Speed limits*): choose a machine's address (it must be asleep), add local names or send one domain to a chosen DNS server, and limit download and upload speed for a machine, a role, a zone or everyone.
9. **Web filtering** (*Web filtering*): block categories of sites (malware, adult, gambling, ads, social media and more) for chosen people, roles or zones, with your own allow and block lists, safe search and an optional schedule.
   The lists are downloaded by the VMOS service from GitHub (The Block List Project, public domain) the first time a profile uses them and refreshed weekly; the server needs to reach `raw.githubusercontent.com` for that.
   They are stored in `/var/lib/vmos/filter` (`VMOS_FILTER_DIR` changes it) and use about 105 bytes of memory per blocked name while a profile is active (the gambling list is about 340,000 names, about 35 MB; malware is much bigger, 72 MB of text).
   Each active profile runs as `vmos-dns-filter@<n>.service` on one of the last four addresses of every zone (those four addresses cannot be given to machines). DHCP leases are now one hour, so a change reaches machines within the hour.
   It works on website *names* only; read the limits in [`docs/FIREWALL.md`](FIREWALL.md) before relying on it.

10. **Threat blocking** (*Threat blocking*): block known attackers (public lists, refreshed every few hours), whole countries (or everything except chosen countries), and floods; keep a *Never block* list for partners and branch offices.
   The lists are downloaded by the VMOS service over HTTPS: GitHub (`raw.githubusercontent.com`) for the attacker and country lists, `feodotracker.abuse.ch` and `check.torproject.org` for the banking-trojan and Tor lists. The server needs to reach those addresses. They are kept in `/var/lib/vmos/filter/threat` (under `VMOS_FILTER_DIR`) and loaded into the nftables table `inet vmosthreat`, up to 600,000 address blocks in all. Attackers refresh every 6 hours, Tor every 12, countries every 7 days, at most one attempt an hour.
   Quarantined addresses (flood protection) are shown on the screen with a *Release* button. `VMOS_THREAT_SOURCE` points the downloads at one folder of your own (only for testing). Read the limits in [`docs/FIREWALL.md`](FIREWALL.md) first: it judges traffic VMOS forwards, not the server's own ports, and a country is where an address block is registered.

11. **VPN** (*VPN*): remote access for people, with a QR code per device, and tunnels to other sites (WireGuard). The installer adds `wireguard-tools` (Ubuntu 22.04's kernel already has WireGuard) and the Python `segno` package for the QR codes.
   Switch on *Let people connect from outside*, type the name or public address of this server, then *Add a device* for each phone or laptop. **Open the UDP port** (51820 unless you changed it): `sudo ufw allow 51820/udp` if `ufw` is on, and a port forward on your router if the server is behind one; VMOS never does either by itself. Then give the person's *role* its remote access (*Roles*, *Network*, *Remote access (VPN)*), otherwise the device connects but reaches nothing. Test from outside the network (a phone on mobile data), not from the same Wi-Fi. The VPN is down after a restart until the vault is unlocked.

Moving a machine to another zone by hand (*Overview → Move*) needs the machine to be asleep. A machine that was frozen before the firewall update keeps its old network card until it is restarted normally.

The full explanation, how it maps to a SonicWall, and what is not built yet is in [`docs/FIREWALL.md`](FIREWALL.md).
**Upgrading** from an earlier version needs nothing: the installer replaces the old `vmos-net` service with `vmos-fw` (rules and addresses), `vmos-dns` (DHCP and name lookup) and the `vmos-dns-filter@` template (web filtering, only started when a profile exists), and until you change something machines behave as before.
If Ubuntu's firewall (`ufw`) is on, the installer tells you if it needs one line changed so machines keep their network.

## 10. Updating, stopping, uninstalling

```bash
cd ~/VMOS && git pull && sudo ./deploy/install.sh --lan      # update; keeps the vault
sudo systemctl restart vmos                                  # restart (then unlock once at /)
journalctl -u vmos -f                                        # watch the log
sudo ./deploy/uninstall.sh                                   # remove the program, keep the vault   (--purge deletes everything)
```

## 11. Planning memory on a 16 GB laptop

VMOS keeps **one machine awake at a time**; the others are frozen to disk (encrypted). So memory use is roughly *Ubuntu + VMOS + the largest machine you will wake*.
With 16 GB: give the Ubuntu VM 12 GB, leave 4 GB for Windows, and keep person machines at 4 GB or less (the browser machine needs 1 GB). When the 24 GB arrives, raise the Hyper-V VM's memory and
the roles' memory; nothing in VMOS needs to change. Someone who asks for their machine while another is awake waits in line and gets it the moment the first locks, signs out or goes idle.

## 12. Vulnerability checks and patching (*Security and Vulnerabilities*)

After an update, open **Security and Vulnerabilities** in the left menu. VMOS keeps a list of the software in each machine, checks it every day (03:00 by default)
against CISA's exploited-vulnerability list, OSV (Ubuntu and Debian), Microsoft's Security Update Guide, NIST's database and FIRST's exploit-likelihood scores, and tells you which machines are affected.
**Patch** installs the fixes (after a restore point), restarts the machine if needed, and then reads it again to prove the fix is in. There is a three-minute tour behind the ✦ button.

- **Nothing has to be installed inside your machines.** The list is read straight from each machine's disk, and Linux machines are updated by running their own package manager on their disk from outside, while they are switched off.
  That uses **libguestfs**, which the installer installs (`libguestfs-tools`, `python3-guestfs`, `ntfs-3g`) and for which it builds a small Linux once, as root, in `/var/lib/vmos/guestfs-appliance` (about 300 MB).
  Ubuntu keeps its kernel unreadable to ordinary users, which is why VMOS, which does not run as root, uses that ready-made copy. If the installer could not install libguestfs, VMOS still runs, says what is missing where it matters, and you can fix it later with
  `sudo apt-get install libguestfs-tools python3-guestfs ntfs-3g` and by running the installer again. `VMOS_MAINT=0` in `/etc/vmos/vmos.env` turns changing switched-off machines off.
- **There is no helper any more.** VMOS used to offer an optional program to put inside a machine; it was removed, and machines that still have it installed just ignore it (it is inert). **Shut your machines down before you update VMOS**: a machine that was frozen with the old virtual hardware cannot be resumed, so VMOS starts it fresh from its disk and keeps the saved memory aside as `ram.state.failed`.
- **Internet for updates:** Linux updates downloaded from outside use **the server's own Internet connection** (not the machine's zone and its firewall rules), from the package sources written inside the machine. If the server cannot reach the machine's package sources, the proof will say the fix did not arrive.
- **After a server restart** unlock the vault once; a check that was missed runs then.
- Alerts by e-mail or web hook, the sources, and the limits (live feeds and real Windows are not yet tested) are in [`VULNERABILITIES.md`](VULNERABILITIES.md).

## 13. VMOS on your Android phone over Tailscale (*APP* in the top bar)

The **APP** button next to **Guide** opens a page where an administrator installs the VMOS phone app and lets one phone in over **Tailscale**, so a phone on 5G reaches VMOS without a hole in your home router. The page has an on/off switch at the top, a Tailscale card, a one-time QR code per phone, the list of paired phones and the firewall rule. The guide page *Phone app* (APP, then **How to use this page**) walks through it.

Preparation on the server is one command, the same one as for any update, and it needs no editing of files:

```bash
cd ~/VMOS && git pull && sudo ./deploy/install.sh --lan     # then unlock VMOS once at /
```

With `--lan` the installer does everything the phone app needs from the server: it installs **Tailscale** from Tailscale's own package repository (skipped when it is already installed), enables the `tailscaled` service, runs `tailscale set --operator=vmos` so VMOS (which runs as user `vmos`) may control it, makes the HTTPS certificate, sets `VMOS_HOST=0.0.0.0`, `VMOS_TLS_CERT` and `VMOS_TLS_KEY` in `/etc/vmos/vmos.env`, installs the firewall helper (`vmos-fw`) that adds the phone rule, and restarts the services. If Tailscale cannot be downloaded (no internet, a blocked site) it says so, finishes the rest, and shows the one command to run later; run the installer again when it is fixed. It never signs Tailscale in: that is the **Sign in to Tailscale** button on the page, so Google or Apple sign-in happens on Tailscale's own page.

Then in the console: **APP**, switch **Phone access** on, **Sign in to Tailscale** (Tailscale's own page offers Google, Apple, Microsoft and GitHub; VMOS never sees that password). Install **Tailscale** on the phone from the Play Store and sign in with the same account. Then **Make a QR code** and scan it with the phone: the code is the download link of the app, on the server's **Tailscale address**, so it works from anywhere the phone has Tailscale on (home Wi-Fi or 5G) and nothing has to be reachable on your home network. The page shows under the code which Tailscale devices can open it; the phone must be listed there.

What is enforced, and where:

- **Firewall (`vmos-fw`).** A separate nft table `vmos_phone` (priority −10) controls only TCP on the VMOS port, on the Tailscale interface (`tailscale0`, change with `VMOS_TS_IF`): inbound and outbound are accepted only for the Tailscale address of a paired phone, IPv6 on that port is closed, and with the switch off, or no phone paired, the port is closed to everything on Tailscale. Before VMOS is unlocked after a start, the helper applies the same lock-down with no phone. Other things Tailscale carries (SSH, say) are untouched. `sudo nft list table inet vmos_phone` shows it.
- **The install window.** While a QR code is waiting (15 minutes at most), the firewall also lets the Tailscale addresses of the administrator's own Android phones that are not paired yet reach the VMOS port, so that the app can be downloaded and can pair. Only Android devices on the same Tailscale account as the server are listed, the control service answers nothing there except the install page, the app file and the pairing calls, and the window closes when the code is used, cancelled or expired, or when phone access is switched off. The phone's address is taken from where its pairing request came from (Tailscale vouches for it), so the pairing is bound at once.
- **Control service.** Anything that arrives from a Tailscale address (100.64.0.0/10) needs a pass that only the paired phone can get: the app signs a one-time number with a key that never leaves the phone, and the pass works only from that phone's address. The pass is checked before any page, API call or machine screen (WebSocket). The home network is not affected.
- **Fingerprint lock.** On by default (APP page, *Add a phone*, switch *Fingerprint lock*; it needs the admin password and applies to QR codes made afterwards). The app creates its key in the Android Keystore with `setUserAuthenticationRequired(true)` and a 60-second validity, so Android refuses to sign unless the person confirmed with the fingerprint (or PIN, pattern, password) in the last minute; the app asks on opening and again after 30 seconds out of sight. The app reports whether its key is locked when it pairs, and the server refuses a phone that says it is not (code `no-lock`, the QR code is not used up). If the screen lock is removed Android erases the key and the phone must be paired again. The phone side is only built against the Android 6 API, so it uses the phone's lock-screen confirmation (fingerprint where the phone offers it, PIN otherwise) rather than the newer biometric dialog.
- **Screenshots.** Allowed by default. The APP page has a *Block screenshots* switch (admin password); on, the app sets `FLAG_SECURE` (no screenshots, no screen recording, a blank recent-apps picture). The setting is in the app file and is sent again at every sign-in (`secure` in the answer), so a change reaches installed apps (version 1.1 and later) without a new install.
- **Honest limits.** Android does not tell a server which *app* (UID) a connection came from, so the rule names the phone's Tailscale address, and the app proves itself with its own key. Other devices on your Tailscale network are blocked from the VMOS port by design. `uninstall.sh` leaves Tailscale installed, because it is yours. The app is signed by this VMOS server, not by Google, so Android asks you to allow the install. Each QR code works once and for 15 minutes. To rebuild the app file after changing the Android source: `android/build.sh` (needs `aapt zipalign dalvik-exchange libandroid-23-java default-jdk-headless`).

## 14. Trying changes first, publishing, and going back (*DEV* in the top bar)

The **DEV** button opens the **Developers** page (it asks for the admin password every time). It exists so that changes to VMOS are tried out before they are live:

1. A change is put on GitHub as a **preview**, on a branch called `staging`. Nothing is pushed to `main` (the live branch) except by you.
2. You press **Refresh** and then **Update the Hot Staging Zone** on the Developers page (the helper gets GitHub's branches, builds the preview into the Hot Staging Zone and restarts only the Hot Staging Zone; the live site is not touched and an awake machine does not matter). The usual update command on the server does the same as part of its work, and is what you run when the progress card says the preview needs more than the button can do (new Python packages, or changes to the installer's own files) and the first time, before the helper exists. Besides installing the live site from `main`, the command builds the **Hot Staging Zone** from `staging`: a second copy of the program (`vmos-staging.service`, port **8444**, its own user `vmos-staging`, its own folders under `/var/lib/vmos-staging`, program in `/opt/vmos-staging`) with a semi-transparent diagonal **PREVIEW** over every page.
3. On the Developers page, **Copy the live site into it** gives the preview your people, roles, settings and machine list. It never copies what is inside a machine (each machine starts with a blank disk of the same size) or machines that belong to a person. The preview has no machine network, no phone app, no GitHub key and cannot publish; unlock it with the same volume password.
4. When you are satisfied, press **Publish Live**, tick *Do you approve of and agree to publish all changes*, and press **Publish Live** in the window. The exact commit you reviewed is pushed to `main` (never forced), and then the same update command runs on the server by itself. The site restarts and the vault locks, so you unlock once more. A machine that is awake blocks publishing (restarting would switch it off).
5. The page keeps the live version and the **four before it**, each with its date, a description of what it changed and a small picture of the page. **Go back to this** makes a new commit on `main` with exactly that version's files (so `git pull` stays a plain fast-forward and nothing is erased), then installs it. Going back changes the program only: machines, people and settings are untouched.

How it works underneath:

- **Publishing from the web program.** The program never runs as root and cannot see your home folder. It leaves one small request file in `/var/lib/vmos-devops/request/`; `vmos-devops.path` notices it and starts `vmos-devops.service`, a separate root service (`/usr/local/lib/vmos/devops.py`, standard library only) that does what you would do by hand: `git merge --ff-only origin/main` in your VMOS folder as its owner, then `deploy/install.sh`, then waits for the site to report the new version. Requests are checked against fixed patterns and used only as data. Progress is in `/var/lib/vmos-devops/status.json`; logs and the list of versions are in the same folder.
- **GitHub.** VMOS makes a **deploy key** for this one repository (**Make the GitHub key** on the page, then add it under the repository's *Settings, Deploy keys* with *Allow write access*). The private half is kept in the encrypted vault, written to a private file in RAM only for the seconds a git command runs, and never shown again. GitHub's published SSH host key is pinned, so a fake GitHub is refused. Nothing ever asks for a GitHub password or token.
- **Descriptions and pictures** travel with a preview as `deploy/change.json` and `deploy/previews/*.png`, written by `tools/stage.py`.
- **Uninstalling** with `--purge` also removes the preview, its user and its folders.

**Update button and terminal (live site only, never in the Hot Staging Zone).**

- **Update VMOS now** asks the same root helper to do what `cd ~/VMOS && git pull && sudo ./deploy/install.sh --lan` does (request kind `pull`: `git merge --ff-only origin/main`, then `deploy/install.sh`, which keeps the current `--lan` setup). It is not typed into the terminal because the update restarts VMOS and would cut the session off. The same blockers as publishing apply (an awake machine, a running job, no helper installed), and the admin has to tick the approval box.
- **Terminal on this server** (`vmos/devterm.py`, xterm.js in `vmos/static/vendor/xterm/`) is a real SSH session from VMOS to **127.0.0.1** as the administrator's own Ubuntu login, shown in the page over a WebSocket (`/api/dev/term/ws`, only for a signed-in console whose Developers page is unlocked). `vmos.service` runs as an unprivileged user with `ProtectHome`, so it cannot start a shell as someone else; going through SSH is what lets it be your login.
  - **The key.** VMOS makes an ed25519 key (**Make the terminal key**) and keeps it in the vault (`devterm:key`); only the public half and its fingerprint are ever shown. The line to put in `~/.ssh/authorized_keys` is `restrict,pty,from="127.0.0.1,::1" ssh-ed25519 … vmos-terminal`: no forwarding of ports, agents or X11, a terminal only, and only from this machine. The page shows the one command that adds it.
  - **Pinned host key.** VMOS connects only to 127.0.0.1 and accepts only the host keys found in `/etc/ssh/ssh_host_*_key.pub`, with password and keyboard-interactive login off and no SSH agent.
  - **Switches.** Off until switched on. Switching on needs the admin password and a connection check that worked. Changing the login, port or key switches it off again. Root is refused as the login. One terminal at a time (a new one closes the old one). It closes after **15 minutes** without typing, when the Developers page is locked, the console signs out, or it is switched off.
  - **Log.** The Activity log gets `dev.term.key.created/removed`, `dev.term.login`, `dev.term.on/off`, `dev.term.check`, `dev.term.open` and `dev.term.close` (login, address, session number, seconds, reason). Keystrokes and output are never recorded.
  - **Needs** the `asyncssh` Python package (in `requirements.txt`; the installer installs it) and an SSH server on the host (`sudo apt install openssh-server`).

Not verified on a real machine: the helper and units under real systemd, a real push to GitHub with a deploy key, and the Hot Staging Zone under Hyper-V. The terminal was tested with a real SSH protocol server (asyncssh, which checks the same `restrict,pty,from=` key line) in a real browser, **not** against OpenSSH's own `sshd`, a real Ubuntu login or `sudo`; and the Update button was tested up to the request the helper receives, not with a real `install.sh` run started from the button. They were exercised against a local stand-in repository and fake `systemctl`; use a small change for the first real publish.
