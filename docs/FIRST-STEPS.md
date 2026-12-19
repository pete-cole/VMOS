# First steps on a new server

This is the path from an empty Ubuntu server to a VMOS that works the way yours did: your own administrator, the Oracle cloud hub, your phone paired with fingerprint approval, and the Developers page able to update the server. Do the steps in order. Each one says where to click and what you should see.

It is written for a **new, empty VMOS**. If you are moving from an old server and want your people, machines and phone pairings back, read [Moving from an old server](#moving-from-an-old-server) at the end **before step 3**: it changes what you do.

The same walkthrough is in the app's guide as the page **New server: first steps**.

## Step 0. The server itself (Hyper-V)

Do this once, before you install anything.

1. **Make the virtual machine.** Generation 2, Ubuntu Server 22.04 or 24.04 (no desktop is needed), as much memory as you can give it (VMOS reasons about free memory, so use a fixed amount) and a disk bigger than you think you need. Machines, their restore points and the weekly backups all live on this one disk.
2. **Turn on nested virtualization** with the virtual machine **switched off**, in an administrator PowerShell on Windows. Without it VMOS still works, but machines are slow.

   ```powershell
   Set-VMProcessor -VMName "YourVMName" -ExposeVirtualizationExtensions $true
   Set-VMMemory   -VMName "YourVMName" -DynamicMemoryEnabled $false
   ```

3. **If Ubuntu will not start** on a Generation 2 machine, set its Secure Boot template to *Microsoft UEFI Certificate Authority* (Hyper-V Manager, the machine's Settings, Security).
4. **Install Ubuntu Server.** Tick **Install OpenSSH server** when it asks, so you can log in from Windows PowerShell as well as from the Hyper-V window.
5. **Give it an address you can find again.** With Hyper-V's *Default Switch* the address can change after a restart; Windows can usually reach the machine by name, as `https://<ubuntu-hostname>.mshome.net:8443`. For a fixed address use a static IP or an *External* switch. **Your phone needs to reach this address for the first pairing**, so see step 6 before you choose.

## Step 1. Install VMOS

Log in to the server (the Hyper-V window, or `ssh you@<address>` from PowerShell) and run:

```bash
sudo apt-get update && sudo apt-get install -y git
git clone https://github.com/pete-cole/VMOS.git ~/VMOS
cd ~/VMOS
sudo ./deploy/install.sh --lan --no-tailscale
```

`--lan` lets other computers open VMOS, over HTTPS with a certificate the installer makes. `--no-tailscale` leaves Tailscale out: the **Yado One VPN** phone app does not use it. (Leave `--no-tailscale` off if you still want the older Tailscale app.)

It takes a few minutes. At the end it prints three things to keep:

* **the address**, for example `https://192.168.x.y:8443`
* **a setup code**, such as `K7QM-4XNP` (lost it? `sudo grep VMOS_SETUP_CODE /etc/vmos/vmos.env`)
* **a fingerprint** for the certificate, which you compare in step 2

If it stops at "Release file … is not valid yet", the virtual machine's clock is behind. The message shows the one command that fixes it.

## Step 2. Open the first page, and stop the browser warning

1. On your Windows PC, open the printed address in Chrome or Edge. It warns that the certificate is not trusted. That is expected, because the server made it. Do **not** go on yet.
2. Open `https://<address>:8443/trust` (the same page is linked as **Trust this server on your PC** under the boxes on the first page).
3. Press **Download vmos-trust.cer**. **Compare the fingerprint on the page with the one the installer printed.** If they differ, stop: something else is answering at that address.
4. Press **Copy**, open PowerShell, paste, and confirm Windows' question with **Yes**.
5. Close every browser window and open the address again. The padlock is now shown.

You can skip this step and click **Advanced**, then **Continue**, every time. The connection is encrypted either way; the step only removes the warning.

## Step 3. Make the vault (the first page)

This is the page you see when VMOS is new. It takes about three minutes.

1. Press **Get started**.
2. **Checking this server.** Fix anything red (each item shows the command to copy), press **Check again**, then **Continue**. Amber items can wait.
3. Type the **setup code** from the installer. It stops anyone else on your network from creating the vault first.
4. Choose the **volume password** and the **admin password**. They must be different, and neither may contain the other.

   | | What it does | When you type it |
   |---|---|---|
   | **Volume password** | Opens the vault every time VMOS starts | On the unlock page, after every restart |
   | **Admin password** | Approves anything with consequences | In a pop-up, each time (or approve on your phone, step 6) |

5. Tick that you understand **neither password can be recovered**, and create the vault. **Write both down somewhere safe now.**
6. VMOS boots a tiny test machine from the new vault, freezes it and resumes it. This is a real run. When it passes, press **Show me around**, or go straight to the dashboard.

## Step 4. Your own administrator account

1. In the console, open **People**, press **Add a person**, give your user name and the role **Administrator**.
2. VMOS shows a **first password**, once. Copy it.
3. Open a private browser window at `https://<address>:8443/portal`, sign in with the first password and **choose your own password** (at least 12 characters, upper and lower case, a digit and a symbol). Nobody can reset it for you.

From now on you sign in at **/portal**. After a server restart the vault is sealed again: open `https://<address>:8443/` once and unlock it with the volume password (or with your phone, step 6).

## Step 5. Connect the Oracle cloud hub

The hub is the relay on your Oracle machine. The phone and VMOS both reach out to it, so nothing is opened on your home network. It never holds a key for your traffic.

**If your Oracle machine from before is still there** (the usual case), you do not make a new one. Its network rules (TCP 22, UDP 51800 to 51899) are already open.

1. In the console go to **Share & network**, then the **VPN** tab. The **Cloud hub** card is at the bottom.
2. Press **Show the install command**. VMOS makes its own key for the hub and shows one command that begins `git clone …`.
3. Log in to the Oracle machine (the card has a *Log in to the cloud machine (SSH)* helper that builds the `ssh` command). The program is already there from last time, so a plain `git clone` would stop with "already exists". Update it and give it the new key instead, copying the `ssh-ed25519 …` text from the command VMOS showed:

   ```bash
   cd ~/VMOS && git pull && sudo ./hub/install.sh --vmos-key "ssh-ed25519 AAAA… vmos-hub"
   ```

   This replaces the key the hub accepts, so the **old server can no longer manage it**. It prints **This hub's SSH fingerprint** at the end.
4. Back in VMOS, type the hub's **public IPv4 address** and the **SSH port** (usually 22), then press **Find the hub** and approve with the admin password.
5. VMOS shows the identity the machine answered with. **Compare it, character for character, with the fingerprint the installer printed.** When they match, tick the box, press **Trust this hub**, and approve again.
6. VMOS tests the hub both ways. A green **The last test passed** means it works. If it fails, the card says in plain words which part and what to check; almost always it is the UDP rule in Oracle's **Security List**.

**If the old server is still running,** switch **Use the hub** off on it (or shut it down) first. Both servers would otherwise keep rewriting the hub's list of phones.

**If you are making a new Oracle machine,** follow the Cloud hub page of the guide (Ubuntu 22.04 or newer, Always Free ARM is fine; open TCP 22 and UDP 51800 to 51899 in its Security List), then do points 1 to 6 above with the `git clone …` command exactly as VMOS shows it.

## Step 6. Pair your phone (Yado One VPN app)

1. In the console press **APP** (top right, next to **Guide**). Switch **Phone access** on and approve with the admin password.
2. **Uninstall the old Yado One VPN app from the phone first.** A new server signs its own copy of the app, and Android refuses to install over an app signed by a different key (it says the app conflicts with an existing package). The old pairing belongs to the old server and is of no use here. Remove the older Tailscale-app copy of VMOS too, if it is still there.
3. In the card **2b Add a phone (Yado One VPN app, no Tailscale)**, name the phone and press **Make a VPN QR code**. Approve with the admin password. The code is shown once, works for 15 minutes and for one phone.
4. **The phone must be able to open the server's address for this first step.** If you are on Hyper-V's Default Switch, that address (it starts `172.28.`) is only visible from the Windows PC, not from your phone on Wi-Fi. Use an External switch, or a forwarded port on the Windows PC, and make the QR code with that address. If the phone cannot open the link, this is the first thing to check.
5. Scan the code with the phone's camera and open the link. The browser warns about the certificate: continue, keep the file. Open it and allow the install. If Play Protect asks, choose **More details**, then **Install anyway**. If the phone has no fingerprint or PIN yet, set one first in Android Settings, under Security.
6. Open **Yado One VPN**. It pairs itself. Tap **Connect** and allow Android's one-time VPN question. The phone appears under **3 Paired phones**, marked **Yado One VPN app**, within seconds.

**Fingerprint approval** (so the phone opens the vault, admin windows and the Developers page instead of typing passwords):

1. On the phone's row press **Switch on fingerprint approval** and type the admin password.
2. Within **five minutes**, open the app on the phone and tap **Turn on** in the bar at the bottom. Allow notifications, then give your fingerprint.
3. Say **Allow** when the app asks about running without battery limits, so prompts arrive at once.
4. The row says **Fingerprint approval: On**, and the app's bottom bar says **listening**.

Try it: lock the console, then on the unlock page press **Unlock with my phone**, tap the number VMOS shows, and touch the sensor. The passwords still work everywhere if a prompt does not arrive.

## Step 7. Let VMOS update itself (the Developers page)

1. Press **DEV** (top right). Approve with the admin password, or with **Approve on my phone**.
2. Press **Make the GitHub key**. On GitHub, open the repository's *Settings*, then *Deploy keys*, add the key shown, and tick **Allow write access**. The private half stays in the vault; VMOS never asks for a GitHub password.
3. After that, **Update VMOS now** updates the server from this page, and the page can open a terminal on the server inside the browser.

## Step 8. People, roles and machines

* **Roles** decide which machine a person gets, how much memory, the idle lock and the network. Start with the four built in: Administrator, Auditor, Person and Web apps only.
* **Machines → New machine** builds a machine from an installer disc. Put the disc in **Machines → Image library** first (for example the Windows Server 2025 evaluation ISO). The ISO is not in the repository and is downloaded or uploaded again on a new server.
* **Templates → Make a template** turns a finished machine into the copy each new person gets.

The guide pages *People*, *Roles*, *Templates* and *Machines* cover each in detail.

## Step 9. Look after the disk

All VMOS data is on the server's one disk. A full disk stops VMOS from writing its activity log and can break the machines mid-write, so keep an eye on it.

* Run `df -h /` now and then, or open **System**.
* What grows: each machine's disk and restore points, the **weekly backups** (`/var/lib/vmos/backups`), uploaded ISOs (`/var/lib/vmos/images`), and the vulnerability database.
* Free space through VMOS (delete old restore points, old backups and unused ISOs and machines), not by deleting files in `/var/lib/vmos` by hand.
* Copy the backups to another disk or computer. A backup on the same server does not survive losing the server.

## A quick check that everything works

* The unlock page shows **Unlock with my phone**, and the phone approves it.
* **Share & network → VPN → Cloud hub** says **The last test passed**.
* The phone's row under **APP** says **Yado One VPN app** and **Fingerprint approval: On**.
* **System** shows **Fast virtualization (KVM)** in green.
* Restart the server once on purpose, unlock VMOS, and sign in at `/portal`.

## Moving from an old server

If you want the **same people, roles, machine list, hub connection and phone pairings**, do not make a new vault in step 3. They are all stored inside the encrypted vault, which backups carry (`index.enc` and `header.json`).

1. On the old server, copy somewhere safe: **every backup set** in `/var/lib/vmos/backups` (all that are there, from the oldest; VMOS keeps the last two weeks and merges older ones into the oldest it keeps), and the folder `/etc/vmos/tls` (it holds the server certificate; with it, paired phones keep trusting the server).
2. Do steps 0 and 1 on the new server. Skip step 3.
3. Put the backups on the new server and follow **Security → Passwords & backups → Restore from a backup**. It shows the exact commands for your backup names. You type your **old volume password**. The old vault is kept as `vault-old` until you delete it.
4. Put `/etc/vmos/tls` back and run `sudo ./deploy/install.sh --lan` again, so the server uses the same certificate. Without it the server gets a new certificate: your PC needs step 2 again and phones must be paired again.
5. Switch the old server off before the new one talks to the hub.

The disks inside a machine come back only as far as the backups go. A machine's restore points come back with its backup. Not yet tried on a real move: this path was written from the program and its tests.

## What was and was not checked

The installer, certificate, Trust page, vault set-up, hub tests and phone pairing were tested with programs. Not tested by the people who wrote this: a real Hyper-V machine, a real Oracle instance, a real phone, or a real move from one server to another. If a step does not look like this, the screen is right and this page is out of date; please say what you saw.
