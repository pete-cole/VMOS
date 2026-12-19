title: New server: first steps
group: Start
lead: From an empty Ubuntu server to a working Yado One: the first page, your administrator account, the Oracle cloud hub, your phone with fingerprint approval, and the Developers page.

Do the steps in order. This is for a **new, empty Yado One**. To bring your people, machines and phone pairings from an old server instead, read [Moving from an old server](#moving) at the end first: it changes step 3.

The same text is in the Yado One folder as `docs/FIRST-STEPS.md`, for reading before Yado One exists.

## Step 0. The server (Hyper-V)

1. Make a **Generation 2** virtual machine with **Ubuntu Server 22.04 or 24.04** (no desktop needed), a **fixed** amount of memory and a **big disk**. Machines, restore points and weekly backups all share that one disk.
2. With the machine **switched off**, turn on nested virtualization in an administrator PowerShell on Windows. Without it machines still run, but slowly.

```
Set-VMProcessor -VMName "YourVMName" -ExposeVirtualizationExtensions $true
Set-VMMemory   -VMName "YourVMName" -DynamicMemoryEnabled $false
```

3. If Ubuntu will not start, set the machine's Secure Boot template to *Microsoft UEFI Certificate Authority*.
4. Tick **Install OpenSSH server** while installing Ubuntu, so you can log in from PowerShell too.
5. Make the address easy to find again: a static IP or an *External* virtual switch. Hyper-V's *Default Switch* can change the address after a restart, and a phone on Wi-Fi cannot reach it (see step 6).

## Step 1. Install Yado One

On the server:

```
sudo apt-get update && sudo apt-get install -y git
git clone https://github.com/pete-cole/VMOS.git ~/VMOS
cd ~/VMOS
sudo ./deploy/install.sh --lan --no-tailscale
```

`--lan` lets other computers open Yado One over HTTPS with a certificate made on the server. `--no-tailscale` leaves Tailscale out, because the **Yado One VPN** app does not use it. At the end the installer prints **the address**, a **setup code** (such as `K7QM-4XNP`) and the certificate's **fingerprint**. Keep all three.

## Step 2. Open the first page and stop the warning

1. On your Windows PC open the printed address in Chrome or Edge. The browser warns about the certificate, as expected.
2. Open `https://<address>:8443/trust` (also linked as **Trust this server on your PC** under the boxes on the first page).
3. Press **Download vmos-trust.cer** and **compare the page's fingerprint with the installer's**. If they differ, stop.
4. Press **Copy**, paste the commands into PowerShell, and answer **Yes** to Windows' question.
5. Close every browser window and open the address again: the padlock is there.

More on this in [Sign in and unlock](topic:signin). You can skip it and choose **Advanced**, then **Continue**, each time.

## Step 3. Make the vault

![The first page after an unlock or restart looks like this](shot:21-unlock)

A new Yado One opens on the setup page instead, with the same look. It takes about three minutes.

1. Press **Get started**.
2. **Checking this server:** fix anything red (each item shows the command), press **Check again**, then **Continue**.
3. Type the **setup code** from the installer.
4. Choose the **volume password** (opens the vault after every restart) and the **admin password** (approves things with consequences). They must differ, and neither may contain the other.
5. Tick that **neither can be recovered**, and create the vault. **Write both down now.**
6. Yado One boots a tiny test machine from the new vault, freezes and resumes it. Then press **Show me around** or go to the dashboard.

## Step 4. Your administrator account

1. **People**, then **Add a person**: your user name, role **Administrator**. Yado One shows a **first password** once.
2. Open a private window at `https://<address>:8443/portal`, sign in with it and **choose your own password** (12 or more characters, upper and lower case, a digit and a symbol).

From now on you sign in at **/portal**. After a restart, open the address without `/portal` once to unlock with the volume password, or with your phone (step 6). See [People](topic:people) for roles and more people.

## Step 5. Connect the Oracle cloud hub

The relay on your Oracle machine carries your phone's tunnel. It holds no key for it. If the Oracle machine from before still exists, you keep it: its network rules (TCP 22, UDP 51800 to 51899) are already open.

1. **Share & network**, tab **VPN**, card **Cloud hub** (at the bottom). Press **Show the install command**.

![Step 1 of the Cloud hub card](shot:52-hub-start)

2. Log in to the Oracle machine (the card's *Log in to the cloud machine (SSH)* panel builds the command). Because the program is already there, update it and give it the new key from the command Yado One showed, instead of cloning again:

```
cd ~/VMOS && git pull && sudo ./hub/install.sh --vmos-key "ssh-ed25519 AAAA… vmos-hub"
```

This replaces the key the hub accepts, so the old server can no longer manage it. It prints **This hub's SSH fingerprint**.

3. Back in Yado One, type the hub's **public IPv4 address** and **SSH port**, press **Find the hub** and approve with the admin password.

![Compare the fingerprint, character for character](shot:53-hub-fingerprint)

4. When the identity shown matches the one the hub printed, tick the box and press **Trust this hub**. Approve again.
5. Yado One tests the hub both ways. You want the green **The last test passed**.

![A working hub](shot:54-hub-ok)

If the old server is still running, switch **Use the hub** off on it (or shut it down) first, or both will keep rewriting the hub's list of phones. For a **new** Oracle machine, or if the test fails, see [Cloud hub](topic:net-cloud-hub).

## Step 6. Pair your phone

1. Press **APP** (top right). Switch **Phone access** on and approve with the admin password.
2. **Uninstall the old Yado One VPN app from the phone first.** A new server signs its own copy, and Android refuses to install over an app signed by a different key. The old pairing belongs to the old server anyway.
3. In **2b Add a phone (Yado One VPN app, no Tailscale)**, name the phone and press **Make a VPN QR code**. It is shown once, works for 15 minutes and for one phone.

![The VPN card](shot:80-app-vpn-card)

4. **The phone must be able to open the server's address for this first step.** On Hyper-V's Default Switch (addresses starting `172.28.`) a phone on Wi-Fi cannot. Use an External switch or a forwarded port, and make the QR code with that address. If the link does not open, check this first.
5. Scan the code, open the link, continue past the certificate warning, keep the file and install it. If Play Protect asks, choose **More details**, then **Install anyway**.
6. Open **Yado One VPN**, tap **Connect** and allow Android's one-time VPN question. The phone appears under **3 Paired phones**.

![A paired VPN phone](shot:82-app-vpn-paired)

**Fingerprint approval.** On the phone's row press **Switch on fingerprint approval** and type the admin password. Within five minutes open the app and tap **Turn on** in the bottom bar: allow notifications, give your fingerprint, and say **Allow** to running without battery limits. The row says **Fingerprint approval: On**.

![Unlocking with the phone](shot:84-phone-unlock-code)

Try it: lock the console and press **Unlock with my phone**. The passwords always keep working. Details: [Phone app](topic:phone-app).

## Step 7. Let Yado One update itself

1. Press **DEV** (top right) and approve with the admin password or **Approve on my phone**.
2. Press **Make the GitHub key**. On GitHub open the repository's *Settings*, then *Deploy keys*, add it and tick **Allow write access**.
3. **Update Yado One now** then updates the server from the page, and the page can open a terminal on the server.

See [Developers](topic:developers).

## Step 8. People, roles and machines

* [Roles](topic:roles) decide which machine a person gets, its memory, idle lock and network.
* **Machines**, **New machine**, builds a machine from an installer disc. Put the disc in **Machines → Image library** first. ISOs are not in the repository, so a new server needs them again.
* [Templates](topic:templates) turn a finished machine into a sealed copy, and make named machines from it to give to people.

## Step 9. Look after the disk

All Yado One data sits on one disk. A full disk stops the activity log and can break machines mid-write.

* Check `df -h /` now and then, and the [System](topic:system) page.
* What grows: machine disks and restore points, the weekly backups, uploaded ISOs, the vulnerability database.
* Free space **through Yado One** (old restore points, old backups, unused ISOs and machines). Do not delete files in `/var/lib/vmos` by hand.
* Copy the backups to another disk or computer. See [Passwords & backups](topic:sec-account).

## Is it all working?

* The unlock page shows **Unlock with my phone** and the phone approves it.
* The Cloud hub card says **The last test passed**.
* **APP** shows the phone as **Yado One VPN app** with **Fingerprint approval: On**.
* **System** shows **Fast virtualization (KVM)** in green.
* Restart the server once on purpose, unlock Yado One, and sign in at **/portal**.

## Moving from an old server {#moving}

The short way: on the old server press **Backup Current Config** on the [Developers](topic:developers) page, and on the new one **Restore Config from Backup** (it brings the people, passwords, phones, hub, firewall, GitHub key and certificate, but no machines). The long way below also brings machines, from backups.

Your people, roles, machine list, hub connection and phone pairings live **inside the encrypted vault**, and every backup carries it. To keep them, do **not** make a new vault in step 3.

1. On the old server copy somewhere safe **every backup set** in `/var/lib/vmos/backups` (all that are there, from the oldest) and the folder `/etc/vmos/tls` (the certificate: with it paired phones keep trusting the server).
2. Do steps 0 and 1 on the new server. Skip step 3.
3. Put the backups on the new server and follow **Restore from a backup** in [Passwords & backups](topic:sec-account). Type your **old volume password**. The old vault stays as `vault-old` until you delete it.
4. Put `/etc/vmos/tls` back and run `sudo ./deploy/install.sh --lan` again. Without it the server gets a new certificate: do step 2 again, and pair the phones again.
5. Switch the old server off before the new one talks to the hub.

!!! note "What was and was not tried"
    The installer, certificate, Trust page, vault set-up, hub tests and phone pairing were tested with programs. A real Hyper-V machine, a real Oracle instance, a real phone and a real move between two servers were not. If a screen does not look like this page, the screen is right: please say what you saw.
