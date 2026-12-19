title: Share & network: Cloud hub
group: Share & network
lead: Put a small relay on a cloud machine so a phone can reach Yado One without opening anything on your home network, and without trusting the cloud machine.

The **Cloud hub** card sits at the bottom of the **VPN** tab. It prepares the cloud side for the **Yado One VPN** phone app (see [Phone app](topic:phone-app)). **Nothing about Tailscale or the Yado One app over Tailscale changes**: both can run side by side while you test.

## What the hub is, and what it is not

The hub is a small program on a cloud machine (for example the free Ubuntu ARM instance in Oracle Cloud). It does one thing: it passes encrypted WireGuard packets between your phone and this server.

* **The tunnel is between the phone and Yado One.** The hub never has a key for it. It cannot read the traffic, change it, or open a way into Yado One.
* **Yado One decides who gets in**, not the hub. The hub only knows which addresses to pass packets between.
* **If the hub is taken over**, the worst someone can do is stop the relay or see that packets are flowing (which phone address talks to which port, and when). They cannot get into Yado One, because they hold no key.
* **Yado One reaches out to the hub**, never the other way round. Nothing is opened on your home network.

!!! note "Why not just open a port at home?"
    A relay in the cloud means your home router stays closed and your home address is never published. Because the relay is treated as untrusted, the cloud machine is not another thing you have to protect with your life.

## Before you start

* A cloud machine with a public IPv4 address, running Ubuntu 22.04 or newer (the Oracle Always Free ARM instance is fine).
* In the cloud console, open **TCP 22** (SSH, so Yado One can manage the hub) and **UDP 51800 to 51899** (the relay's ports, two for each phone). In Oracle Cloud this is an *ingress rule* in the network's **Security List**. The installer also opens the machine's own firewall.
* The Yado One vault unlocked, and the admin password.

## Set it up

1. On the **VPN** tab, find the **Cloud hub** card and press **Show the install command**. Yado One makes its own key for the hub (only the public half is ever shown) and prints one command. Copy it.
2. Log in to the cloud machine and paste it. It downloads the hub program and installs it, with three small parts:
   * a relay that runs with almost no rights and can read no keys,
   * a login that can run exactly one command (Yado One's own key, nothing else),
   * a firewall rule for the relay's ports.
   When it finishes, it prints **This hub's SSH fingerprint**.
3. Back in Yado One, type the hub's **public IPv4 address** (from the cloud console) and the **SSH port** (usually 22), then press **Find the hub**. Approve with the admin password.

![Step 1: the install command](shot:52-hub-start)

4. Yado One shows the identity the machine answered with. **Compare it with the fingerprint the installer printed, character for character.** If they differ, something else is answering at that address: do not continue. When they match, tick the box and press **Trust this hub**, then approve with the admin password.

![Step 3: compare the fingerprint](shot:53-hub-fingerprint)

Yado One then tests the hub. A green **The last test passed** means a packet really went through each way, so your cloud rule and the hub are right.

![A working hub](shot:54-hub-ok)

## If the test finds a problem

The test says in plain words which step failed and what to check.

![A failed test](shot:55-hub-problem)

| What you see | What to check |
|---|---|
| Cannot reach the hub over SSH | The address and SSH port; TCP 22 open in the cloud console; the installer ran to the end. |
| The identity changed | The machine was rebuilt, or something else is answering. Do not trust it until you have compared the fingerprint again. |
| The relay is not running | On the hub: `systemctl status vmos-hub-relay`. |
| A packet from a phone did not arrive | Almost always the cloud rule: add the UDP ingress rule for the ports shown. Then check the hub's own firewall with `sudo iptables -S INPUT`. |
| Packets arrive from a different address than SSH | The hub only accepts Yado One from the address it last logged in from. A home connection behind two layers of address sharing can show different addresses for SSH and UDP; ask your provider or use the same path for both. |

## Everyday use

| Control | What it does |
|---|---|
| **Test the hub now** | Runs the test again. Yado One also checks in with the hub every two minutes and writes a line to the [Activity log](topic:sec-log) when the hub goes down or comes back. |
| **Use the hub** | Switch on or off. Off: Yado One stops checking in, and within 15 minutes the hub stops passing anything for Yado One. |
| **Make a new key for the hub** | If you think Yado One's key for the hub leaked, or want a fresh one. The hub is switched off until you run the new install command on it. |
| **Remove the hub** | Yado One forgets the hub. To remove the program from the cloud machine as well, run `sudo ./hub/install.sh --uninstall` there. |

Trusting a hub, switching it on or off, making a new key and removing it all need the admin password. The last two ask for it every time, even while an admin window is open.

## Log in to the cloud machine

To update the hub program, read its log or restart the machine you have to log in to it yourself. Open **Log in to the cloud machine (SSH)** under the Cloud hub card. It builds the command for you.

![The login helper in the Cloud hub card](shot:84-hub-login)

1. Leave **Login name** as `ubuntu` (the login Oracle made for an Ubuntu machine). It is **not** `vmoshub`: that login can only run the hub's control command.
2. Type where the **key file** Oracle gave you when you made the machine is on your computer, for example `C:\Users\you\.ssh\oracle.key`. Yado One only remembers the path, in this browser. The key itself never comes to Yado One.
3. Press **Copy the command** and paste it into PowerShell or Windows Terminal (Windows) or Terminal (Mac, Linux). With your own file path and the hub's address (shown here as HUB-ADDRESS) it looks like `ssh -i "C:\Users\you\.ssh\oracle.key" ubuntu@HUB-ADDRESS`.

4. **Open in my SSH program** tries to start the SSH program on your computer instead. A Mac's Terminal does it. Windows does not, unless you installed an SSH program that takes these links, so the copied command is the sure way.
5. The first time, SSH asks *Are you sure you want to continue connecting?* and shows a fingerprint. It must be the same as the one Yado One shows in the card (the one the installer printed on the cloud machine). If it is different, answer **no**.

Yado One cannot open the login for you inside the page, and that is on purpose. A login in the page would need Yado One to keep a key that can run anything on your cloud machine, and Yado One's own key to the hub can only run the hub's control command. Your key stays on your computer.

The panel also lists the three things most worth running once you are in: update the hub program, check that the relay is running, and see whether the machine needs a restart.

## Keeping the hub up to date

* **The cloud machine's own security updates** are switched on by the installer (Ubuntu's automatic security updates), unless you ran it with `--no-auto-updates`. They install by themselves. A kernel update only counts once the machine restarts: when you log in and it says *System restart required*, restart it from the cloud console at a quiet moment.
* **The hub program is not pushed from Yado One.** Yado One can only ask the hub four things: who it is, that Yado One is here, which phones to carry, and how it is doing. To update the program, log in to the cloud machine and run `cd VMOS && git pull && sudo ./hub/install.sh`. It can be run again at any time and keeps the key Yado One already gave it. If Yado One and the hub no longer speak the same version, the Cloud hub card says so and tells you to do this.
* **Hub version 1.1 carries the phone's fingerprint prompt.** Besides the tunnel, the hub now holds a short-lived **mailbox** for each VPN phone, so that Yado One can send a prompt to a phone that is asleep and the phone can send its answer back. Everything in it is sealed to the phone or to Yado One, so the hub cannot read or change it, and nothing is kept for longer than two and a half minutes. Until the hub runs 1.1, **Fingerprint approval** on the Phone app page says that the hub must be updated first. The tunnel itself is not affected.
* **The Vulnerabilities page does not check the cloud machine.** It reads your machines and the server Yado One runs on. For the cloud machine, rely on the automatic updates above and look in at it now and then.

## Using the hub with phones

Once the hub shows **Connected**, the [Phone app](topic:phone-app) page can make a **Yado One VPN** QR code. Each phone paired that way gets its own pair of relay ports on the hub (Yado One keeps the same ports for a phone) and a tunnel address of its own on this server.

* The relay passes a packet only if it looks like a genuine WireGuard packet, and only for a phone that Yado One has told it about. Yado One tells it again whenever the phone list changes, and every ten minutes.
* Removing a phone on the Phone app page asks the hub to close that phone's ports.
* While no VPN phone is paired, the hub carries nothing, and Tailscale stays the way to reach Yado One from outside.

!!! note "Not tried yet"
    The hub was tested on a real Oracle machine with Yado One's test packets. The whole path with a real phone (phone, hub, Yado One) has not been tried at the time of writing: please try it and tell us what you see.

!!! note "The Hot Staging Zone"
    The preview copy of Yado One never talks to a hub. The card there only says so. Set the hub up on the live site.
