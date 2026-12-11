title: Phone app
group: System and help
lead: Use VMOS on your Android phone from anywhere, over 5G, without opening a hole in your home router. Only the phone you paired can get in.

The **APP** button at the top right, next to **Guide**, opens this page. It is for administrators only. People who sign in at the portal never see it.

## How it works

Your phone and this server both join **your own Tailscale network**. Tailscale carries the traffic between them, so nothing has to be opened in your home router. VMOS then adds one firewall rule that lets **only your paired phone** open the VMOS web page over Tailscale, in both directions. Every other device on your Tailscale network, and anyone else who might reach the server through it, is dropped before VMOS answers.

The app is a small Android program made by VMOS itself for **one phone**. Each QR code makes a different copy, signed by this server. On the phone the app makes a key that never leaves the phone. Each time the app opens, the server sends it a number to sign, and only that phone's key can sign it. VMOS also checks that the request comes from the Tailscale address that was paired.

!!! note "You still sign in on the phone"
    The app opens the door. It does not sign you in. On the phone you type your own VMOS password, exactly as at the computer.

## The fingerprint lock

The phone app can lock itself behind the phone's own screen lock. It is **on by default**, and the **Fingerprint lock** switch sits in the *Add a phone* card.

* When the app opens, the phone asks you to confirm. Where the phone offers its fingerprint, you touch the sensor. Otherwise it asks for the PIN, pattern or password you use to unlock the phone.
* The key that proves the phone to VMOS is locked behind that confirmation **inside Android**. Without a confirmation in the last minute, Android refuses to use the key. A mistake in the app cannot get around this, because Android makes the check.
* The app asks again when it has been out of sight for half a minute.
* A phone with **no screen lock at all** cannot be paired while the switch is on. The app says so, and the QR code is not used up: set a fingerprint or PIN in Android Settings, under Security, and open the app again.
* If the screen lock is later removed, Android erases the key. The app says so, and the phone has to be paired again: remove it on this page and scan a new QR code.

Switching it off, or on, needs your admin password and applies to **QR codes you make from then on**. Each phone's row shows whether its own key is locked. A phone paired without the lock keeps working, and the page tells you to remove it and pair it again if you want it locked.

## Screenshots

You can take screenshots and record the screen in the app. That is the default. The **Block screenshots** switch in the *Add a phone* card turns it the other way: Android then refuses screenshots and screen recording in the app (the phone says that the app does not allow it) and shows a blank picture of the app in its list of recent apps. Without the block, that list can show what was on the screen when you left the app. Changing the switch needs your admin password and reaches every paired phone the next time its app signs in, which happens when it opens, so nothing has to be installed again.

## Typing

Tap **Keyboard** above the machine's screen. Your phone's own keyboard opens, and what you type goes into the machine, for Windows and Linux alike. A thin strip of keys appears above the picture for the keys a phone keyboard does not have: Esc, Tab, Ctrl, Alt, Win, Shift, the arrows, Home, End, Page Up and Down, Delete, Enter and F1 to F12. Tap Ctrl (or Alt, Shift, Win) once and then a letter for a shortcut such as Ctrl+C. Tapping the picture to move the mouse keeps the keyboard open. To paste, use the **Paste** key in the strip (or tap Ctrl and then V): it types what is on the phone's clipboard into the machine. Hold the key for a box to paste into instead. From app version 1.3 the app hands the clipboard over itself; an older app asks the phone, and opens the box if the phone refuses. The **×** at the left of the strip closes it. This works in the app you already have; nothing has to be installed again.

## Full screen

The **Full screen** button above a machine's screen fills the phone's display. From app version 1.2 the status and navigation bars are hidden too, and the back button leaves full screen. An app installed before that still works: the machine fills the app's window, with an **Exit full screen** button at the top right. To get 1.2, scan a new QR code and install over the app; the pairing normally stays.

!!! note "What the lock does not do"
    It protects against someone who picks up your phone. It is not a second password for VMOS: you still sign in with your VMOS password on the phone.

## The switch at the top

**Phone access** is on or off. Changing it needs your admin password.

* **Off** (the default): nothing can reach VMOS over Tailscale, no QR code can be made and every pass is cancelled. Phones you paired stay paired.
* **On**: paired phones can sign in with the app. Switching on again after being off makes the phones sign in again, which the app does by itself.

## 1. Tailscale on this server

VMOS needs Tailscale on the server, signed in to the same account as your phone. This card shows where you are:

* **Not installed.** The VMOS installer adds it: in the VMOS folder on the server run `sudo ./deploy/install.sh --lan`. The page shows the two commands for doing it by hand as well.
* **Needs one command.** VMOS runs without special rights, so Tailscale must be told once that VMOS may control it. The installer does this too. Running it again fixes it, or run the command shown (`sudo tailscale set --operator=vmos`). The page notices on its own.
* **Not signed in.** Press **Sign in to Tailscale**, approve with your admin password, then press **Open Tailscale sign-in**. That page belongs to Tailscale, and it offers **Google, Apple, Microsoft and GitHub**. Sign in with the same account you use on your phone. VMOS never sees your password. The page changes to **Connected** by itself.
* **Sign in with an auth key instead.** For when the sign-in page is awkward: make an auth key in your Tailscale account (Settings, Keys) and paste it. VMOS uses it once and does not keep it.
* **Connected.** Shows your account, your network and this server's Tailscale address. **Sign out of Tailscale** closes the way in until you sign in again.

## 2. Add a phone

1. Switch **Phone access** on, and make sure the Tailscale card says **Connected**.
2. On the phone, install **Tailscale** from the Play Store, sign in with the same Google or Apple account as the server, and check it says it is connected.
3. Give the phone a name and leave the address on the **Tailscale** one. The QR code is the download link of the app on that address, so it works wherever the phone has Tailscale on, at home or on 5G. A home-network address in the list works only on your home Wi-Fi.
4. Press **Make a QR code** and approve with your admin password. The code is shown once and works for 15 minutes, for one phone. Under the picture the page lists the Tailscale devices that can open it right now. Your phone must be in that list. If it says *No Android phone is on your Tailscale network yet*, the phone is not connected to Tailscale, or it is signed in with another account.
5. Scan the QR code with the phone's camera and open the link. The phone downloads the VMOS app. The browser warns about the certificate, because VMOS makes its own. Continue, and keep the file if it asks.
6. If the phone has no fingerprint or PIN yet, set one now in Android Settings, under Security. Open the downloaded file. Android asks to allow installing from the browser once. If Play Protect asks, choose **More details**, then **Install anyway**. Google has not seen this app, because VMOS signs it for you.
7. Open **VMOS** on the phone. It pairs itself with the server and the phone appears on this page within seconds.

From then on the phone reaches VMOS over Tailscale, on Wi-Fi or on 5G.

!!! tip "Set up by the installer"
    The app only talks to VMOS over HTTPS, and VMOS has to listen on the Tailscale address too. Installing VMOS with `sudo ./deploy/install.sh --lan` does all of that for you: the certificate, the listening address, Tailscale itself and its permission for VMOS. If the page says one of them is missing, run that same command again in the VMOS folder (it keeps your vault and settings), then unlock VMOS.

## 3. Paired phones

Each phone shows its Tailscale address, whether it is on Tailscale now, when it was last seen and the exact firewall rule it has. If VMOS could not tell which Tailscale device is the phone, the phone says **Looking for it on Tailscale**: open the Tailscale app on the phone, or pick the right device from the list and press **This is the phone**. VMOS only accepts devices that belong to the same Tailscale account as the server.

**Remove** takes the phone's firewall rule away and cancels its app at once. To use that phone again, scan a new QR code. Remove a lost phone straight away.

## The firewall rule

VMOS keeps one small firewall table for this. On the Tailscale connection, a connection to the VMOS web port is accepted only from the addresses of paired phones, in both directions. While a QR code is waiting, your own Android phones on Tailscale that are not paired yet may also reach that port, so that they can download the app and pair. The page lists them under the QR code and in the firewall card, and the window closes as soon as the code is used, cancelled or has run out. IPv6 on that port is closed. Everything else Tailscale carries (for example SSH) is left as it is. With the switch off, or with no phone paired, the port is closed to everything on Tailscale.

!!! warning "Your other devices are shut out on purpose"
    A computer on the same Tailscale network cannot open VMOS through Tailscale. Use the server's home address for it. This is what keeps a stolen Tailscale login on another device from being enough.

!!! note "While VMOS is locked"
    No phone gets in. Unlock VMOS at the computer first.

## If it does not work

Open the VMOS app and choose **Diagnostics**. It lists the steps in plain words (Tailscale app, Tailscale connection, VMOS) and says which one failed. **Copy diagnostics** puts it on the clipboard without any password or key in it.

| You see | What to do |
|---|---|
| The link from the QR code does not open on the phone | Check that Tailscale is switched on in the phone and signed in with the same account as the server. The list under the QR code must show the phone. Then make sure the address you chose is the Tailscale one, and that the QR code has not run out (15 minutes). |
| *Install the Tailscale app* | Install it from the Play Store, sign in, then press **Try again**. |
| *Tailscale is off* | Open the Tailscale app and switch it on. |
| *This phone has no fingerprint or screen lock* | Set one in Android Settings, under Security, then open the VMOS app again. The same QR code still works. |
| *Android erased this phone's key* | The screen lock was removed or reset. Tap **Forget this pairing**, remove the phone here and scan a new QR code. |
| *VMOS is locked. Tap Try again* | The confirmation was cancelled. Tap **Try again** and confirm with your fingerprint or screen lock. |
| *This is not your VMOS server* | The server's certificate changed. Remove the phone here and scan a new QR code. |
| *This QR code has already been used or has run out* | Make a new one. Each works once. |
| *This address is not the one paired with this phone* | The phone's Tailscale address changed. Remove it here and pair again. |
| *VMOS is locked* | Unlock VMOS at the computer. |
