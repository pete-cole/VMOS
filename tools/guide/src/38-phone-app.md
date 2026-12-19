title: Phone app
group: System and help
lead: Use Yado One on your Android phone from anywhere, over 5G, without opening a hole in your home router. There are two apps, one over Tailscale and one with its own tunnel. Only the phone you paired can get in.

The **APP** button at the top right, next to **Guide**, opens this page. It is for administrators only. People who sign in at the portal never see it.

## Two apps, side by side

| | **Yado One** (over Tailscale) | **Yado One VPN** (own tunnel) |
|---|---|---|
| What carries the traffic | Your own Tailscale network | An encrypted WireGuard tunnel to this server, passed along by your [Cloud hub](topic:net-cloud-hub) |
| Needs Tailscale on the phone and the server | Yes | **No** |
| Needs | Tailscale signed in on both | The Cloud hub set up and **Connected** |
| QR code card | **2 Add a phone (Yado One app, over Tailscale)** | **2b Add a phone (Yado One VPN app, no Tailscale)** |

Both apps stay available, so you can keep using Tailscale while you try the VPN app. They look the same on the phone and work the same way: you pair once with a QR code, the fingerprint lock and the screenshot block apply to both, and you still type your own Yado One password on the phone.

!!! warning "Android allows one VPN at a time"
    While the Yado One VPN app is connected, the Tailscale VPN on that phone is switched off by Android, and the other way round. This is Android's rule, not Yado One's. Keep using the Tailscale app until you are happy with the VPN app.

The rest of this page is about the Tailscale app unless a heading says otherwise. The Yado One VPN app has its own section below, **The Yado One VPN app**.

## How it works (the Tailscale app)

Your phone and this server both join **your own Tailscale network**. Tailscale carries the traffic between them, so nothing has to be opened in your home router. Yado One then adds one firewall rule that lets **only your paired phone** open the Yado One web page over Tailscale, in both directions. Every other device on your Tailscale network, and anyone else who might reach the server through it, is dropped before Yado One answers.

The app is a small Android program made by Yado One itself for **one phone**. Each QR code makes a different copy, signed by this server. On the phone the app makes a key that never leaves the phone. Each time the app opens, the server sends it a number to sign, and only that phone's key can sign it. Yado One also checks that the request comes from the Tailscale address that was paired.

!!! note "You still sign in on the phone"
    The app opens the door. It does not sign you in. On the phone you type your own Yado One password, exactly as at the computer.

## The fingerprint lock

The phone app can lock itself behind the phone's own screen lock. It is **on by default**, and the **Fingerprint lock** switch sits in the *Add a phone* card.

* When the app opens, the phone asks you to confirm. Where the phone offers its fingerprint, you touch the sensor. Otherwise it asks for the PIN, pattern or password you use to unlock the phone.
* The key that proves the phone to Yado One is locked behind that confirmation **inside Android**. Without a confirmation in the last minute, Android refuses to use the key. A mistake in the app cannot get around this, because Android makes the check.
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
    It protects against someone who picks up your phone. It is not a second password for Yado One: you still sign in with your Yado One password on the phone.

## Updates inside the app

Both apps check **once a day**, right after the first time they connect. When a newer app is ready on this server, the phone shows **An update is available**, with two buttons:

* **Update now** downloads the new app from this server, over the same protected connection the app always uses. The app checks it is the right program, unchanged, and then hands it to Android, which asks you to confirm. The pairing and your fingerprint lock stay as they were. Nothing has to be scanned again.
* **Later** skips it for now. The app asks again about 24 hours later.

The first time, Android also asks to **allow this app to install updates** ("Install unknown apps"). Allow it once for the Yado One app. Android always asks you to confirm each update; it never installs by itself.

The update is built by **this server** for that one phone and signed with this server's own key, exactly like the first download, so a copy from anywhere else cannot replace the app. If a check fails (for example the server is locked), the app tries again an hour later.

### The phone is told as soon as an update is ready (Yado One VPN app 1.4 and later)

When you publish a new phone app on this server, Yado One does not wait for the daily check. A phone with **fingerprint approval** switched on is told through the cloud hub, and shows the notification **Yado One app update ready**. Tap it, sign in as usual, and **Update now** is offered at once. Android still asks you to confirm the install: nothing is installed by itself.

The phone's row on this page says which version the phone runs and whether an update is waiting. If the notice was missed, **Send the update notice again** sends it once more. Yado One tries again by itself every five minutes for up to a day, and stops as soon as the phone has answered.

A phone without fingerprint approval, or one that is not reaching the cloud hub, is not told: it finds the update at its own daily check, as before.

!!! note "The first update to 1.4"
    An app older than 1.4 cannot receive the notice, so it needs **one** normal update through its daily check. That update brings 1.4. From then on new versions are announced by themselves.

!!! note "Apps installed before updates existed"
    An app installed before this feature has no update check, so it needs **one more reinstall**: make a new QR code and install over the app. After that, new versions arrive through the update message and the app does not have to be downloaded again.

## The switch at the top

**Phone access** is on or off. Changing it needs your admin password.

* **Off** (the default): nothing can reach Yado One over Tailscale, no QR code can be made and every pass is cancelled. Phones you paired stay paired.
* **On**: paired phones can sign in with the app. Switching on again after being off makes the phones sign in again, which the app does by itself.

## 1. Tailscale on this server

Yado One needs Tailscale on the server, signed in to the same account as your phone. This card shows where you are:

* **Not installed.** The Yado One installer adds it: in the Yado One folder on the server run `sudo ./deploy/install.sh --lan`. The page shows the two commands for doing it by hand as well.
* **Needs one command.** Yado One runs without special rights, so Tailscale must be told once that Yado One may control it. The installer does this too. Running it again fixes it, or run the command shown (`sudo tailscale set --operator=vmos`). The page notices on its own.
* **Not signed in.** Press **Sign in to Tailscale**, approve with your admin password, then press **Open Tailscale sign-in**. That page belongs to Tailscale, and it offers **Google, Apple, Microsoft and GitHub**. Sign in with the same account you use on your phone. Yado One never sees your password. The page changes to **Connected** by itself.
* **Sign in with an auth key instead.** For when the sign-in page is awkward: make an auth key in your Tailscale account (Settings, Keys) and paste it. Yado One uses it once and does not keep it.
* **Connected.** Shows your account, your network and this server's Tailscale address. **Sign out of Tailscale** closes the way in until you sign in again.

## 2. Add a phone

1. Switch **Phone access** on, and make sure the Tailscale card says **Connected**.
2. On the phone, install **Tailscale** from the Play Store, sign in with the same Google or Apple account as the server, and check it says it is connected.
3. Give the phone a name and leave the address on the **Tailscale** one. The QR code is the download link of the app on that address, so it works wherever the phone has Tailscale on, at home or on 5G. A home-network address in the list works only on your home Wi-Fi.
4. Press **Make a QR code** and approve with your admin password. The code is shown once and works for 15 minutes, for one phone. Under the picture the page lists the Tailscale devices that can open it right now. Your phone must be in that list. If it says *No Android phone is on your Tailscale network yet*, the phone is not connected to Tailscale, or it is signed in with another account.
5. Scan the QR code with the phone's camera and open the link. The phone downloads the Yado One app. The browser warns about the certificate, because Yado One makes its own. Continue, and keep the file if it asks.
6. If the phone has no fingerprint or PIN yet, set one now in Android Settings, under Security. Open the downloaded file. Android asks to allow installing from the browser once. If Play Protect asks, choose **More details**, then **Install anyway**. Google has not seen this app, because Yado One signs it for you.
7. Open **Yado One** on the phone. It pairs itself with the server and the phone appears on this page within seconds.

From then on the phone reaches Yado One over Tailscale, on Wi-Fi or on 5G.

!!! tip "Set up by the installer"
    The app only talks to Yado One over HTTPS, and Yado One has to listen on the Tailscale address too. Installing Yado One with `sudo ./deploy/install.sh --lan` does all of that for you: the certificate, the listening address, Tailscale itself and its permission for Yado One. If the page says one of them is missing, run that same command again in the Yado One folder (it keeps your vault and settings), then unlock Yado One.

### Using a public address instead (the Yado One app, no Tailscale)

If this server is also on the internet under a name of its own, for example through a Cloudflare tunnel at `yado.one`, type that name in the **Public address (optional)** card and press **Save**. The address list in the QR code card then starts with it, and a QR code made with it:

- has no port number in it, so `https://yado.one/app/i/...` is the whole link;
- needs nothing on the phone but the internet: no Tailscale, no home Wi-Fi, and no certificate warning in the browser, because Cloudflare shows its normal public certificate;
- makes an app that accepts that normal certificate **for that one name only**. For every other address the app still accepts only this server's own certificate, so a look-alike name or a different port is refused.

Phones that are already paired learn the name the next time they sign in over Tailscale or the home network, and the app update that comes with this feature is offered to them as usual.

!!! warning "The trade-off"
    On the public name, Cloudflare passes the connection along and can see what is in it. The phone still proves itself with the key in its secure chip and the fingerprint lock still applies, but the one-time code and the sign-in pass travel through Cloudflare. Tailscale and the home network stay the private way in. The Yado One VPN app uses the public name only if you choose it for a VPN QR code (see below), and only to pair; after that it reaches Yado One through its own tunnel.

## 3. Paired phones

Each phone shows its Tailscale address, whether it is on Tailscale now, when it was last seen and the exact firewall rule it has. If Yado One could not tell which Tailscale device is the phone, the phone says **Looking for it on Tailscale**: open the Tailscale app on the phone, or pick the right device from the list and press **This is the phone**. Yado One only accepts devices that belong to the same Tailscale account as the server.

**Remove** takes the phone's firewall rule away and cancels its app at once. To use that phone again, scan a new QR code. Remove a lost phone straight away.

## The Yado One VPN app

The second app does not use Tailscale at all. It builds its own encrypted WireGuard tunnel to Yado One, and your cloud machine in between only passes the scrambled packets along. The cloud machine holds no key for the tunnel, so it cannot read the traffic or get into Yado One. The details are on the [Cloud hub](topic:net-cloud-hub) page.

**What you need first:** the Cloud hub set up and showing **Connected** on the VPN tab. Until it is, the card says so and **Make a VPN QR code** stays switched off.

![The Yado One VPN card](shot:80-app-vpn-card)

1. Switch **Phone access** on. (The Tailscale card does not need to be connected.)
2. In the card **2b Add a phone (Yado One VPN app, no Tailscale)**, give the phone a name. The address is the server's **home address** by default: the phone has to be on your home Wi-Fi **only for this first step**, because that is where it downloads the app and pairs. After that it needs no home network.
3. Press **Make a VPN QR code** and approve with your admin password. The code is shown once, works for 15 minutes and for one phone.

!!! note "Pairing away from home (Yado One VPN app 1.7 and later)"
    If you have set a [public address](topic:phone-app) (for example `yado.one`), it is offered in the address list of the VPN card as **public address, pairs from anywhere**. A code made for it downloads from `https://yado.one/...` with no certificate warning, and the app pairs through that name, so the phone can be on any connection, with no Tailscale and no home Wi-Fi. The app trusts Cloudflare's normal certificate for that one name **only while it pairs**; once paired, it never talks to the public name again and reaches Yado One through its own tunnel only. A code made for a home address works as before and never carries the public name.

    The trade-off: during pairing Cloudflare can see the one-time code, the phone's public key and the tunnel's pre-shared key. It cannot join the tunnel without the phone's private key, which never leaves the phone, but it could in theory use the one-time code first. After pairing, check that the phone listed in **3 Paired phones** is yours.

![The VPN QR code, shown once](shot:81-app-vpn-qr)

4. On the phone, scan the code with the camera and open the link. The browser warns about the certificate, because Yado One makes its own: continue, and keep the file if it asks.
5. Open the downloaded file and allow the install. If Play Protect asks, choose **More details**, then **Install anyway**.
6. Open **Yado One VPN**. It pairs itself, then tap **Connect** and allow Android's one-time VPN question. The phone appears in **3 Paired phones** within seconds, marked **Yado One VPN app**.

![A paired VPN phone](shot:82-app-vpn-paired)

The phone gets its own tunnel address (for example 10.78.0.2), its own key and its own secret shared only with this server. From then on it reaches Yado One on Wi-Fi, on 5G and anywhere else, with nothing opened at home.

**Its firewall rule.** Yado One keeps a second, separate firewall table for the tunnel, closed by default. A paired phone's tunnel address may open a connection to the Yado One web port and to **nothing else**. Nothing is passed on from the tunnel to the server's machines or to your home network, no other program on the server may use a tunnel address, and the only thing Yado One sends into the tunnel by itself is one empty packet that wakes up a quiet connection. The **The VPN app's tunnel** section of the firewall card at the bottom of the page shows it, and says **Tunnel up** once it is running. **Remove** on a VPN phone cancels its pairing, takes its firewall rule and its key away from Yado One, and asks the hub to close its lane.

!!! note "While Yado One is locked or the hub is down"
    While Yado One is locked, no phone gets in: unlock Yado One at the computer first. If the Cloud hub is down, no VPN phone can connect, and a new QR code cannot be made. The Tailscale app is unaffected.

## Fingerprint approval (Yado One VPN app)

Instead of typing a password at the computer, you can let your phone approve it. Yado One sends a prompt to the **Yado One VPN** app, the phone shows a notification the way a bank app does when a purchase needs approval, and you answer with your fingerprint. You do not have to open the phone and sign in to see it: the prompt arrives on the lock screen. It works for four things:

* **Unlocking the vault** after a restart, instead of the volume password.
* **Opening an admin window** (15 minutes, 30 minutes, 1 hour or 24 hours), instead of the admin password.
* **Keeping the console unlocked** for the same lengths.
* **Opening the Developers page** (app version 1.3 and later), instead of the admin password. The button appears on that page once the app has updated and been opened; until then the password box is all you see.

The passwords still work everywhere. If the prompt does not arrive, type the password as before.

![Asking the phone to unlock the vault](shot:84-phone-unlock-code)

**Switch it on, once per phone**

1. On this page, in **3 Paired phones**, find the phone (it must be a **Yado One VPN app** phone, and the Cloud hub must show **Connected**). Press **Switch on fingerprint approval** and type the **admin password**.
2. Within **five minutes**, open the **Yado One VPN** app on that phone and tap **Turn on** in the bar at the bottom (the app also offers it by itself). The phone asks to show notifications, then for your fingerprint or screen lock, and makes its two secrets.
3. The row now says **Fingerprint approval: On**. The app asks once whether it may run without battery limits: say **Allow**, so that Android does not put it to sleep and a prompt arrives at once.

An app installed before this feature needs the daily update first (the app offers it), and the cloud machine must run hub version 1.1: see [Cloud hub](topic:net-cloud-hub), *Keeping the hub up to date*.

**What an approval looks like**

1. On the computer, press **Unlock with my phone** on the sign-in page, **Approve on my phone** in the key button's *Admin and lock windows* box, or **Approve on my phone** on the Developers page. Yado One shows a two-digit number.

![Asking the phone to open an admin window](shot:86-phone-admin-code)

2. The phone shows a notification from Yado One. Tap it (on a locked phone it can open by itself). It shows three numbers: tap **the one Yado One is showing**. This is so that a prompt you did not start cannot be approved by reflex.
3. The phone asks for your fingerprint (or the PIN, pattern or password you use to unlock the phone, where it does not offer the fingerprint there). Yado One opens a few seconds later.

A wrong number, **No, this was not me** or a request nobody answers within two minutes approves nothing. Each ask is logged in the activity log (*unlock via phone*), and so is each refusal.

**What stays safe**

* Request and answer travel **encrypted in both directions**, from Yado One to the app and back, through your cloud machine. It only carries them: it cannot read, change or invent either. Each request is sealed to this one phone's key and each answer to Yado One's, so no other phone, and nobody on the way, can answer.
* The vault is opened with a **secret made on the phone** and kept behind the phone's screen lock inside Android. Yado One keeps only a wrapped copy of the vault's key and never the secret. The volume secret opens the vault; the admin secret opens admin windows. The one for the vault cannot open an admin window and the other way round.
* **Remove** on the phone's row, **Switch off**, or *Turn off* in the app take it away on both sides. Changing a password does not cut a phone off: switch the phone off or remove it. If the phone's screen lock is removed, Android erases the secret and the phone has to be switched on again.
* Yado One needs to be running for any of this to work; it is, even while the vault is locked.

**Is it listening?** The bar at the bottom of the app says **Fingerprint approval is on · listening** while the cloud hub answers the phone, and **not reaching the cloud hub** when it does not (this also shows on the app's status screen while Yado One is locked). On this page the phone's row says **On, hub not answering** with the reason. The usual reason is a cloud hub that has not been updated to version 1.1 yet: log in to the cloud machine and run the hub update command from [Cloud hub](topic:net-cloud-hub). The sign-in page says the same when a request was sent and the hub never confirmed it.

!!! note "What to expect"
    A phone that has been asleep for a long time can hear the prompt late, because Android limits what apps do in the background. Allowing the app to run without battery limits makes this rare. The prompt waits at the cloud machine for two and a half minutes, and Yado One asks for the password instead when you press **Cancel**. The notification and fingerprint steps depend on your phone's Android version and maker, so try it once with the phone in your hand before you rely on it.

## The firewall rule (the Tailscale app)

Yado One keeps one small firewall table for this. On the Tailscale connection, a connection to the Yado One web port is accepted only from the addresses of paired phones, in both directions. While a QR code is waiting, your own Android phones on Tailscale that are not paired yet may also reach that port, so that they can download the app and pair. The page lists them under the QR code and in the firewall card, and the window closes as soon as the code is used, cancelled or has run out. IPv6 on that port is closed. Everything else Tailscale carries (for example SSH) is left as it is. With the switch off, or with no phone paired, the port is closed to everything on Tailscale.

!!! warning "Your other devices are shut out on purpose"
    A computer on the same Tailscale network cannot open Yado One through Tailscale. Use the server's home address for it. This is what keeps a stolen Tailscale login on another device from being enough.

!!! note "While Yado One is locked"
    No phone gets in. Unlock Yado One at the computer first.

## If it does not work

Open the Yado One app and choose **Diagnostics**. It lists the steps in plain words (Tailscale app, Tailscale connection, Yado One) and says which one failed. **Copy diagnostics** puts it on the clipboard without any password or key in it.

| You see | What to do |
|---|---|
| The link from the QR code does not open on the phone | Check that Tailscale is switched on in the phone and signed in with the same account as the server. The list under the QR code must show the phone. Then make sure the address you chose is the Tailscale one, and that the QR code has not run out (15 minutes). |
| *Install the Tailscale app* | Install it from the Play Store, sign in, then press **Try again**. |
| *Tailscale is off* | Open the Tailscale app and switch it on. |
| *This phone has no fingerprint or screen lock* | Set one in Android Settings, under Security, then open the Yado One app again. The same QR code still works. |
| *Android erased this phone's key* | The screen lock was removed or reset. Tap **Forget this pairing**, remove the phone here and scan a new QR code. |
| *Yado One is locked. Tap Try again* | The confirmation was cancelled. Tap **Try again** and confirm with your fingerprint or screen lock. |
| *This is not your Yado One server* | The server's certificate changed. Remove the phone here and scan a new QR code. |
| *This QR code has already been used or has run out* | Make a new one. Each works once. |
| *This address is not the one paired with this phone* | The phone's Tailscale address changed. Remove it here and pair again. |
| *Yado One is locked* | Unlock Yado One at the computer. |
| The VPN card says the hub is not ready | Set up and trust the hub on the VPN tab first, until it says **Connected**: see [Cloud hub](topic:net-cloud-hub). |
| The Yado One VPN app says **Connect** worked but nothing opens | Check the **Cloud hub** card for a passing test, and that UDP 51800 to 51899 is open in your cloud console. Then check the VPN card's firewall section says **Tunnel up**. |
| Tailscale stopped working when the VPN app connected | Android allows one VPN at a time. Disconnect the one you are not using. |
| *An update is available* keeps coming back | **Update now** needs Android's one-time permission to install updates for the app, and your confirmation at the end. Choosing **Later** asks again in 24 hours. |
