# The Yado One VPN phone app ("Connect to Yado One VPN")

A second phone app, next to the Tailscale one. It opens the VMOS admin console through its own WireGuard tunnel to VMOS, with a relay in the cloud
(the [Cloud hub](CLOUD-HUB.md), on an Oracle Cloud instance) in the middle. No Tailscale on the phone, no account at anybody.
The Tailscale app stays as it is. **Android allows one VPN at a time**, so while this app's VPN is on the Tailscale app's VPN is off, and the other way round.

## What the app is

| | |
|---|---|
| Package | `org.vmos.vpn`, Android 13 or newer (API 33), no outside libraries, nothing from Google Play services |
| Code | `android/vpn/` (screen, VPN service, key store, pairing check) on `android/wg/` (the WireGuard engine, plain Java) and the pairing/sign-in code of the other app (`android/src`: Client, Http, KeystoreSig, Diag) |
| Build | `android/vpn/build.sh` → `vmos/phoneapp/vmos-vpn-template.apk`. Same tools as `android/build.sh`. VMOS stamps pairing information into a copy and signs it for each QR code |
| Permissions | `INTERNET`, `ACCESS_NETWORK_STATE`, `REQUEST_INSTALL_PACKAGES` (only for the update check below), the VPN service (`BIND_VPN_SERVICE`, which only Android itself may bind), and for fingerprint approval (below): `POST_NOTIFICATIONS`, `FOREGROUND_SERVICE`, `RECEIVE_BOOT_COMPLETED`, `USE_FULL_SCREEN_INTENT`, `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`. `tests/test_vpnapp.py` lists each with its one purpose |

## The tunnel

```
phone app ── WireGuard (UDP) ──► hub (relay, Oracle instance) ──► VMOS ◄── WireGuard end
```

* WireGuard is spoken **between the phone and VMOS**. The hub only passes the encrypted packets and cannot read or change them (see CLOUD-HUB.md for what it checks and why).
* The engine is `android/wg/org/vmos/wg/Wg.java`: Noise IKpsk2 (X25519, ChaCha20-Poly1305, BLAKE2s), as initiator and as responder, with a pre-shared key per phone,
  cookie replies, the replay window and the timers from the WireGuard paper, timestamps that only ever grow (also if the phone's clock is set back), and a check on the source
  address of everything that comes out of the tunnel.
* X25519 and ChaCha20-Poly1305 come from Android's own cryptography provider (that is why Android 13 is the minimum); BLAKE2s, HMAC and the key derivation are written out in
  `Blake2s.java`/`Crypto.java` and checked against Python's `hashlib`/`hmac` and the published test vectors. There is no fallback X25519: a phone that cannot do it says so.
* Only **this app's** traffic uses the VPN (`addAllowedApplication`), and the only route is the single address of VMOS inside the tunnel. Every other app is untouched.
* The tunnel exists only while the app is on the screen, and for two minutes after. With fingerprint approval **off** there is no notification and nothing left running. With it on, one quiet standing notification shows (the listener below); it does not keep the tunnel up.
* A change of network (Wi-Fi to mobile data) opens a new socket and shakes hands again at once.

## Keys

* The tunnel's private key is made **on the phone** and never leaves it. It is kept encrypted with an AES key inside the Android keystore (not extractable). With the fingerprint
  lock on (the default) that key is also locked behind the screen lock: the tunnel can't be started without confirming with fingerprint or PIN first.
* The pre-shared key VMOS made for this phone is kept the same way.
* The pairing (one-time code from the QR code, the key in the keystore that signs each sign-in, certificate pinned by fingerprint) is the same as in the Tailscale app.

## Pairing and sign-in: the contract with the server

Pairing needs a normal way to VMOS **once** (home Wi-Fi, or Tailscale if it is on): the addresses written into the app by VMOS are tried. After that the phone only uses the tunnel.

`POST /app/api/enroll`, the same body as the other app plus:

```json
{ "wg_pub": "<base64, 32 bytes: the tunnel public key made on the phone>", "app": "vpn" }
```

The answer is the same as for the other app plus a `vpn` object (checked by `VpnPairing.java` before anything is kept; see the table there):

```json
"vpn": {
  "vmos_pub": "<base64, 32 bytes>",     "psk": "<base64, 32 bytes>",
  "address": "10.78.0.2",               "vmos_address": "10.78.0.1",
  "portal_port": 8443,
  "hub": { "host": "203.0.113.5", "port": 51800 },
  "keepalive": 25
}
```

Sign-in (`/app/api/challenge`, `/app/api/session`) is unchanged and goes **through the tunnel** to `https://<vmos_address>:<portal_port>`. A session answer may carry a `vpn.hub`
to say the relay has moved; nothing else in `vpn` is ever changed after pairing.

## The VMOS side

| Part | Where |
|---|---|
| Second QR code ("2b Add a phone (Yado One VPN app, no Tailscale)"), pairing, per-phone IP/PSK/lane | `vmos/phoneapp/service.py` (`new_invite(app="vpn")`, `_enroll_vpn`, `_vpn_answer`), `vmos/phoneapi.py` |
| Hub lanes | `vmos/hub.py` `set_lanes`; the lane list is replaced as a whole, and a pairing is refused (503 `hub-down`, nothing kept) if the hub cannot take it |
| The tunnel interface and its firewall table | `vmos/fw/phonevpn.py` (rules, checks), `vmos/fw/apply.py` (`phonevpn`, `_hub_up`: `ip link add type wireguard`, `wg syncconf`), state from `vmos/fw/store.py` |
| Sign-in rules for tunnel addresses | `vmos/api.py` `tailnet_refusal`, `vmos/phoneapp/service.py` `gate`, `session` |
| The Phone app page | `vmos/static/js/views/app.js` |

* **One WireGuard interface**, `vmoshub0` (10.78.0.1/24, MTU 1380, listen port 51890), with **one VMOS key** for all phones and **one peer per phone** (its public key, its own pre-shared key, `AllowedIPs` its single address, `Endpoint` the hub's port for that phone, keepalive 25 s). The `Endpoint` host is resolved when the rules are applied.
* **The firewall table `vmos_phonevpn`** is closed by default on `vmoshub0`: in, only paired phones' addresses may open TCP to the VMOS web port (new, then established/related); nothing is forwarded in or out; out, only established/related and the knock (UDP 9 to a paired phone's address). Anything claiming a tunnel address from another interface is dropped. Removed phones leave the table and the interface on the next apply; with no VPN phones the table and interface are removed.
* A phone **signs in only from its own tunnel address**, with the same challenge and signature as the Tailscale app. The sign-in doors are the only paths open to a tunnel address while VMOS is locked.
* The **knock**: a quiet WireGuard tunnel sends nothing, so the hub would never learn VMOS's address. VMOS sends one empty UDP datagram (from 10.78.0.1) to port 9 of each phone not heard from in two minutes, every 20 seconds at most.

## Fingerprint approval (this app only)

Unlock the vault, open an admin window, keep the console unlocked or open the Developers page by answering a prompt on the phone instead of typing the volume or admin password. The passwords always still work. The Tailscale app does not have this, and needs the cloud hub (the prompt travels through its mailbox, [CLOUD-HUB.md](CLOUD-HUB.md)).

```
browser ── VMOS (works while the vault is sealed) ──sealed──► hub mailbox ──sealed──► phone listener ─► prompt ─► number ─► screen lock ─► sealed answer ─► ... ─► VMOS
```

**Per-phone slots.** When approval is switched on for a phone, the phone makes two random secrets (`s_vol`, `s_adm`, 32 bytes each) and a key pair for the channel. VMOS wraps the vault's master key under a key derived from `s_vol` and the admin key under one derived from `s_adm` and stores both **in the vault header under that phone's id** (`header.json["phone_slots"]`), then forgets the secrets. VMOS therefore cannot unlock anything by itself; only the answer from that phone, which carries the secret, opens a slot. The two secrets are separate: the volume one cannot open an admin window and the other way round. Removing the phone, or switching approval off, deletes its slots (`remove_phone_slot`). Changing the volume or admin password does **not** touch them, because the vault's master key and admin key stay the same and only their password wrapping changes: a phone stays able to approve until it is switched off or removed, which is the way to cut one off (`vmos/vault.py`: `add_phone_slot`, `unlock_phone`, `check_phone_volume`, `admin_key_phone`).

**Switching on** (both halves are needed, within five minutes): the administrator types the admin password on the Phone app page (`POST /api/app/device/{id}/approvals/arm`, strict), then the app, signed in over its pinned session, sends `POST /app/api/approvals/enable {chan_pub, s_vol, s_adm}` and gets VMOS's channel public key back (`state` and `disable` are the other two calls). The phone's secrets are made after the screen lock was confirmed and are kept sealed by an Android keystore key that requires the screen lock again for each use (30 seconds); the channel's private key is sealed by a key that does not, so the listener can read a request in the background to show the prompt.

**A request.** The browser starts it (`POST /api/approve/unlock`, `/api/approve/window`) and polls with a separate token. VMOS shows a two-digit **number** and sends, sealed to the phone's channel key, `{purpose: unlock|admin|lock|dev, code, three choices that include the code, minutes, the browser's address and host, ttl 120}`. The phone checks everything it was sent (purpose, number of choices, lengths, allowed minutes), shows the prompt, lets the person pick the number, asks for the screen lock, and only then opens the secret and sends the sealed answer `{ok, s}`. A wrong number, "No" or a timeout sends or gives nothing. At most one request per four seconds and twelve per ten minutes; every one is in the activity log (`vault.unlock via=phone`, `admin.ok ... via=phone`, `phone.approvals-on/off`).

**The Developers page (app 1.3).** The `dev` request is the same sealed exchange with the admin secret, used to open the page's 20-minute gate (`POST /api/approve/dev`, polled at `GET /api/approve/dev/{token}`; the token is only good for the console cookie that asked, and the result is logged as `admin.ok action=dev.enter via=phone`). It is sent only to a phone whose app has said it understands it: the app lists what it can answer (`{"caps":["dev"]}`) in its `state` call and VMOS keeps that with the phone's settings (`Approvals.set_caps`, `phones_for`), because an older app would drop an unknown request without answering. Until then the Developers page shows only the password box (`/api/dev/gate` says `phone: false`). Strict actions inside the page, such as switching the terminal on, still ask for the admin password.

**Update notices (app 1.4).** When the server holds a newer phone app than the one a phone runs, VMOS tells that phone, so it does not have to wait for its own once-a-day check. The notice is the same sealed message through the hub mailbox, with the plaintext `{"p":"update","v":<version code>,"name":"<version name>","ttl":150,"t":<time>}`: no address and nothing to follow. The app answers with a sealed `{"ok":true,"ver":<installed code>}`, shows the notification **VMOS app update ready** and, when it is tapped, opens and runs the normal update check, which ends in Android's own install confirmation (Android never lets an app install itself). Only phones that listen (fingerprint approval on, hub answering) and whose app lists `"upd"` in its `caps` are told. The app also puts its `ver` and `ver_name` in its `state` call, and the daily update check records the version it has, so the Phone app page can show which version each phone runs. VMOS repeats an unanswered notice every five minutes for up to 24 hours (`Approvals._update_tick`), stops once the app has answered for that version (`upd_acked`), and the phone's row has a **Send the update notice again** button (`POST /api/app/device/{id}/update-notice`, session only: it sends nothing but this notice). An app older than 1.4 cannot be told, so it still gets the update through its own daily check; the Tailscale app is not part of this.

**The sealed messages** (`vmos/sealed.py` and `android/vpn/.../Seal.java`, the same bytes in both): `"A1" | kind | request id | sender's one-time public key | nonce | ciphertext+tag`, the first 51 bytes authenticated. Request key = HKDF(X25519(one-time, phone's channel key) ‖ X25519(VMOS's channel key, phone's channel key), salt = the three public keys); the answer key is derived the same way from the phone's one-time key and the request's, so an answer can only belong to its request, and a message copied between phones or between requests does not open. Anything unreadable is dropped by both sides.

**On the phone** (`android/vpn/src/org/vmos/admin/`): `ApprovalService` (a foreground service that keeps a `Mailbox` pointed at the hub, restarted by `BootReceiver` after a restart or an update), `ApprovalActivity` (the prompt, over the lock screen), `ApprovalStore` and `KeyBox` (keys), `Approver`, `Seal` and `Mailbox` (plain Java, tested on a desktop JDK against the Python side), `Notes` (notification channels, reached by reflection because the build tools only have the Android 6 class library), and the bar at the bottom of `VpnActivity` (Turn on / Turn off). The app targets Android 13 (API 33) because the build tools here cannot write the Android 14 foreground-service types.

**Is it listening?** The phone's bar shows *listening* while the hub has answered its hello in the last 90 seconds (`Mailbox.reachable()`), otherwise *not reaching the cloud hub*. VMOS does the same from its side (`Approvals.mailbox_note`, shown on the Phone app page as *On, hub not answering*, and `hub_hint` on the sign-in page when a request was never confirmed). A hub older than 1.1 drops the mailbox datagrams without a word while still carrying the tunnel, so for this feature a working tunnel says nothing about the mailbox. Switching on is refused while the hub's version is unknown or older than 1.1 (`Approvals.hub_ready`).

**Honest limits.** A phone that has been in deep sleep can hear a request late (Android limits background network use; the battery-optimization exemption the app asks for makes it rare; the person can always press Cancel and type the password). The request waits 150 seconds at the hub and 120 seconds for an answer. Whether the fingerprint sensor itself or the PIN is offered is Android's decision on that phone (the app asks for the screen-lock confirmation Android provides). Google's push service is **not** used, so nothing about the request is visible to Google; it could be added later as a faster wake-up that carries no content.

## The daily update check (both phone apps)

So that an app need not be downloaded again for each release, both apps check **once a day**, after the first successful sign-in. If a newer build exists the phone shows **An update is available** with **Update now** and **Later** (asks again in 24 hours; a failed check retries in one hour).

* The check is `POST /app/api/update {app, code}` with the session cookie. It is not an open path: the service demands the signed-in cookie from every network.
* The server builds that phone's own app (its pairing information, its install id, this server's fingerprint) and signs it with this server's signer, keeps it for 15 minutes, and offers it at `GET /app/api/update/apk/<code>`. Nothing is built for a phone that is not paired.
* The phone checks the size (24 MB at most) and the SHA-256 from the offer, that the package name is the app's own, that the version is higher than the installed one and (where Android lets it) the signature, then gives the file to Android's `PackageInstaller`, which asks you to confirm and refuses a file signed by anyone else. The one-time "Install unknown apps" permission for the app is needed.
* The version information comes from `assets/vmos-app.json` (written by the build scripts from the manifest and `release-notes.txt`). The Tailscale app is now 1.4 (code 5) and this app 1.4 (code 5).
* An app installed **before** this feature has no check and needs one more manual reinstall.

## What was tested, and what was not

* The WireGuard engine: known answers made by Python (`tests/test_wg_java.py`), and the engine against the **reference implementation, wireguard-go**, over real UDP on loopback
  (`tests/test_wg_interop.py`, program in `tools/wgpeer`): handshake as initiator and responder, with and without the pre-shared key, packets of every size, replay and junk,
  rekeying, cookie replies, a change of network, a clock set back, keepalives, and the `Tunnel` class that joins the engine to the phone's interface.
* The template APK: contents, manifest, build repeatable from the sources, signable (`tests/test_vpnapp.py`).
* The VMOS side (`tests/test_phonevpn.py`): pairing, wrong app, hub failure leaving nothing behind, per-phone address/PSK/lane, secrets not in the page, sign-in rules for tunnel addresses, removal, the firewall text checked with the real `nft -c`, the apply steps with a recording stand-in for the commands, the knock, and the update offer. The Phone app page in a real browser at desktop and phone width (`tests/test_phoneapp_ui.py`).
* The update check: the real Java code (`UpdateInfo`, `Http`, `Client`) against a real HTTPS VMOS server, including the size limit, wrong SHA-256, a wrong cookie and policy checks (`tests/test_phoneapp_java.py`).
* Fingerprint approval: the sealed messages and the vault slots (`tests/test_approvals_core.py`), the whole flow through the **real hub relay** with pretend phones, including expiry, a wrong number, a refusal, the admin secret not opening the vault and the reverse (`tests/test_approvals_flow.py`), the buttons and prompts in a real browser at desktop and phone width (`tests/test_approvals_ui.py`, `tests/test_phoneapp_ui.py`), and the phone's Java code (`Seal`, `Mailbox`, `Approver`) on a desktop JDK against the Python side and the real hub (`tests/test_approvals_java.py`).
* **Not** tested: the screens, the VPN service, the Android keystore and the install-an-update flow (`PackageInstaller`, the "Install unknown apps" prompt) on a real phone, and for fingerprint approval the notification, the lock-screen prompt, the screen-lock confirmation, the foreground service and Doze behaviour on a real Android (the code compiles against the Android 6 library and was read through, nothing more); a real phone on a real network; the Linux kernel WireGuard that VMOS itself uses
  (same protocol, other code: the rules were only checked with `nft -c`, and `wg syncconf` was run against a stand-in); the whole path phone → hub → VMOS with real parts. Try it on a phone and report what you see in the app's **Diagnostics** screen.
