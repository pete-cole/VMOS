# The VMOS VPN phone app ("Connect to VMOS VPN")

A second phone app, next to the Tailscale one. It opens the VMOS admin console through its own WireGuard tunnel to VMOS, with a relay in the cloud
(the [Cloud hub](CLOUD-HUB.md), on an Oracle Cloud instance) in the middle. No Tailscale on the phone, no account at anybody.
The Tailscale app stays as it is. **Android allows one VPN at a time**, so while this app's VPN is on the Tailscale app's VPN is off, and the other way round.

## What the app is

| | |
|---|---|
| Package | `org.vmos.vpn`, Android 13 or newer (API 33), no outside libraries, nothing from Google Play services |
| Code | `android/vpn/` (screen, VPN service, key store, pairing check) on `android/wg/` (the WireGuard engine, plain Java) and the pairing/sign-in code of the other app (`android/src`: Client, Http, KeystoreSig, Diag) |
| Build | `android/vpn/build.sh` → `vmos/phoneapp/vmos-vpn-template.apk`. Same tools as `android/build.sh`. VMOS stamps pairing information into a copy and signs it for each QR code |
| Permissions | `INTERNET`, `ACCESS_NETWORK_STATE`, `REQUEST_INSTALL_PACKAGES` (only for the update check below), and the VPN service (`BIND_VPN_SERVICE`, which only Android itself may bind) |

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
* The tunnel exists only while the app is on the screen, and for two minutes after. No notification, nothing left running.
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
| Second QR code ("2b Add a phone (VMOS VPN app, no Tailscale)"), pairing, per-phone IP/PSK/lane | `vmos/phoneapp/service.py` (`new_invite(app="vpn")`, `_enroll_vpn`, `_vpn_answer`), `vmos/phoneapi.py` |
| Hub lanes | `vmos/hub.py` `set_lanes`; the lane list is replaced as a whole, and a pairing is refused (503 `hub-down`, nothing kept) if the hub cannot take it |
| The tunnel interface and its firewall table | `vmos/fw/phonevpn.py` (rules, checks), `vmos/fw/apply.py` (`phonevpn`, `_hub_up`: `ip link add type wireguard`, `wg syncconf`), state from `vmos/fw/store.py` |
| Sign-in rules for tunnel addresses | `vmos/api.py` `tailnet_refusal`, `vmos/phoneapp/service.py` `gate`, `session` |
| The Phone app page | `vmos/static/js/views/app.js` |

* **One WireGuard interface**, `vmoshub0` (10.78.0.1/24, MTU 1380, listen port 51890), with **one VMOS key** for all phones and **one peer per phone** (its public key, its own pre-shared key, `AllowedIPs` its single address, `Endpoint` the hub's port for that phone, keepalive 25 s). The `Endpoint` host is resolved when the rules are applied.
* **The firewall table `vmos_phonevpn`** is closed by default on `vmoshub0`: in, only paired phones' addresses may open TCP to the VMOS web port (new, then established/related); nothing is forwarded in or out; out, only established/related and the knock (UDP 9 to a paired phone's address). Anything claiming a tunnel address from another interface is dropped. Removed phones leave the table and the interface on the next apply; with no VPN phones the table and interface are removed.
* A phone **signs in only from its own tunnel address**, with the same challenge and signature as the Tailscale app. The sign-in doors are the only paths open to a tunnel address while VMOS is locked.
* The **knock**: a quiet WireGuard tunnel sends nothing, so the hub would never learn VMOS's address. VMOS sends one empty UDP datagram (from 10.78.0.1) to port 9 of each phone not heard from in two minutes, every 20 seconds at most.

## The daily update check (both phone apps)

So that an app need not be downloaded again for each release, both apps check **once a day**, after the first successful sign-in. If a newer build exists the phone shows **An update is available** with **Update now** and **Later** (asks again in 24 hours; a failed check retries in one hour).

* The check is `POST /app/api/update {app, code}` with the session cookie. It is not an open path: the service demands the signed-in cookie from every network.
* The server builds that phone's own app (its pairing information, its install id, this server's fingerprint) and signs it with this server's signer, keeps it for 15 minutes, and offers it at `GET /app/api/update/apk/<code>`. Nothing is built for a phone that is not paired.
* The phone checks the size (24 MB at most) and the SHA-256 from the offer, that the package name is the app's own, that the version is higher than the installed one and (where Android lets it) the signature, then gives the file to Android's `PackageInstaller`, which asks you to confirm and refuses a file signed by anyone else. The one-time "Install unknown apps" permission for the app is needed.
* The version information comes from `assets/vmos-app.json` (written by the build scripts from the manifest and `release-notes.txt`). The Tailscale app is now 1.4 (code 5) and this app 1.0 (code 1).
* An app installed **before** this feature has no check and needs one more manual reinstall.

## What was tested, and what was not

* The WireGuard engine: known answers made by Python (`tests/test_wg_java.py`), and the engine against the **reference implementation, wireguard-go**, over real UDP on loopback
  (`tests/test_wg_interop.py`, program in `tools/wgpeer`): handshake as initiator and responder, with and without the pre-shared key, packets of every size, replay and junk,
  rekeying, cookie replies, a change of network, a clock set back, keepalives, and the `Tunnel` class that joins the engine to the phone's interface.
* The template APK: contents, manifest, build repeatable from the sources, signable (`tests/test_vpnapp.py`).
* The VMOS side (`tests/test_phonevpn.py`): pairing, wrong app, hub failure leaving nothing behind, per-phone address/PSK/lane, secrets not in the page, sign-in rules for tunnel addresses, removal, the firewall text checked with the real `nft -c`, the apply steps with a recording stand-in for the commands, the knock, and the update offer. The Phone app page in a real browser at desktop and phone width (`tests/test_phoneapp_ui.py`).
* The update check: the real Java code (`UpdateInfo`, `Http`, `Client`) against a real HTTPS VMOS server, including the size limit, wrong SHA-256, a wrong cookie and policy checks (`tests/test_phoneapp_java.py`).
* **Not** tested: the screens, the VPN service, the Android keystore and the install-an-update flow (`PackageInstaller`, the "Install unknown apps" prompt) on a real phone; a real phone on a real network; the Linux kernel WireGuard that VMOS itself uses
  (same protocol, other code: the rules were only checked with `nft -c`, and `wg syncconf` was run against a stand-in); the whole path phone → hub → VMOS with real parts. Try it on a phone and report what you see in the app's **Diagnostics** screen.
