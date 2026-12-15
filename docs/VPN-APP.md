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
| Permissions | `INTERNET`, `ACCESS_NETWORK_STATE`, and the VPN service (`BIND_VPN_SERVICE`, which only Android itself may bind) |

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

## What was tested, and what was not

* The WireGuard engine: known answers made by Python (`tests/test_wg_java.py`), and the engine against the **reference implementation, wireguard-go**, over real UDP on loopback
  (`tests/test_wg_interop.py`, program in `tools/wgpeer`): handshake as initiator and responder, with and without the pre-shared key, packets of every size, replay and junk,
  rekeying, cookie replies, a change of network, a clock set back, keepalives, and the `Tunnel` class that joins the engine to the phone's interface.
* The template APK: contents, manifest, build repeatable from the sources, signable (`tests/test_vpnapp.py`).
* **Not** tested: the screens, the VPN service and the Android keystore on a real phone; a real phone on a real network; the Linux kernel WireGuard that VMOS itself uses
  (same protocol, other code). Try it on a phone and report what you see in the app's **Diagnostics** screen.
