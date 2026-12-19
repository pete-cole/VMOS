# VMOS cloud hub

A small relay that runs on a cloud machine (for example the free Ubuntu ARM instance in Oracle Cloud). It is the cloud half of the **Yado One VPN** phone app ([VPN-APP.md](VPN-APP.md)): the phone connects to the hub, VMOS connects to the hub, and the hub passes encrypted WireGuard packets between them. It is meant to replace Tailscale in time. The hub and its card on the VPN tab (step 1), the phone app (step 2) and the second QR code on the Phone app page with its per-phone firewall entry (step 3) now all exist. Tailscale and the VMOS app over Tailscale are untouched and stay available.

## Design in one paragraph

The hub is an **untrusted relay**. The WireGuard tunnel is end to end, phone to VMOS, and the hub never holds a key for it, so a hub that is hacked can stop the relay or see *that* packets flow (which phone address talks to which port, and when), and nothing more. VMOS makes every decision about who may connect. VMOS always reaches out to the hub; nothing is opened on your home network.

## Threat model

| If an attacker... | They get |
|---|---|
| takes over the hub machine completely | Denial of service (stop the relay) and metadata (phone addresses, packet times and sizes). No key, no traffic, no way into VMOS: the tunnel's keys exist only on the phone and in VMOS. |
| sends junk to the hub's UDP ports | Dropped. The relay passes only packets shaped like WireGuard's four message types, with the exact sizes; handshake packets must also carry a valid *mac1* for the right receiver, which a stranger who does not know the public keys cannot make. Each lane has a rate limit and so does the whole relay. |
| speaks for VMOS to a phone's lane | Refused. The hub accepts VMOS's side of a lane only from the IPv4 address VMOS last logged in from over SSH (heartbeat younger than 15 minutes). |
| speaks for a phone | Only a valid handshake for that phone's public key moves the phone's address, at most once every two seconds; the WireGuard handshake itself still has to succeed on VMOS, which an outsider cannot do. |
| steals VMOS's SSH key for the hub | The key can run exactly one command on the hub, which sets public keys and ports and reads status. It cannot run a shell, forward ports or read files (forced command, `restrict`, no TTY, no forwarding). |
| answers at the hub's address pretending to be the hub | VMOS pins the hub's SSH identity: you compare the fingerprint by eye once; afterwards a different identity is refused before anything is sent. |
| reads, replays or alters the fingerprint-approval messages in the hub's mailbox (hub 1.1) | Nothing useful. Every message is sealed end to end between one phone and VMOS (see "The mailbox" below); the hub holds ciphertext for at most 150 seconds and cannot make or change one. It can drop messages (the person then types the password) and see when and how big they are. |
| is the hub and lies to VMOS | VMOS validates every answer (ports, lane names, sizes). A lying hub can make the test fail; it cannot make VMOS do anything. |

What the design does **not** hide: the cloud provider and the hub can see that your phone talks to a hub at some address. It does not protect a phone that is itself compromised.

## Setting it up (Oracle Cloud)

1. **Instance.** In the Oracle Cloud console create an Ubuntu 22.04 or newer instance (Always Free Ampere A1 is fine). Note its public IPv4 address.
2. **Network rules.** In the instance's VCN **Security List** add ingress rules: TCP 22 (SSH) and **UDP 51800-51899** (two ports per phone; 50 phones), source `0.0.0.0/0`. Oracle's image firewall also blocks by default: the installer opens the same ports there.
3. **VMOS.** On the **VPN** tab open the **Cloud hub** card and press **Show the install command**. Copy it, log in to the cloud machine and paste it. The command is `git clone https://github.com/pete-cole/VMOS && cd VMOS && sudo ./hub/install.sh --vmos-key "<key>"`; it needs the hub program to be on GitHub's `main`, so it works once this update has been published.
4. Back in VMOS type the hub's IPv4 address and press **Find the hub**. Compare the shown identity with the fingerprint the installer printed, tick the box and press **Trust this hub**.
5. VMOS tests the hub both ways with throwaway keys. Fix what the test says (almost always the Security List rule), press **Test the hub now**.

**Logging in yourself.** The Cloud hub card has a collapsed panel, *Log in to the cloud machine (SSH)*, that builds `ssh [-p PORT] [-i "KEY FILE"] USER@HOST` from the hub's address and port, a login name (default `ubuntu`, never `vmoshub`) and the path to the owner's key file. The path (and name) is remembered only in that browser (`localStorage`, key `vmos.hubssh`); the key never reaches VMOS. Names with control characters or quotes are refused. There is a Copy button, an `ssh://` link (works where the OS has a handler, as on macOS), the hub's SSH fingerprint to compare on first connect, and the three commands worth knowing: update the hub program, `systemctl status vmos-hub-relay`, and the reboot-required check. There is deliberately no in-browser shell: VMOS's key to the hub only runs the forced command.

Installer options: `--ports LO-HI` (LO even; open the same ports in the console), `--no-auto-updates`, `--uninstall`. It is safe to run again.

## What the installer puts on the machine

* Users `vmoshub` (can run one command over SSH, nothing else) and `vmoshub-relay` (no login), neither with a password.
* `/usr/local/lib/vmos-hub/` root-owned program files; `/etc/vmos-hub/hub.conf`; state in `/var/lib/vmos-hub/` (the last VMOS address and the lanes: public keys and ports only).
* `vmos-hub-relay.service`: runs as `vmoshub-relay` with no capabilities, a read-only system, no private devices, no executable memory writes, only IPv4/Unix sockets, a system-call filter and memory/task limits.
* `/etc/ssh/sshd_config.d/50-vmos-hub.conf`: a `Match User vmoshub` block (public-key only, forced command, no TTY, no forwarding). The installer checks the main `sshd_config` includes that folder, runs `sshd -t` before and after, and puts things back if the test fails.
* A firewall rule for the UDP range (ufw if it is active, otherwise iptables placed before the first REJECT, saved with netfilter-persistent), and automatic security updates unless told not to.

## What was tested, and what was not

Tested here, by programs: the relay on real UDP sockets on loopback (packet rules, handshake `mac1` checks, rate limits, lane open/close, VMOS-address rules, restart behaviour); the control command; the installer against a made-up server tree, and its SSH settings against a **real `sshd`** (`sshd -t` and `sshd -T -C user=...`, including that the block applies to `vmoshub` only); the VMOS side (set-up steps, fingerprint pinning, self-test, hub going down and up, lying hub, strict admin checks); the Cloud hub card in a real browser at desktop and phone width.

**Not tested by the build tools** (which have none of them): a real Oracle Cloud instance or its network rules, a real systemd starting the relay, real ufw/iptables/netfilter-persistent, a real SSH login from VMOS to a cloud machine, a real WireGuard peer, or an Android device. The owner then installed the hub on a real Oracle instance and ran **Test the hub now** against it; that result is what to trust, and a problem report with that screen is the way to fix whatever is left.

**Not yet tried end to end:** a real phone through the hub to VMOS. The VMOS side of that (lanes per phone, the tunnel interface, the firewall table) is covered in [VPN-APP.md](VPN-APP.md).

## How phones use the hub

* VMOS gives every VPN phone a **lane**: a pair of UDP ports on the hub (the phone's, and VMOS's, which is the phone's plus one). VMOS sends the whole list of lanes (lane name and the phone's public key, nothing else) with the `set-lanes` command whenever a phone is paired or removed, and again every ten minutes. Ports stay the same for a phone once assigned.
* VMOS keeps **one** WireGuard interface, `vmoshub0`, with one peer per phone, each reaching the hub at its own port. A tunnel that has nothing to say sends no packets, so VMOS sends one empty datagram to each phone it has not heard from for two minutes (the "knock"); this makes the kernel start a handshake and lets the hub learn VMOS's address from a genuine packet.
* A phone is accepted only if a lane exists for it; removing a phone removes the lane.

## The mailbox (hub 1.1): fingerprint approval

The tunnel is only up while the VPN app is open, so a request from VMOS to a phone that is not in use cannot go through it. For that, hub 1.1 gives each lane a small **mailbox** on the same two UDP ports. The messages are not WireGuard: they are sealed messages (`vmos/sealed.py`: X25519 + HKDF-SHA256 + ChaCha20-Poly1305, one-time sender key, request and answer keys bound to both sides' public keys and the request id), described in [VPN-APP.md](VPN-APP.md), *Fingerprint approval*.

* A datagram is `"VMBX"`, a type (hello, cookie, message, ack, drop), a body and a 16-byte BLAKE2s check keyed by the *public* key of the lane (the VMOS side's datagrams with the phone's public key, the phone side's with VMOS's). The check is not secrecy: it only keeps strangers' junk and random scans out of the queue, as *mac1* does for WireGuard. All secrecy is in the sealed message.
* A **listener** (the phone's app, or VMOS) says hello every 25 seconds, and the hub answers with a cookie it must echo: only then is its address registered, so a spoofed source address cannot make the hub flood a third party. A message is pushed to a listener that was heard in the last 80 seconds, and **handed over again at every hello until the listener says it is done**, so one lost datagram does not lose a request.
* At most 4 messages are queued in each direction per lane, for 150 seconds each. After that they are gone. Nothing is written to disk.
* The mailbox sits inside the lane list VMOS already sets, so removing a phone removes its mailbox. `HUB_VERSION` is 1.1 and VMOS says on the Phone app page that the hub must be updated (`cd VMOS && git pull && sudo ./hub/install.sh`) while it is older; the tunnel is unaffected.

## Layout

| Part | Files |
|---|---|
| Shared packet rules (also copied to the hub) | `vmos/hubproto.py` |
| Relay and mailbox | `hub/vmos_relay.py`, `hub/vmos-hub-relay.service` |
| Control command (SSH forced command) | `hub/vmos_hub_ctl.py` |
| Installer | `hub/install.sh` |
| VMOS side | `vmos/hub.py`, `vmos/hubapi.py`, `vmos/static/js/views/nethub.js` |
| Tests | `tests/test_approvals_core.py`, `test_approvals_flow.py` (mailbox through the real relay), `tests/test_hubproto.py`, `test_hub_relay.py`, `test_hub_ctl.py`, `test_hub_install.py`, `test_hub.py`, `test_hub_ui.py` (helpers in `tests/hubkit.py`) |
| Guide page | `tools/guide/src/24-net-cloud-hub.md` |
