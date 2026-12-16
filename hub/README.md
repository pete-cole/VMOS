# hub/ — the VMOS cloud hub (runs on the cloud machine, not on VMOS)

An untrusted WireGuard packet relay plus a one-command control login for VMOS. Read `docs/CLOUD-HUB.md` for the design, the threat model and the Oracle Cloud steps.

    git clone https://github.com/pete-cole/VMOS && cd VMOS
    sudo ./hub/install.sh --vmos-key "ssh-ed25519 AAAA... vmos-hub"     # the key is shown on VMOS's VPN tab, Cloud hub card

| File | What it is |
|---|---|
| `install.sh` | Idempotent installer (`--vmos-key`, `--ports LO-HI`, `--no-auto-updates`, `--uninstall`). |
| `vmos_relay.py` | The relay: one UDP port pair per phone, forwards only well-formed WireGuard packets, holds no keys. Since 1.1 also a small in-memory **mailbox** on each lane (messages sealed between the phone and VMOS, 4 per direction, 150 seconds) for fingerprint approval. |
| `vmos_hub_ctl.py` | The only command the `vmoshub` SSH login can run: `hello`, `heartbeat`, `set-lanes`, `status`. One JSON request in, one JSON line out. |
| `vmos-hub-relay.service` | Hardened systemd unit for the relay. |

The packet rules shared with VMOS live in `vmos/hubproto.py`; the installer copies that file next to the programs. Standard library only: nothing to `pip install` on the hub.

Never put keys, passwords or tokens in this folder. The hub holds public keys and port numbers only.
