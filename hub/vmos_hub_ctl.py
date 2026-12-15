#!/usr/bin/env python3
"""The only thing VMOS can ask of the hub. It is the *forced command* of VMOS's SSH key: whatever VMOS sends, this program runs and nothing else (no shell, no terminal, no
forwarding). It reads one JSON request on standard input, prints one JSON answer on standard output, and exits.

    {"cmd": "hello"}                                  who are you (protocol, version, ports)
    {"cmd": "heartbeat"}                              "I am here": remembers the address VMOS connected from, so the relay lets that address (and only that one) speak for VMOS
    {"cmd": "set-lanes", "lanes": [{"id", "phone_pub", "vmos_pub"}, ...]}
                                                      the complete list of lanes, public keys only; the hub chooses the ports and answers with them
    {"cmd": "status"}                                 counters the relay keeps (packets, bytes, when each side was last heard)

The hub never receives a private key, a pre-shared key or any traffic content, so there is nothing of that kind to protect here. Every value is checked before it is used and the
request is limited in size. Standard library only."""
from __future__ import annotations

import fcntl
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hubproto as P  # noqa: E402

STATE_DIR = os.environ.get("VMOS_HUB_STATE", "/var/lib/vmos-hub")
STATS_FILE = os.environ.get("VMOS_HUB_STATS", "/run/vmos-hub-relay/stats.json")
CONF_FILE = os.environ.get("VMOS_HUB_CONF", "/etc/vmos-hub/hub.conf")


def conf() -> dict:
    out = {"lo": P.DEFAULT_PORTS[0], "hi": P.DEFAULT_PORTS[1]}
    try:
        for ln in open(CONF_FILE, encoding="ascii", errors="replace"):
            k, _, v = ln.strip().partition("=")
            if k == "PORT_MIN" and v.isdigit():
                out["lo"] = int(v)
            elif k == "PORT_MAX" and v.isdigit():
                out["hi"] = int(v)
    except OSError:
        pass
    try:
        P.check_ports(out["lo"], out["hi"])
    except P.ProtoError:
        out["lo"], out["hi"] = P.DEFAULT_PORTS
    return out


def write_atomic(path: str, data: dict) -> None:
    """The relay never sees half a file: write beside it, then rename over it. Readable by the relay's group only."""
    tmp = f"{path}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as f:
            json.dump(data, f, separators=(",", ":"))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def read_json(path: str):
    try:
        with open(path, encoding="ascii") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def relay_active() -> bool:
    try:
        return time.time() - os.stat(STATS_FILE).st_mtime < 15
    except OSError:
        return False


def do_hello(_req) -> dict:
    c = conf()
    return {"ok": True, "proto": P.PROTO, "version": P.HUB_VERSION, "ports": [c["lo"], c["hi"]], "max_lanes": P.max_lanes(c["lo"], c["hi"]), "relay_active": relay_active()}


def do_heartbeat(_req) -> dict:
    ip = P.client_ip(os.environ.get("SSH_CONNECTION", ""))
    write_atomic(os.path.join(STATE_DIR, "vmos-ip"), {"ip": ip, "at": time.time()})
    return {"ok": True, "ip": ip, "relay_active": relay_active()}


def do_set_lanes(req) -> dict:
    c = conf()
    wanted = P.check_lanes(req.get("lanes"))
    path = os.path.join(STATE_DIR, "lanes.json")
    lock = os.open(os.path.join(STATE_DIR, ".lock"), os.O_RDWR | os.O_CREAT, 0o640)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)                           # two requests at once cannot hand out the same port twice
        cur = (read_json(path) or {}).get("lanes", [])
        lanes = P.assign_ports(wanted, cur if isinstance(cur, list) else [], c["lo"], c["hi"])
        write_atomic(path, {"proto": P.PROTO, "lanes": lanes})
    finally:
        os.close(lock)
    return {"ok": True, "lanes": {ln["id"]: {"phone_port": ln["phone_port"], "vmos_port": ln["vmos_port"]} for ln in lanes}}


def do_status(_req) -> dict:
    st = read_json(STATS_FILE)
    return {"ok": True, "relay_active": relay_active(), "stats": st if isinstance(st, dict) else None}


COMMANDS = {"hello": do_hello, "heartbeat": do_heartbeat, "set-lanes": do_set_lanes, "status": do_status}


def handle(raw: bytes) -> dict:
    if len(raw) > P.MAX_JSON:
        raise P.ProtoError("The request is too large.")
    try:
        req = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise P.ProtoError("The request is not valid JSON.") from None
    if not isinstance(req, dict) or req.get("cmd") not in COMMANDS:
        raise P.ProtoError("Unknown request.")
    return COMMANDS[req["cmd"]](req)


def main() -> int:
    os.umask(0o027)
    try:
        out = handle(sys.stdin.buffer.read(P.MAX_JSON + 1))
        code = 0
    except P.ProtoError as e:
        out, code = {"ok": False, "error": str(e)}, 0
    except Exception:                                              # nothing from inside the hub is passed to the caller
        out, code = {"ok": False, "error": "The hub could not do that."}, 1
    sys.stdout.write(json.dumps(out) + "\n")
    return code


if __name__ == "__main__":
    sys.exit(main())
