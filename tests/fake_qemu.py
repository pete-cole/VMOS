#!/usr/bin/env python3
"""Speaks enough QMP (incl. getfd/SCM_RIGHTS, migrate fd:, migrate-incoming fd:) to exercise vmos.runtime."""
import json, os, socket, sys
a = sys.argv
path = next(x for x in a if x.startswith("unix:")).split(":", 1)[1].split(",")[0]
if os.path.exists(path): os.unlink(path)
srv = socket.socket(socket.AF_UNIX); srv.bind(path); srv.listen(1)
conn, _ = srv.accept()
name = a[a.index("-name") + 1] if "-name" in a else "x"
open(os.environ["FAKE_ARGS"].replace("{name}", name), "w").write(json.dumps(a))     # {name} in the path: one file for each machine when several run together
send = lambda o: conn.sendall(json.dumps(o).encode() + b"\n")
send({"QMP": {"version": {}, "capabilities": []}})
fds, buf, status, mig = {}, b"", "running", "none"
while True:
    msg, got, _, _ = socket.recv_fds(conn, 65536, 4)
    if not msg: break
    buf += msg
    for fd in got: last_fd = fd
    while b"\n" in buf:
        line, buf = buf.split(b"\n", 1)
        c = json.loads(line); ex, ar = c["execute"], c.get("arguments", {})
        if ex == "getfd": fds[ar["fdname"]] = last_fd
        if ex == "stop": status = "paused"
        if ex == "cont": status = "running"
        if ex == "migrate":
            fd = fds.pop(ar["uri"].split(":")[1])
            with os.fdopen(fd, "wb") as f: f.write(open(os.environ["FAKE_RAM"], "rb").read())
            mig = "completed"
        if ex == "migrate-incoming":
            fd = fds.pop(ar["uri"].split(":")[1])
            with os.fdopen(fd, "rb") as f: open(os.environ["FAKE_RECEIVED"], "wb").write(f.read())
            status = "paused"
        if ex == "query-status": send({"return": {"status": status, "running": status == "running"}}); continue
        if ex == "query-migrate": send({"return": {"status": mig}}); continue
        if ex == "quit": send({"return": {}}); sys.exit(0)
        send({"return": {}})
