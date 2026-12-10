#!/usr/bin/env python3
"""Writes files into a SWITCHED-OFF machine's disk. Runs under the system Python (the one that has libguestfs), never inside a machine.

    maint_worker.py JOBFILE

JOBFILE is JSON: {"socket": path of VMOS's disk server, "export": name of the disk on it, "memsize": MB,
                  "items": [{"id", "kind": "edit"|"inbox", "fsid", "rel", "blob": local file holding the new contents, "sha", "base_sha", "version"}]}
One JSON object per line goes to stdout: progress {"event": ...} and, last, {"event": "done", "results": [{"id", "status", "detail"}]}.
Status is what the helper used to answer: applied, conflict, unmapped or error.

The disk is opened through libguestfs, which starts a small throw-away Linux (the "appliance") and uses ITS drivers (ext4, XFS, Btrfs, NTFS...)
to mount the machine's file systems. The machine itself is not running, so nothing inside it is trusted or needed.
"""
import hashlib
import json
import posixpath
import struct
import sys


def say(**kw):
    print(json.dumps(kw), flush=True)


def norm(x):
    return str(x).lower().replace("-", "")


def clean_rel(rel):
    """A path inside the machine's file system, or None. Any '..' is refused on the path AS GIVEN: normalising first would quietly turn
    'folder/../../etc/passwd' into '/etc/passwd', which is exactly the climb this exists to stop (a transferred file's name comes from a person)."""
    parts = str(rel).replace("\\", "/").split("/")
    if any(p == ".." or "\0" in p for p in parts):
        return None
    return posixpath.normpath("/" + "/".join(p for p in parts if p))


def uuid_keys(u):
    """The ways the same file system id can be written: ext* and friends as is; an NTFS serial the way the disk stores it (byte-reversed) or the way tools print it."""
    n = norm(u)
    out = {n}
    if len(n) == 16:
        out.add("".join(reversed([n[i:i + 2] for i in range(0, 16, 2)])))
    return out


def put(g, it, path):
    """Write one file. Returns (status, detail)."""
    sha = it.get("sha", "")
    if g.is_file(path):
        cur = g.checksum("sha256", path)
        if sha and cur == sha:
            return "applied", "already up to date"
        base = it.get("base_sha", "")
        if it.get("kind") == "edit" and base and cur != base:             # the machine changed the file after the copy the edit started from was read
            alt = f"{path}.vmos-conflict-v{it.get('version', 0)}"
            g.upload(it["blob"], alt)
            return "conflict", f"the file changed inside the machine after your edit began; your version was saved next to it as {posixpath.basename(alt)}"
        g.upload(it["blob"], path)
        return "applied", "replaced"
    g.mkdir_p(posixpath.dirname(path) or "/")
    g.upload(it["blob"], path)
    try:
        g.chmod(0o644, path)
    except Exception:
        pass                                                                # not every file system keeps modes
    return "applied", "created"


def holds_system(g):
    """True when the file system mounted at / looks like an operating system's own: Windows' folders, or a Linux /etc/os-release."""
    try:
        g.case_sensitive_path("/Windows/System32/config/SOFTWARE")
        return True
    except Exception:
        pass
    return any(g.is_file(p) for p in ("/etc/os-release", "/usr/lib/os-release"))


def find_system_device(g):
    """When libguestfs's own detection finds nothing (a half-installed or unusual system), the file system that holds the operating system's folders."""
    for dev in g.list_filesystems():
        try:
            if g.vfs_type(dev) in ("swap", "unknown", "LVM2_member", "crypto_LUKS"):
                continue
            g.mount_ro(dev, "/")
            try:
                if holds_system(g):
                    return dev
            finally:
                g.umount_all()
        except Exception:
            continue
    return None


def mount_os(g):
    """Mount the installed operating system the way it mounts itself. Returns True if there is one."""
    roots = g.inspect_os()
    if not roots:
        dev = find_system_device(g)
        if dev:
            g.mount(dev, "/")
            return True
        return False
    root = roots[0]
    mps = sorted(g.inspect_get_mountpoints(root).items(), key=lambda kv: len(kv[0]))
    for mp, dev in mps:
        try:
            g.mount(dev, mp)
        except Exception as e:
            if mp == "/":
                raise
            say(event="note", text=f"could not mount {mp}: {str(e)[:80]}")
    return True


def resolve(g, path):
    """The path with the capitalisation the disk really has for whatever part of it exists (Windows ignores case, a file system tool may not); the rest as given."""
    try:
        return g.case_sensitive_path(path)
    except Exception:
        pass
    head, tail = posixpath.split(path)
    if not head or head == path or head == "/":
        return path
    return posixpath.join(resolve(g, head), tail)


def reg_data(v):
    """(type, bytes) of one registry value from the job file: 1 text, 2 text with %variables%, 3 binary (hex), 4 number, 7 list of texts."""
    t, val = int(v["type"]), v["value"]
    if t in (1, 2):
        return t, (str(val) + "\0").encode("utf-16-le")
    if t == 4:
        return t, struct.pack("<I", int(val) & 0xFFFFFFFF)
    if t == 3:
        return t, bytes.fromhex(str(val))
    if t == 7:
        return t, ("\0".join(str(x) for x in val) + "\0\0").encode("utf-16-le")
    raise ValueError(f"registry value type {t} is not supported")


def hive_open(g, name):
    path = resolve(g, f"/Windows/System32/config/{name}")
    if not g.is_file(path):
        raise FileNotFoundError(f"this disk has no {name} registry file")
    g.hivex_open(path, write=True)
    return g.hivex_root()


def hive_path(g, root, hive, path, create):
    """The node for a registry path in the hive just opened, or 0. 'CurrentControlSet' means the control set the machine starts from."""
    node = root
    for i, name in enumerate(path):
        if i == 0 and hive == "SYSTEM" and name.lower() == "currentcontrolset":
            name = "ControlSet001"
            sel = g.hivex_node_get_child(root, "Select")
            if sel:
                try:
                    name = "ControlSet%03d" % struct.unpack("<I", g.hivex_value_value(g.hivex_node_get_value(sel, "Current")))[0]
                except Exception:
                    pass
        child = g.hivex_node_get_child(node, name)
        if not child:
            if not create:
                return 0
            child = g.hivex_node_add_child(node, name)
        node = child
    return node


def run_op(g, op):
    kind = op.get("op")
    if kind == "remove":
        path = resolve(g, clean_rel(op.get("rel", "")) or "/")
        if path == "/":
            return "error", "not a usable path"
        if g.is_file(path):
            g.rm(path)
            return "applied", "removed"
        if op.get("tree") and g.is_dir(path):
            g.rm_rf(path)
            return "applied", "removed"
        return "applied", "absent"
    if kind in ("reg_set", "reg_delete"):
        hive, path = str(op.get("hive", "")), [str(p) for p in op.get("path", [])]
        if hive not in ("SYSTEM", "SOFTWARE") or not path or any(not p or "\\" in p or "\0" in p for p in path):
            return "error", "not a usable registry path"
        root = hive_open(g, hive)
        try:
            if kind == "reg_delete":
                node = hive_path(g, root, hive, path, False)
                if not node:
                    return "applied", "absent"
                g.hivex_node_delete_child(node)
                detail = "removed"
            else:
                node = hive_path(g, root, hive, path, True)
                for v in op.get("values", []):
                    t, data = reg_data(v)
                    g.hivex_node_set_value(node, str(v["name"]), t, data)
                detail = "set"
            g.hivex_commit(None)
        finally:
            g.hivex_close()
        return "applied", detail
    return "error", "unknown operation"


def explain(e):
    t = str(e)
    if "hibernat" in t.lower() or "unclean" in t.lower() or "fast restart" in t.lower():
        return "Windows did not shut down completely (Fast Startup keeps part of it asleep). Restart it once from the Start menu, then switch it off, and try again."
    return t[:200]


def main(job_path):
    job = json.load(open(job_path))
    import guestfs
    g = guestfs.GuestFS(python_return_dict=True)
    g.set_memsize(int(job.get("memsize", 1024)))
    g.set_network(False)
    g.add_drive_opts(job["export"], format="raw", protocol="nbd", server=["unix:" + job["socket"]])
    say(event="launching")
    g.launch()
    say(event="launched")
    results = []
    items = job["items"]
    try:
        by_uuid = {}
        for dev in g.list_filesystems():
            try:
                for k in uuid_keys(g.vfs_uuid(dev)):
                    by_uuid.setdefault(k, dev)
            except Exception:
                continue
        groups = {}
        for it in items:
            groups.setdefault("" if it.get("kind") == "inbox" or not it.get("fsid") else norm(it["fsid"]), []).append(it)
        for fsid, group in groups.items():
            try:
                g.umount_all()
                if fsid:
                    dev = by_uuid.get(fsid)
                    if not dev:
                        for it in group:
                            results.append({"id": it["id"], "status": "unmapped", "detail": f"the machine has no file system with the id {fsid}"})
                        continue
                    g.mount(dev, "/")
                elif not mount_os(g):
                    for it in group:
                        results.append({"id": it["id"], "status": "error", "detail": "no installed operating system was found on the disk, so there is nowhere to put the file"})
                    continue
            except Exception as e:
                for it in group:
                    results.append({"id": it["id"], "status": "error", "detail": explain(e)})
                continue
            for it in group:
                path = clean_rel(it.get("rel", ""))
                if path is None or path == "/":
                    results.append({"id": it["id"], "status": "error", "detail": "not a usable path"})
                    continue
                try:
                    st, detail = put(g, it, path)
                except Exception as e:
                    st, detail = "error", explain(e)
                say(event="file", id=it["id"], status=st)
                results.append({"id": it["id"], "status": st, "detail": detail})
            g.sync()
        ops = job.get("ops") or []
        if ops:                                                              # removals and registry changes in the installed operating system
            try:
                g.umount_all()
                ready = mount_os(g)
            except Exception as e:
                ready, why = False, explain(e)
            else:
                why = "no installed operating system was found on the disk"
            for n, op in enumerate(ops):
                oid = op.get("id", f"op{n}")
                if not ready:
                    results.append({"id": oid, "status": "error", "detail": why})
                    continue
                try:
                    st, detail = run_op(g, op)
                except Exception as e:
                    st, detail = "error", explain(e)
                say(event="op", id=oid, status=st)
                results.append({"id": oid, "status": st, "detail": detail})
            if ready:
                g.sync()
    finally:
        try:
            g.umount_all()
        except Exception:
            pass
        g.shutdown()
        g.close()
    say(event="done", results=results)


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except Exception as e:                                           # the caller reads the last line: anything that is not "done" is a failure with this reason
        say(event="failed", error=f"{type(e).__name__}: {str(e)[:300]}")
        sys.exit(1)
