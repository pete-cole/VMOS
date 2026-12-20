"""Storage, stage 2: shares on this server (Windows file sharing and NFS), the people who sign in to them, NAS connections (SMB, NFS, iSCSI), cloud storage, and which machines may reach them.
`NetMixin` is part of StorageManager (manager.py); it uses the manager's records, jobs and helper. What is remembered, all in the vault's index:
  stor:share:<id>   a shared folder: where it is, how it is opened, who may, which machines may reach it
  stor:suser:<name> a person who signs in to shares (the password is never kept: it goes to the helper, which gives it to Samba)
  stor:conn:<id>    a NAS or cloud connection. Its login is kept here too (encrypted with everything else in the vault) so that it can be made again after a restore; no page ever gets it back
  stor:netstate     whether the last change to file sharing worked
Real changes (Samba, NFS, mounts, systemd) are the root helper's work, like pools."""
from __future__ import annotations

import json
import re
import secrets
import time

from ..crypto import PolicyError
from ..fw import model as FM
from . import cloud as K
from . import cmds as C
from . import netcmds as N
from . import netguide as G

PREFIX = "sys-share-"
PKG_NAME = {"samba": "Samba (Windows file sharing)", "nfs-kernel-server": "the NFS server", "cifs-utils": "the SMB client tools", "nfs-common": "the NFS client tools", "open-iscsi": "the iSCSI client",
            "rclone": "rclone (cloud storage)", "fuse3": "FUSE (mounting cloud storage)"}
NEEDS = {"share_smb": ["samba"], "share_nfs": ["nfs-kernel-server"], "smb": ["cifs-utils"], "nfs": ["nfs-common"], "iscsi": ["open-iscsi"], "cloud": ["rclone", "fuse3"]}
CACHES = ("off", "writes", "full")
KIND_PORT = {"smb": 445, "nfs": 2049, "iscsi": 3260}


def now():
    return time.time()


def _v(fn, *a):
    """Run a checking function and turn its complaint into the error the page shows."""
    try:
        return fn(*a)
    except (N.NetError, K.CloudError) as e:
        raise PolicyError(str(e)) from None


def _slug(n):
    s = re.sub(r"[^A-Za-z0-9]+", "-", str(n)).strip("-")[:28]
    return s or "share"


class NetMixin:
    # ---- what is remembered -------------------------------------------------------------------------------------------------------------------
    def shares_raw(self):
        return sorted(self._raw("stor:share:"), key=lambda s: s["name"].lower())

    def share(self, sid):
        s = next((s for s in self.shares_raw() if s["id"] == sid), None)
        if not s:
            raise PolicyError("There is no such share.")
        return s

    def conns_raw(self):
        self.settle()                                   # a connection that was just made is written down when its job has finished
        return sorted(self._raw("stor:conn:"), key=lambda c: c["name"].lower())

    def conn(self, cid):
        c = next((c for c in self.conns_raw() if c["id"] == cid), None)
        if not c:
            raise PolicyError("There is no such connection.")
        return c

    def susers_raw(self):
        return sorted(self._raw("stor:suser:"), key=lambda u: u["name"])

    def netstate(self):
        raw = self.ix.kv_get("stor:netstate")
        try:
            return json.loads(raw) if raw else {"ok": True, "error": "", "at": 0}
        except ValueError:
            return {"ok": True, "error": "", "at": 0}

    def _set_netstate(self, ok, error=""):
        self.ix.kv_set("stor:netstate", json.dumps({"ok": bool(ok), "error": error, "at": now()}))

    def _new_id(self, kind, taken=()):
        used = {r["id"] for r in self._raw(f"stor:{kind}:")} | set(taken)
        while True:
            i = secrets.token_hex(3)
            if i not in used and C.valid_id(i):
                return i

    def _idle(self):
        ok, why = self.host.ready()
        if not ok:
            raise PolicyError(why)
        j = self.job()
        if j and j.get("state") == "running":
            raise PolicyError("Another storage job is running. Wait for it to finish, then try again.")

    def _need_pkgs(self, *keys):
        have = self.host.packages()
        miss = [p for k in keys for p in NEEDS[k] if not have.get(p)]
        if miss:
            raise PolicyError(f"{' and '.join(PKG_NAME[p] for p in dict.fromkeys(miss))} {'is' if len(set(miss)) == 1 else 'are'} not installed on this server yet. "
                              "Press “Install what is missing” at the top of the Storage page, then try again.")

    # ---- the pending jobs of this part ---------------------------------------------------------------------------------------------------------
    def _settle_net(self, p, j):
        """Called by settle() when a job of this part has finished: remember what it made, or what went wrong."""
        kind = p.get("kind")
        if kind not in ("sync", "conn", "conn_off", "pkg", "test"):
            return
        if j["state"] == "done":
            if kind == "conn":
                rec = p["rec"]
                old = next((c for c in self.conns_raw() if c["id"] == rec["id"]), None)
                rec = {**rec, "created": old["created"] if old else now(), "connected": now()}
                self.ix.kv_set(f"stor:conn:{rec['id']}", json.dumps(rec))
                self._sync_pool_name(rec)
            elif kind == "conn_off":
                self.ix.kv_del(f"stor:conn:{p['conn']}")
            elif kind == "sync":
                self._set_netstate(True)
            self.c.audit.log("storage.net.done", op=j.get("op"), what=p.get("conn") or p.get("rec", {}).get("id", ""))
        else:
            if kind == "sync":
                self._set_netstate(False, str(j.get("error", ""))[:300] or "The helper did not say why.")
            self.c.audit.log("storage.net.failed", op=j.get("op"), error=str(j.get("error", ""))[:200])

    def _sync_pool_name(self, rec):
        for p in self._raw("stor:pool:"):
            if p.get("conn") == rec["id"] and p.get("name") != f"{rec['name']} (network storage)":
                p["name"] = f"{rec['name']} (network storage)"
                self.ix.kv_set(f"stor:pool:{p['id']}", json.dumps(p))

    # ---- software the features need -----------------------------------------------------------------------------------------------------------
    def install_packages(self, admin_pw, packages):
        self._need_vault()
        pk = [p for p in dict.fromkeys(packages or []) if p in N.PACKAGES]
        if not pk:
            raise PolicyError("Choose what to install.")
        self._idle()
        have = self.host.packages()
        pk = [p for p in pk if not have.get(p)]
        if not pk:
            raise PolicyError("That is already installed.")
        self.c.admin(admin_pw, "storage.install", packages=pk)
        return self._start("pkg.install", {"packages": pk}, {"kind": "pkg"})

    # ---- where a share lives -------------------------------------------------------------------------------------------------------------------
    def _where(self, w):
        t = (w or {}).get("type")
        if t == "pool":
            p = self.pool(w.get("pool"))
            if not p or p["id"] == "system" or p.get("kind") == "network":
                raise PolicyError("Choose one of the storage pools.")
            ok, why = self.host.available(p)
            if not ok:
                raise PolicyError(f"The pool “{p['name']}” is not available: {why}")
            sub = _v(N.sub_path, w.get("sub"))
            return {"rec": {"type": "pool", "pool": p["id"], "sub": sub}, "path": f"{C.mount_of(p['id'])}/{sub}", "label": p["name"]}
        if t == "system":
            sub = _v(N.sub_path, w.get("sub"))
            return {"rec": {"type": "system", "sub": sub}, "path": f"{N.SYSTEM_SHARES}/{sub}", "label": "This server's main drive"}
        if t == "conn":
            c = self.conn(w.get("conn"))
            if c["kind"] == "iscsi":
                raise PolicyError("An iSCSI disk is a drive, not a folder: find it under Drives and make a pool of it.")
            ok, why = self.host.net_state(c)
            if not ok:
                raise PolicyError(f"“{c['name']}” is not connected: {why}")
            sub = _v(N.remote_path, w.get("sub"), "folder")
            return {"rec": {"type": "conn", "conn": c["id"], "sub": sub}, "path": c["mount"] + (f"/{sub}" if sub else ""), "label": c["name"]}
        raise PolicyError("Choose where the shared folder is: on a pool, on the server's main drive, or on a connected NAS or cloud storage.")

    def _backing(self, sh):
        """(is the place the share lives on there now, why not)"""
        w = sh["where"]
        if w["type"] == "system":
            return True, ""
        if w["type"] == "pool":
            p = self.pool(w["pool"])
            return self.host.available(p) if p else (False, "its pool was removed")
        c = next((c for c in self.conns_raw() if c["id"] == w["conn"]), None)
        return self.host.net_state(c) if c else (False, "its connection was removed")

    # ---- shares -------------------------------------------------------------------------------------------------------------------------------
    def save_share(self, admin_pw, spec, sid=None, passwords=None):
        self._need_vault()
        self._idle()
        old = self.share(sid) if sid else None
        name = _v(N.share_name, spec.get("name"))
        if any(s["name"].lower() == name.lower() and s["id"] != sid for s in self.shares_raw()):
            raise PolicyError(f"There is already a share called “{name}”.")
        wh = self._where(spec.get("where") or (old or {}).get("where"))
        smb, nfs = bool(spec.get("smb")), bool(spec.get("nfs"))
        if not (smb or nfs):
            raise PolicyError("Choose how it is opened: Windows file sharing (SMB), NFS, or both.")
        if nfs and wh["rec"]["type"] == "conn":
            raise PolicyError("A folder on a connected NAS or cloud storage can be shared over SMB, not NFS.")
        self._need_pkgs(*(["share_smb"] if smb else []), *(["share_nfs"] if nfs else []))
        known = {u["name"] for u in self.susers_raw()}
        users = []
        for u in spec.get("users") or []:
            n = _v(N.user_name, u.get("name") if isinstance(u, dict) else u)
            if n not in known:
                raise PolicyError(f"“{n}” is not a sharing user yet. Add the person first.")
            users.append({"name": n, "rw": bool(u.get("rw", True)) if isinstance(u, dict) else True})
        vms = {m["id"] for m in self.ix.vms()}
        machines = [v for v in dict.fromkeys(spec.get("machines") or []) if v in vms]
        rec = {"id": sid or self._new_id("share"), "name": name, "where": wh["rec"], "path": wh["path"], "comment": str(spec.get("comment") or "")[:80], "smb": smb, "nfs": nfs,
               "ro": bool(spec.get("ro")), "hidden": bool(spec.get("hidden")), "guest": spec.get("guest") if spec.get("guest") in ("no", "ro", "rw") else "no", "users": users,
               "nfs_clients": [c for c in (spec.get("nfs_clients") or []) if str(c).strip()], "nfs_squash": "root" if spec.get("nfs_squash") == "root" else "all", "machines": machines,
               "created": old["created"] if old else now()}
        if machines and not (smb or nfs):
            raise PolicyError("A machine can reach a share only if the share is opened over SMB or NFS.")
        chk = _v(N.share_check, {**rec})
        if not N.allowed_share_path(chk["path"], C.POOLS, N.NETDIR):
            raise PolicyError("That folder cannot be shared.")
        if any(s["path"] == rec["path"] and s["id"] != rec["id"] for s in self.shares_raw()):
            raise PolicyError("That folder is already shared under another name.")
        self.c.admin(admin_pw, "storage.share.save", name=name, path=rec["path"], smb=smb, nfs=nfs, guest=rec["guest"], machines=len(machines))
        self._put("share", rec)
        self.sync_rules(admin_pw)
        job = self._sync(passwords=passwords, fix={rec["id"]} if spec.get("fix") else ())
        self.c.audit.log("storage.share.saved", share=rec["id"], name=name)
        return {"id": rec["id"], "job": job}

    def delete_share(self, admin_pw, sid):
        self._need_vault()
        self._idle()
        sh = self.share(sid)
        self.c.admin(admin_pw, "storage.share.delete", name=sh["name"])
        self._del("share", sid)
        self.sync_rules(admin_pw)
        job = self._sync()
        self.c.audit.log("storage.share.deleted", share=sid)
        return {"job": job}

    def apply_shares(self, admin_pw):
        """Make the server match what is written down here (after an update, a restore, or a failed change)."""
        self._need_vault()
        self._idle()
        self.c.admin(admin_pw, "storage.share.apply")
        self.sync_rules(admin_pw)
        return {"job": self._sync()}

    def _sync(self, passwords=None, drop=(), fix=()):
        passwords = passwords or {}
        shares = []
        for sh in self.shares_raw():
            if not self._backing(sh)[0]:
                continue
            shares.append({**{k: sh.get(k) for k in ("id", "name", "path", "comment", "smb", "nfs", "ro", "hidden", "guest", "users", "nfs_clients", "nfs_squash")}, "fix": sh["id"] in fix})
        users = [{"name": u["name"], "password": passwords.get(u["name"], "")} for u in self.susers_raw()]
        users += [{"name": n, "password": pw} for n, pw in passwords.items() if n not in {u["name"] for u in users}]
        have = self.host.packages()
        if not shares and not drop and not (have.get("samba") or have.get("nfs-kernel-server")):
            return None                                           # nothing to write and nothing installed that would read it
        return self._start("share.sync", {"shares": shares, "users": users, "drop_users": list(drop)}, {"kind": "sync"})

    # ---- people who sign in to shares -------------------------------------------------------------------------------------------------------
    def add_suser(self, admin_pw, name, password):
        self._need_vault()
        self._idle()
        n = _v(N.user_name, name)
        pw = _v(N.password, password)
        if any(u["name"] == n for u in self.susers_raw()):
            raise PolicyError(f"There is already a sharing user called “{n}”.")
        self._need_pkgs("share_smb")
        self.c.admin(admin_pw, "storage.suser.add", name=n)
        self._put("suser", {"id": n, "name": n, "created": now()})
        self.c.audit.log("storage.suser.added", user=n)
        return {"job": self._sync(passwords={n: pw})}

    def set_suser_password(self, admin_pw, name, password):
        self._need_vault()
        self._idle()
        n = _v(N.user_name, name)
        if not any(u["name"] == n for u in self.susers_raw()):
            raise PolicyError("There is no such sharing user.")
        pw = _v(N.password, password)
        self.c.admin(admin_pw, "storage.suser.password", name=n)
        self.c.audit.log("storage.suser.password", user=n)
        return {"job": self._sync(passwords={n: pw})}

    def delete_suser(self, admin_pw, name):
        self._need_vault()
        self._idle()
        n = _v(N.user_name, name)
        if not any(u["name"] == n for u in self.susers_raw()):
            raise PolicyError("There is no such sharing user.")
        using = [s["name"] for s in self.shares_raw() if any(u["name"] == n for u in s.get("users", []))]
        if using:
            raise PolicyError(f"“{n}” may still open {', '.join('“' + x + '”' for x in using[:3])}{' and more' if len(using) > 3 else ''}. Take them off the share first.")
        self.c.admin(admin_pw, "storage.suser.delete", name=n)
        self._del("suser", n)
        self.c.audit.log("storage.suser.deleted", user=n)
        return {"job": self._sync(drop=[n])}

    # ---- machines that reach a share -----------------------------------------------------------------------------------------------------------
    def _wanted_rules(self):
        fw = self.c.fw
        pol = fw.policy()
        asg = fw._assignments()
        names = {m["id"]: m["name"] for m in self.ix.vms()}
        out, seen = [], set()
        for sh in self.shares_raw():
            for vid in sh.get("machines", []):
                if vid not in names:
                    continue
                for svc, on in (("smb", sh["smb"]), ("nfs", sh["nfs"])):
                    if not on or (vid, svc) in seen:
                        continue
                    seen.add((vid, svc))
                    a = asg.get(vid) or fw.ensure(vid, pol)
                    out.append({"id": f"{PREFIX}{vid}-{svc}", "name": f"“{names[vid]}” may open {'Windows' if svc == 'smb' else 'NFS'} shares on the Yado One server", "enabled": True, "src_zone": a["zone"], "dst_zone": "host",
                                "src": f"machine:{vid}", "dst": "any", "service": svc, "action": "allow", "log": False, "schedule": "",
                                "comment": "Made by the Storage page. It follows the machines you let reach a share there.", "origin": "system", "pin": False})
        return out

    def sync_rules(self, admin_pw, action="storage.share.rules"):
        """The firewall rules that let each machine reach the shares it was given, as one change. A machine can reach nothing else on the server because of them."""
        if self.host.demo or not self.c.fw:
            return
        wanted = self._wanted_rules()
        cur = [r for r in self.c.fw.policy()["rules"] if str(r.get("id", "")).startswith(PREFIX)]
        key = lambda r: (r["id"], r["src_zone"], r["service"])
        if sorted(map(key, cur)) == sorted(map(key, wanted)):
            return

        def fn(p):
            p["rules"] = [r for r in p["rules"] if not str(r.get("id", "")).startswith(PREFIX)] + [dict(r) for r in wanted]
        self.c.fw.change(fn, admin_pw, action)

    def machine_host(self, vid):
        """The address this server has for a machine (its zone's gateway): what the machine types to reach a share."""
        try:
            pol = self.c.fw.policy()
            a = self.c.fw._assignments().get(vid)
            z = next((z for z in FM.bridge_zones(pol) if a and z["id"] == a["zone"]), None)
            return FM.zone_gateway(z) if z else ""
        except Exception:
            return ""

    def set_share_machines(self, admin_pw, sid, vms):
        self._need_vault()
        sh = self.share(sid)
        valid = {m["id"] for m in self.ix.vms()}
        sh["machines"] = [v for v in dict.fromkeys(vms or []) if v in valid]
        self.c.admin(admin_pw, "storage.share.machines", name=sh["name"], machines=len(sh["machines"]))
        self._put("share", sh)
        self.sync_rules(admin_pw)

    def machine_deleted_net(self, vid):
        for sh in self.shares_raw():
            if vid in sh.get("machines", []):
                sh["machines"] = [v for v in sh["machines"] if v != vid]
                self._put("share", sh)

    # ---- addresses and what to type ------------------------------------------------------------------------------------------------------------
    def hosts(self):
        a = self.host.addresses()
        return [a["hostname"], *[i["ip"] for i in a["ips"]]]

    def share_guide(self, sid, os_name, host="", user=""):
        sh = self.share(sid)
        host = host or (self.hosts() or ["<this server>"])[0]
        return {"urls": G.share_urls(sh, host), "steps": G.share_guide(sh, os_name, host, user)}

    # ---- NAS connections -------------------------------------------------------------------------------------------------------------------------
    @staticmethod
    def _conn_args(rec):
        """What the helper is given to connect (or disconnect) this connection, secrets included. Never leaves the server."""
        sec = rec.get("secret") or {}
        if rec["kind"] == "cloud":
            return {"id": rec["id"], "name": rec["name"], "section": sec.get("section") or {}, "path": rec.get("path", ""), "ro": rec.get("ro"), "cache": rec.get("cache"), "cache_gb": rec.get("cache_gb")}
        return {"id": rec["id"], "kind": rec["kind"], "name": rec["name"], "host": rec.get("host"), "share": rec.get("share"), "export": rec.get("export"), "vers": rec.get("vers"), "user": rec.get("user"),
                "domain": rec.get("domain"), "password": sec.get("password", ""), "port": rec.get("port"), "iqn": rec.get("iqn"), "chap_user": rec.get("chap_user"), "chap_password": sec.get("chap_password", ""),
                "ro": rec.get("ro")}

    def probe_nas(self, kind, host, port=None):
        if kind not in KIND_PORT:
            raise PolicyError("Choose SMB, NFS or iSCSI.")
        h = _v(N.host_name, host)
        ok, why = self.host.probe(h, int(port or KIND_PORT[kind]))
        return {"ok": ok, "why": why, "host": h, "port": int(port or KIND_PORT[kind])}

    def connect_nas(self, admin_pw, spec, replace=None):
        self._need_vault()
        self._idle()
        kind = spec.get("kind")
        if kind not in ("smb", "nfs", "iscsi"):
            raise PolicyError("Choose SMB, NFS or iSCSI.")
        name = re.sub(r"[^\w .()-]", "", str(spec.get("name") or "")).strip()[:40]
        if not name:
            raise PolicyError("Give the connection a name you will recognise (like “Office NAS”).")
        old = self.conn(replace) if replace else None
        if any(c["name"].lower() == name.lower() and c["id"] != (old or {}).get("id") for c in self.conns_raw()):
            raise PolicyError(f"There is already a connection called “{name}”.")
        cid = old["id"] if old else self._new_id("conn")
        c = _v(N.net_check, {**spec, "id": cid})
        self._need_pkgs(kind)
        if not spec.get("skip_probe"):
            ok, why = self.host.probe(c["host"], int(spec.get("port") or KIND_PORT[kind]))
            if not ok:
                raise PolicyError(f"This server cannot reach {c['host']}: {why}")
        self.c.admin(admin_pw, "storage.net.connect", name=name, kind=kind, host=c["host"])
        rec = {"id": cid, "kind": kind, "name": name, "platform": str(spec.get("platform") or ""), "host": c["host"], "share": c.get("share", ""), "export": c.get("export", ""), "vers": c.get("vers", ""),
               "user": c.get("user", ""), "domain": c.get("domain", ""), "port": int(spec.get("port") or 0) or None, "iqn": c.get("iqn", ""), "chap_user": c.get("chap_user", ""), "ro": bool(spec.get("ro")),
               "mount": c["mount"], "public": spec.get("public") or {}, "secret": {"password": c.get("password", ""), "chap_password": c.get("chap_password", "")}}
        args = self._conn_args(rec)
        job = self._start("net.connect", {"conn": args, "replace": bool(old)}, {"kind": "conn", "rec": rec})
        self.c.audit.log("storage.net.connecting", conn=cid, kind=kind)
        return {"id": cid, "job": job}

    # ---- cloud --------------------------------------------------------------------------------------------------------------------------------
    def cloud_summary(self):
        return K.summaries()

    def cloud_detail(self, pid):
        return _v(K.detail, pid)

    def cloud_guide(self, pid, values, os_name):
        _v(K.platform, pid)
        return K.vm_guide(pid, values or {}, os_name)

    def test_cloud(self, admin_pw, pid, values):
        """Try the login without keeping anything. A storage service is tried by the helper (a job: the answer is in the job's result); a file server by opening its port."""
        self._need_vault()
        b = _v(K.build_conn, pid, values or {})
        if b["kind"] in ("smb", "nfs"):
            ok, why = self.host.probe(_v(N.host_name, b["host"]), KIND_PORT[b["kind"]])
            return {"result": {"ok": ok, "listing": [], "error": why, "note": "This only checks that the server can be reached. The login is checked when you connect."}}
        self._idle()
        self._need_pkgs("cloud")
        self.c.admin(admin_pw, "storage.cloud.test", platform=pid)
        c = _v(N.cloud_check, {"id": self._new_id("conn"), "name": "test", "section": b["section"], "path": b["path"], "ro": True, "cache": "off"})
        return {"job": self._start("cloud.test", {"conn": {**c, "section": b["section"]}}, {"kind": "test"})}

    def connect_cloud(self, admin_pw, pid, values, name, ro=False, cache="writes", cache_gb=10, replace=None):
        self._need_vault()
        b = _v(K.build_conn, pid, values or {}, ro)
        p = K.platform(pid)
        if b["kind"] in ("smb", "nfs"):
            spec = {k: b.get(k) for k in ("host", "share", "export", "vers", "user", "password")}
            return self.connect_nas(admin_pw, {**spec, "kind": b["kind"], "name": name, "ro": ro, "platform": pid, "public": b["public"]}, replace=replace)
        self._idle()
        self._need_pkgs("cloud")
        name = re.sub(r"[^\w .()-]", "", str(name or p["name"])).strip()[:40] or p["name"]
        old = self.conn(replace) if replace else None
        if any(c["name"].lower() == name.lower() and c["id"] != (old or {}).get("id") for c in self.conns_raw()):
            raise PolicyError(f"There is already a connection called “{name}”.")
        cid = old["id"] if old else self._new_id("conn")
        cache = cache if cache in CACHES else "writes"
        cache_gb = max(1, min(int(cache_gb or 10), 2000))
        c = _v(N.cloud_check, {"id": cid, "name": name, "section": b["section"], "path": b["path"], "ro": ro, "cache": cache, "cache_gb": cache_gb})
        self.c.admin(admin_pw, "storage.cloud.connect", name=name, platform=pid)
        rec = {"id": cid, "kind": "cloud", "platform": pid, "name": name, "path": c["path"], "ro": bool(ro), "cache": cache, "cache_gb": cache_gb, "mount": c["mount"], "public": b["public"],
               "secret_keys": b["secret_keys"], "masked": K.masked(b["section"]), "secret": {"section": b["section"]}}
        job = self._start("cloud.connect", {"conn": self._conn_args(rec), "replace": bool(old)}, {"kind": "conn", "rec": rec})
        self.c.audit.log("storage.cloud.connecting", conn=cid, platform=pid)
        return {"id": cid, "job": job}

    def reconnect(self, admin_pw, cid, changes=None):
        """Connect an existing connection again with what is kept (after the NAS or the Internet was away for long, or to change its name, read-only setting or cache)."""
        self._need_vault()
        self._idle()
        rec = self.conn(cid)
        ch = changes or {}
        if "name" in ch:
            nm = re.sub(r"[^\w .()-]", "", str(ch["name"] or "")).strip()[:40]
            if not nm:
                raise PolicyError("Give the connection a name.")
            if any(c["name"].lower() == nm.lower() and c["id"] != cid for c in self.conns_raw()):
                raise PolicyError(f"There is already a connection called “{nm}”.")
            rec["name"] = nm
        if "ro" in ch:
            rec["ro"] = bool(ch["ro"])
        if rec["kind"] == "cloud":
            if ch.get("cache") in CACHES:
                rec["cache"] = ch["cache"]
            if "cache_gb" in ch:
                rec["cache_gb"] = max(1, min(int(ch["cache_gb"] or 10), 2000))
            self._need_pkgs("cloud")
            _v(N.cloud_check, self._conn_args(rec))
        else:
            self._need_pkgs(rec["kind"])
            _v(N.net_check, self._conn_args(rec))
        self.c.admin(admin_pw, "storage.net.reconnect", name=rec["name"])
        op = "cloud.connect" if rec["kind"] == "cloud" else "net.connect"
        return {"job": self._start(op, {"conn": self._conn_args(rec), "replace": True}, {"kind": "conn", "rec": rec})}

    def disconnect(self, admin_pw, cid, confirm=""):
        self._need_vault()
        self._idle()
        rec = self.conn(cid)
        on = [s["name"] for s in self.shares_raw() if s["where"].get("conn") == cid]
        if on:
            raise PolicyError(f"{', '.join('“' + x + '”' for x in on[:3])} {'is' if len(on) == 1 else 'are'} shared from this connection. Delete {'that share' if len(on) == 1 else 'those shares'} first.")
        pool = next((p for p in self._raw("stor:pool:") if p.get("conn") == cid), None)
        if pool and any(v["pool"] == pool["id"] for v in self.volumes_raw()):
            raise PolicyError("Volumes are kept on this storage. Delete them first.")
        if (confirm or "").strip().lower() != rec["name"].lower():
            raise PolicyError("Type the connection's name to confirm.")
        self.c.admin(admin_pw, "storage.net.disconnect", name=rec["name"])
        if pool:
            self._del("pool", pool["id"])
        op = "cloud.disconnect" if rec["kind"] == "cloud" else "net.disconnect"
        return {"job": self._start(op, {"conn": self._conn_args(rec)}, {"kind": "conn_off", "conn": cid})}

    def set_conn_pool(self, admin_pw, cid, on):
        """Let machines' volumes be kept on this NAS (an ordinary pool made of the NAS's folder). Cloud storage cannot hold volumes: it is too slow and does not keep file changes in order."""
        self._need_vault()
        rec = self.conn(cid)
        pool = next((p for p in self._raw("stor:pool:") if p.get("conn") == cid), None)
        if on:
            if rec["kind"] not in ("smb", "nfs"):
                raise PolicyError("Only a NAS connected with SMB or NFS can hold volumes. Cloud storage cannot, and an iSCSI disk is made into a pool from the Drives tab.")
            if pool:
                return {"pool": pool["id"]}
            ok, why = self.host.net_state(rec)
            if not ok:
                raise PolicyError(f"It is not connected: {why}")
            pid = self._new_pool_id()
            p = {"id": pid, "name": f"{rec['name']} (network storage)", "kind": "network", "level": "", "fs": "", "mount": rec["mount"], "array": "", "disks": [], "size": 0, "conn": cid, "created": now(), "source": "network"}
            ok, why = self.host.available(p)
            if not ok:
                raise PolicyError(why)
            self.c.admin(admin_pw, "storage.net.pool", name=rec["name"], on=True)
            self._put("pool", p)
            return {"pool": pid}
        if not pool:
            return {"pool": ""}
        if any(v["pool"] == pool["id"] for v in self.volumes_raw()):
            raise PolicyError("Volumes are kept on this storage. Delete them first.")
        self.c.admin(admin_pw, "storage.net.pool", name=rec["name"], on=False)
        self._del("pool", pool["id"])
        return {"pool": ""}

    # ---- attaching connected storage to a machine ----------------------------------------------------------------------------------------------
    def attach_connection(self, admin_pw, cid, vm, ro=False):
        """The easy way to give a machine a NAS or cloud folder: share it over SMB with a new sign-in just for this machine, let the machine reach this server, and give back what to type inside the machine."""
        self._need_vault()
        self._idle()
        rec = self.conn(cid)
        m = next((m for m in self.machines() if m["id"] == vm), None)
        if not m:
            raise PolicyError("There is no such machine.")
        self._need_pkgs("share_smb")
        ok, why = self.host.net_state(rec)
        if not ok:
            raise PolicyError(f"“{rec['name']}” is not connected: {why}")
        sh = next((s for s in self.shares_raw() if s["where"].get("conn") == cid and s["where"].get("sub", "") == "" and s["smb"]), None)
        user = f"vm-{secrets.token_hex(3)}"
        pw = secrets.token_urlsafe(12)
        roall = bool(ro or rec.get("ro"))
        users = [*(sh["users"] if sh else []), {"name": user, "rw": not roall}]
        spec = {"name": sh["name"] if sh else _slug(rec["name"]), "where": {"type": "conn", "conn": cid, "sub": ""}, "smb": True, "nfs": False, "guest": "no", "ro": sh["ro"] if sh else roall,
                "users": users, "machines": [*(sh["machines"] if sh else []), vm], "comment": f"{rec['name']} for machines"}
        if not sh and any(s["name"].lower() == spec["name"].lower() for s in self.shares_raw()):
            spec["name"] = f"{spec['name']}-{secrets.token_hex(2)}"
        self.c.admin(admin_pw, "storage.net.attach", name=rec["name"], vm=vm)
        self._put("suser", {"id": user, "name": user, "created": now(), "note": f"for “{m['name']}”"})
        # the password goes to the helper in this one job, and to the page once; it is kept nowhere
        res = self.save_share(admin_pw, spec, sid=sh["id"] if sh else None, passwords={user: pw})
        host = self.machine_host(vm) or (self.hosts() or ["<this server>"])[0]
        share = self.share(res["id"])
        return {"share": res["id"], "name": share["name"], "user": user, "password": pw, "host": host, "job": res["job"],
                "steps": G.share_guide({**share, "nfs": False}, m["os"], host, user), "urls": G.share_urls({**share, "nfs": False}, host), "machine": m["name"], "os": m["os"]}

    # ---- looking for file servers --------------------------------------------------------------------------------------------------------------
    def discover(self):
        self._need_vault()
        a = self.host.addresses()
        nets = [i["network"] for i in a["ips"]]
        found = self.host.discover(nets)
        mine = {i["ip"] for i in a["ips"]}
        have = {c.get("host") for c in self.conns_raw()}
        return {"networks": nets, "found": [{**f, "have": f["host"] in have} for f in found if f["host"] not in mine]}

    def nfs_exports(self, host):
        return {"exports": self.host.exports_of(_v(N.host_name, host))}

    def folders(self, where_type, ref=""):
        """Existing folders on a pool or a connection, to offer when sharing a folder that is already there."""
        if where_type == "pool":
            p = self.pool(ref)
            if not p or p["id"] == "system" or p.get("kind") == "network":
                return {"folders": []}
            return {"folders": self.host.subfolders(C.mount_of(p["id"]))}
        if where_type == "conn":
            c = self.conn(ref)
            return {"folders": self.host.subfolders(c["mount"]) if c["kind"] != "iscsi" and self.host.net_state(c)[0] else []}
        return {"folders": self.host.subfolders(N.SYSTEM_SHARES)}

    # ---- what the page shows ---------------------------------------------------------------------------------------------------------------------
    def _share_view(self, sh, machines, host):
        ok, why = self._backing(sh)
        names = {m["id"]: m for m in machines}
        label = {"system": "This server's main drive"}.get(sh["where"]["type"]) or (
            (self.pool(sh["where"].get("pool")) or {}).get("name") if sh["where"]["type"] == "pool" else next((c["name"] for c in self.conns_raw() if c["id"] == sh["where"].get("conn")), "?"))
        return {**sh, "available": ok, "why": why, "where_label": label or "?", "urls": G.share_urls(sh, host),
                "machine_list": [{"vm": v, "name": names[v]["name"], "running": names[v]["running"], "host": self.machine_host(v)} for v in sh.get("machines", []) if v in names]}

    def _conn_view(self, c):
        ok, why = self.host.net_state(c)
        pool = next((p for p in self._raw("stor:pool:") if p.get("conn") == c["id"]), None)
        plat = K.PLATFORMS.get(c.get("platform", ""))
        out = {k: c.get(k) for k in ("id", "kind", "name", "platform", "host", "share", "export", "vers", "user", "domain", "port", "iqn", "chap_user", "ro", "mount", "path", "cache", "cache_gb", "public",
                                    "secret_keys", "masked", "created", "connected")}
        out.update({"platform_name": plat["name"] if plat else {"smb": "SMB (Windows file sharing)", "nfs": "NFS", "iscsi": "iSCSI"}.get(c["kind"], "Cloud storage"), "state": "ok" if ok else "offline", "why": why,
                    "urls": G.nas_urls(c) if c["kind"] != "cloud" else {}, "shares": sum(1 for s in self.shares_raw() if s["where"].get("conn") == c["id"]), "pool": pool["id"] if pool else "",
                    "can_pool": c["kind"] in ("smb", "nfs")})
        return out

    def net_overview(self, machines):
        have = self.host.packages()
        addr = self.host.addresses()
        hosts = [addr["hostname"], *[i["ip"] for i in addr["ips"]]]
        host = hosts[0] if hosts else "this-server"
        st = self.netstate()
        shares = [self._share_view(s, machines, host) for s in self.shares_raw()]
        conns = [self._conn_view(c) for c in self.conns_raw()]
        return {"shares": shares, "conns": conns, "susers": [{**u, "shares": [s["name"] for s in self.shares_raw() if any(x["name"] == u["name"] for x in s.get("users", []))]} for u in self.susers_raw()],
                "net": {"packages": have, "names": PKG_NAME, "needs": NEEDS, "services": self.host.services(), "rclone": self.host.rclone_version(), "addresses": addr, "hosts": hosts, "state": st,
                        "missing": [p for p, ok in have.items() if not ok], "cloud_count": K.summaries()["count"]}}

    def net_alerts(self, net):
        out = []
        for c in net["conns"]:
            if c["state"] != "ok":
                out.append({"level": "bad" if (c["shares"] or c["pool"]) else "warn", "text": f"The connection “{c['name']}” is not connected: {c['why']}", "where": "net"})
        for s in net["shares"]:
            if not s["available"]:
                out.append({"level": "warn", "text": f"The share “{s['name']}” is switched off while its storage is away ({s['why']}). It comes back by itself when you press “Apply sharing again”.", "where": "shares"})
        if not net["net"]["state"]["ok"]:
            out.append({"level": "bad", "text": f"The last change to file sharing did not work: {net['net']['state']['error']} Press “Apply sharing again” or look at the log.", "where": "shares"})
        return out
