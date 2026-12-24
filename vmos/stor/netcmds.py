"""Sharing, NAS and cloud storage: what the Storage page and its root helper agree on. Standard library only (it is installed beside the helper as stornet.py).

Three things are built here, and each one is built the same way as the drives and pools in cmds.py: from checked values, into a list of steps. A step is plain words (`msg`) plus either a command
(`argv`) or a small job the helper does itself (`do`). The page shows the steps and the exact commands before anything happens, and the helper runs the same steps, so what was shown is what runs.

* shares     folders on this server that other computers open: Samba (SMB, for Windows, macOS and Linux) and NFS (for Linux and Unix). One configuration file for each, written whole every time.
* network    a NAS or file server elsewhere that this server connects to: an SMB or NFS folder is mounted, an iSCSI disk is logged in (and then shows up with the drives).
* cloud      a bucket or a drive on a cloud service, mounted as a folder with rclone (a small systemd service for each one), with its keys in a file only root can read.

Passwords and keys travel from the page to the helper in the request file and go straight into root-only files. They are never in a step's words, a command that is shown, or the job record."""
from __future__ import annotations

import re
import shlex

try:
    from . import cmds as C                       # inside the program
except ImportError:
    try:
        import storcmds as C                      # installed beside the helper
    except ImportError:
        import cmds as C                          # the source tree (tests)

NETDIR = "/var/lib/vmos/net"                      # where NAS and cloud connections are mounted
SYSTEM_SHARES = "/srv/yado"                       # shared folders that live on the server's own drive
GROUP = "yadoshare"                               # everyone who may open a share is in this group; the shared folders belong to it
NFSUSER = "yadonfs"                               # the one account NFS visitors act as (files they make belong to it)
SECRETS = "/etc/vmos-storage/secrets"
RCLONE_DIR = "/etc/vmos-storage/rclone"
CACHE = "/var/cache/yado-cloud"
SMBCONF = "/etc/samba/smb.conf"
SMBYADO = "/etc/samba/yado.conf"
EXPORTS = "/etc/exports.d/yado.exports"
UNITDIR = "/etc/systemd/system"
MARK = "# Yado One storage"
KINDS = ("smb", "nfs", "iscsi", "cloud")
RCLONE_TYPES = ("s3", "azureblob", "b2", "gcs", "google cloud storage", "drive", "dropbox", "onedrive", "box", "pcloud", "mega", "protondrive", "sftp", "webdav", "swift", "azurefiles",
                "ftp", "koofr", "hidrive", "seafile", "yandex", "jottacloud", "filefabric", "oracleobjectstorage", "sharefile", "opendrive", "pixeldrain", "internetarchive")
PACKAGES = ("samba", "nfs-kernel-server", "cifs-utils", "nfs-common", "rclone", "fuse3", "open-iscsi", "mdadm", "gdisk", "parted", "xfsprogs", "smartmontools")
RESERVED = {"global", "homes", "printers", "print$", "ipc$", "admin$", "c$"}
RESERVED_USERS = {"root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail", "news", "uucp", "proxy", "www-data", "backup", "list", "irc", "gnats", "nobody", "vmos", "guest", "administrator",
                  "samba", "sshd", "systemd-network", "systemd-resolve", "syslog", "messagebus", "ubuntu", "debian", "admin", "operator", GROUP, NFSUSER}


class NetError(ValueError):
    """A value that cannot be used: the message says why, in words the person can act on."""


# ---- checking what a person typed ----------------------------------------------------------------------------------------------------------------
def share_name(n) -> str:
    n = str(n or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}", n) or n.endswith(".") or n.lower() in RESERVED:
        raise NetError("A share's name is letters, numbers, dots, dashes and underscores (up to 32), starting with a letter or number, with no spaces. It is what people type to open it.")
    return n


def user_name(n) -> str:
    n = str(n or "").strip().lower()
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,19}", n):
        raise NetError("A sharing user's name is lowercase letters, numbers, dashes and underscores (up to 20), starting with a letter.")
    if n in RESERVED_USERS:
        raise NetError(f"“{n}” is a name this server already uses. Choose another.")
    return n


def password(p) -> str:
    p = str(p or "")
    if len(p) < 8 or len(p) > 128 or "\n" in p or "\r" in p or "\x00" in p:
        raise NetError("A password is 8 to 128 characters on one line.")
    return p


def host_name(h) -> str:
    h = str(h or "").strip().lower().rstrip(".")
    if re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", h):
        if any(int(x) > 255 for x in h.split(".")):
            raise NetError(f"“{h}” is not a valid address.")
        return h
    if not re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*", h) or len(h) > 253:
        raise NetError(f"“{h[:60]}” is not a valid server name or address (like nas.local or 192.168.1.20).")
    return h


def client(c) -> str:
    """Who may use an NFS export: one address, a network (192.168.1.0/24), a name, a name with a wildcard in front (*.example.com), or * for everyone."""
    c = str(c or "").strip().lower()
    if c == "*":
        return c
    m = re.fullmatch(r"((?:\d{1,3}\.){3}\d{1,3})(?:/(\d{1,2}))?", c)
    if m:
        if any(int(x) > 255 for x in m[1].split(".")) or (m[2] is not None and not 0 <= int(m[2]) <= 32):
            raise NetError(f"“{c}” is not a valid address or network.")
        return c
    if re.fullmatch(r"(\*\.)?[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?", c):
        return c
    raise NetError(f"“{c[:60]}” is not a computer, network or name that can be allowed (use 192.168.1.20, 192.168.1.0/24 or pc.example.com).")


def remote_path(p, what="folder") -> str:
    p = str(p or "").strip().strip("/")
    if len(p) > 240 or not re.fullmatch(r"[A-Za-z0-9 ._/+=,@~-]*", p) or ".." in p.split("/") or "//" in p:
        raise NetError(f"The {what} can use letters, numbers, spaces and . _ - + = , @ ~ only, with no “..”.")
    return p


def sub_path(p) -> str:
    """A folder inside a pool: relative, plain characters, never the folder Yado One keeps its volumes in."""
    p = str(p or "").strip().strip("/")
    if not p or len(p) > 200 or not re.fullmatch(r"[A-Za-z0-9 ._/+=,@~-]+", p) or any(x in ("", ".", "..") for x in p.split("/")):
        raise NetError("The folder is a name or path inside the storage, with letters, numbers, spaces and . _ - + = , @ ~ only.")
    if p.split("/")[0].lower() == C.SUB:
        raise NetError(f"The folder “{C.SUB}” is where Yado One keeps its own volumes. Choose another.")
    return p


def mount_for(cid: str) -> str:
    if not C.valid_id(cid):
        raise NetError("That is not a connection.")
    return f"{NETDIR}/{cid}"


def under(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def allowed_share_path(path: str, pools_root: str | None = None, netdir: str | None = None) -> bool:
    """A shared folder must be inside a pool's mount, the folder for the server's own drive, or a connection's mount: nowhere else on the server, and never by a detour (..)."""
    pools_root = pools_root or C.POOLS
    netdir = netdir or NETDIR
    if not path.startswith("/") or ".." in path.split("/") or "\\" in path or any(c in path for c in "\n\r\t\x00\"'#;{}") or any(ord(c) < 32 or ord(c) == 127 for c in path):
        return False                                           # nothing that could end a line or add an option in smb.conf or /etc/exports
    if under(path, SYSTEM_SHARES) and path != SYSTEM_SHARES:
        return True
    for root, deep in ((pools_root, 2), (netdir, 1)):
        if under(path, root) and path != root:
            parts = path[len(root):].strip("/").split("/")
            if len(parts) >= deep and C.valid_id(parts[0]) and not (deep == 2 and parts[1].lower() == C.SUB):
                return True
    return False


# ---- shares: the two configuration files -------------------------------------------------------------------------------------------------------------
def smb_include_line() -> str:
    return f"include = {SMBYADO}    {MARK}"


def share_check(sh: dict) -> dict:
    """The share exactly as the helper will use it, or NetError. (The page checks too; the helper never trusts that.)"""
    out = {"id": sh.get("id") if C.valid_id(sh.get("id")) else None}
    if not out["id"]:
        raise NetError("That is not a share.")
    out["name"] = share_name(sh.get("name"))
    out["path"] = str(sh.get("path") or "")
    out["comment"] = re.sub(r"[^\w .,'()&+-]", "", str(sh.get("comment") or ""))[:80]
    out["smb"], out["nfs"] = bool(sh.get("smb")), bool(sh.get("nfs"))
    if not (out["smb"] or out["nfs"]):
        raise NetError("A share is opened over SMB, NFS or both.")
    out["ro"] = bool(sh.get("ro"))
    out["hidden"] = bool(sh.get("hidden"))
    out["guest"] = sh.get("guest") if sh.get("guest") in ("no", "ro", "rw") else "no"
    users, seen = [], set()
    for u in sh.get("users") or []:
        n = user_name(u.get("name") if isinstance(u, dict) else u)
        if n not in seen:
            seen.add(n)
            users.append({"name": n, "rw": bool(u.get("rw", True)) if isinstance(u, dict) else True})
    out["users"] = users
    if out["smb"] and out["guest"] == "no" and not users:
        raise NetError("Say who may open the share: add a person, or allow everyone on the network.")
    out["nfs_clients"] = [client(c) for c in (sh.get("nfs_clients") or [])]
    if out["nfs"] and not out["nfs_clients"]:
        raise NetError("Say which computers may use the NFS share (a network like 192.168.1.0/24, or one address).")
    out["nfs_squash"] = "root" if sh.get("nfs_squash") == "root" else "all"
    out["fix"] = bool(sh.get("fix"))
    return out


def smb_section(sh: dict) -> list[str]:
    L = [f"[{sh['name']}]", f"   # Yado One share {sh['id']}"]
    if sh.get("comment"):
        L.append(f"   comment = {sh['comment']}")
    L += [f"   path = {sh['path']}", f"   browseable = {'no' if sh.get('hidden') else 'yes'}"]
    if sh["guest"] != "no":
        L += ["   guest ok = yes", f"   read only = {'yes' if sh['ro'] or sh['guest'] == 'ro' else 'no'}"]
    else:
        rw = [u["name"] for u in sh["users"] if u["rw"]] if not sh["ro"] else []
        L += ["   guest ok = no", f"   valid users = {' '.join(u['name'] for u in sh['users'])}", "   read only = yes"]
        if rw:
            L.append(f"   write list = {' '.join(rw)}")
    L += [f"   force group = {GROUP}", "   create mask = 0660", "   directory mask = 2770", ""]
    return L


def smb_conf(shares: list[dict]) -> str:
    L = [MARK + ": written by the Storage page. Do not edit by hand; it is rewritten whenever a share changes.", "[global]", "   server min protocol = SMB2_10", "   map to guest = Bad User", ""]
    for sh in shares:
        if sh["smb"]:
            L += smb_section(sh) + [""]
    return "\n".join(L)


def exports_conf(shares: list[dict], uid, gid) -> str:
    L = [MARK + ": written by the Storage page. Do not edit by hand; it is rewritten whenever a share changes."]
    for sh in shares:
        if not sh["nfs"]:
            continue
        opts = ["ro" if sh["ro"] else "rw", "sync", "no_subtree_check"]
        opts += [f"all_squash,anonuid={uid},anongid={gid}"] if sh["nfs_squash"] == "all" else ["root_squash"]
        o = ",".join(opts)
        L.append(f"{sh['path'].replace(' ', chr(92) + '040')} " + " ".join(f"{c}({o})" for c in sh["nfs_clients"]))
    return "\n".join(L)


def sync_steps(state: dict) -> list[dict]:
    """Everything that makes the server's sharing match `state` = {"shares": [checked shares], "users": [{"name", "password"?}], "drop_users": [names]}. Safe to run again: it is a rewrite, not an edit."""
    shares = state["shares"]
    steps = [{"msg": "Make the group that shared folders belong to", "do": "ensure_group", "name": GROUP},
             {"msg": "Make the account NFS visitors act as", "do": "ensure_user", "name": NFSUSER, "nfs": True}]
    for u in state.get("users") or []:
        steps.append({"msg": f"Make the sharing user “{u['name']}”" + (" and set the password" if u.get("password") else ""), "do": "ensure_user", "name": u["name"], "password": u.get("password") or ""})
    for sh in shares:
        steps.append({"msg": f"Make the folder for “{sh['name']}” if it is not there", "do": "ensure_share_dir", "path": sh["path"]})
        if sh.get("fix"):
            steps.append({"msg": f"Let the sharing group change what is already in “{sh['name']}”", "do": "fix_perms", "path": sh["path"]})
    smb = [s for s in shares if s["smb"]]
    nfs = [s for s in shares if s["nfs"]]
    steps.append({"msg": "Write the Windows file sharing (Samba) settings", "do": "write", "path": SMBYADO, "content": smb_conf(shares), "mode": 0o644})
    steps.append({"msg": "Tell Samba to read them", "do": "smb_include"})
    if smb or state.get("drop_users"):
        steps += [{"msg": "Check the Samba settings", "argv": ["testparm", "-s", SMBCONF], "hide_output": True},
                  {"msg": "Start Samba, or make it read the new settings", "argv": ["systemctl", "reload-or-restart", "smbd"]},
                  {"msg": "Start Samba at every boot", "argv": ["systemctl", "enable", "smbd"], "tolerate": True}]
    steps.append({"msg": "Write the NFS export list", "do": "write_exports", "path": EXPORTS, "shares": shares, "mode": 0o644})
    if nfs:
        steps += [{"msg": "Publish the NFS exports", "argv": ["exportfs", "-ra"]},
                  {"msg": "Start NFS at every boot", "argv": ["systemctl", "enable", "--now", "nfs-server"], "tolerate": True}]
    else:
        steps.append({"msg": "Withdraw NFS exports", "argv": ["exportfs", "-ra"], "tolerate": True})
    for n in state.get("drop_users") or []:
        steps.append({"msg": f"Remove the sharing user “{n}” (their files are kept)", "do": "drop_user", "name": n})
    return steps


# ---- NAS: SMB, NFS and iSCSI -----------------------------------------------------------------------------------------------------------------------
def fstab_escape(s: str) -> str:
    return s.replace("\\", "\\134").replace(" ", "\\040")


def net_check(c: dict) -> dict:
    """A connection as the helper will use it: every value checked, the mount place chosen by us (never by the page)."""
    if c.get("kind") not in KINDS[:3]:
        raise NetError("That is not a kind of network storage this server can connect.")
    out = {"id": c.get("id"), "kind": c["kind"], "ro": bool(c.get("ro"))}
    if not C.valid_id(out["id"]):
        raise NetError("That is not a connection.")
    out["host"] = host_name(c.get("host"))
    if c["kind"] == "smb":
        out["share"] = remote_path(c.get("share"), "share name")
        if not out["share"] or "/" in out["share"].split("/", 1)[0]:
            raise NetError("Give the share's name on that server (the part after the server's name, like “backup”).")
        out["user"] = re.sub(r"[^\w.@\\$ -]", "", str(c.get("user") or ""))[:64]
        out["domain"] = re.sub(r"[^\w.-]", "", str(c.get("domain") or ""))[:64]
        out["password"] = str(c.get("password") or "")
        if "\n" in out["password"] or "\x00" in out["password"] or len(out["password"]) > 128:
            raise NetError("The password is on one line, up to 128 characters.")
        out["vers"] = c.get("vers") if c.get("vers") in ("", "3.1.1", "3.02", "3.0", "2.1", "2.0") else ""
    elif c["kind"] == "nfs":
        e = str(c.get("export") or "").strip()
        if not e.startswith("/") or len(e) > 240 or ".." in e.split("/") or not re.fullmatch(r"/[A-Za-z0-9 ._/+=,@~-]*", e):
            raise NetError("The NFS folder starts with a slash, like /volume1/shared.")
        out["export"] = e
        out["vers"] = c.get("vers") if c.get("vers") in ("", "4.2", "4.1", "4.0", "3") else ""
    else:
        out["portal"] = f"{out['host']}:{int(c.get('port') or 3260)}"
        iqn = str(c.get("iqn") or "").strip()
        if not re.fullmatch(r"(iqn\.\d{4}-\d{2}\.[a-z0-9.-]+(:[A-Za-z0-9._:-]{1,100})?|eui\.[0-9A-Fa-f]{16}|naa\.[0-9A-Fa-f]{16,32})", iqn):
            raise NetError("The target's name (IQN) looks like iqn.2005-10.org.freenas.ctl:backup.")
        out["iqn"] = iqn
        out["chap_user"] = re.sub(r"[^\w.@-]", "", str(c.get("chap_user") or ""))[:64]
        out["chap_password"] = str(c.get("chap_password") or "")
        if "\n" in out["chap_password"] or len(out["chap_password"]) > 255 or (out["chap_user"] and len(out["chap_password"]) < 12):
            raise NetError("A CHAP password is at least 12 characters (the iSCSI standard's minimum), on one line.")
    out["mount"] = mount_for(out["id"]) if c["kind"] != "iscsi" else ""
    return out


def fstab_line(c: dict) -> str:
    opts = ["_netdev", "nofail", "x-systemd.mount-timeout=30"]
    if c["ro"]:
        opts.append("ro")
    if c["kind"] == "smb":
        dev = fstab_escape(f"//{c['host']}/{c['share']}")
        opts += [f"credentials={SECRETS}/{c['id']}.cred", f"uid={C.OWNER}", f"gid={GROUP}", "file_mode=0660", "dir_mode=0770", "serverino", "iocharset=utf8"]
        if c["vers"]:
            opts.append(f"vers={c['vers']}")
        fs = "cifs"
    else:
        dev = fstab_escape(f"{c['host']}:{c['export']}")
        opts += ["hard", "timeo=600", "retrans=2"]
        if c["vers"]:
            opts.append(f"vers={c['vers']}")
        fs = "nfs"
    return f"{dev} {c['mount']} {fs} {','.join(opts)} 0 0    {MARK} connection {c['id']}"


def cred_text(c: dict) -> str:
    L = [f"username={c['user'] or 'guest'}", f"password={c['password']}"]
    if c.get("domain"):
        L.append(f"domain={c['domain']}")
    return "\n".join(L)


def net_steps(c: dict) -> list[dict]:
    if c["kind"] == "iscsi":
        p, t = c["portal"], c["iqn"]
        s = [{"msg": f"Look for the disks that {c['host']} offers", "argv": ["iscsiadm", "-m", "discovery", "-t", "sendtargets", "-p", p]}]
        if c.get("chap_user"):
            for k, v in (("node.session.auth.authmethod", "CHAP"), ("node.session.auth.username", c["chap_user"]), ("node.session.auth.password", c["chap_password"])):
                s.append({"msg": "Give it the login (CHAP)" if k.endswith("authmethod") else "Give it the login name" if k.endswith("username") else "Give it the password",
                          "argv": ["iscsiadm", "-m", "node", "-T", t, "-p", p, "-o", "update", "-n", k, "-v", v], "secret_arg": k.endswith("password")})
        s += [{"msg": "Connect again by itself at every start", "argv": ["iscsiadm", "-m", "node", "-T", t, "-p", p, "-o", "update", "-n", "node.startup", "-v", "automatic"]},
              {"msg": "Log in to the disk", "argv": ["iscsiadm", "-m", "node", "-T", t, "-p", p, "--login"]},
              {"msg": "Wait for the system to show the new disk", "argv": ["udevadm", "settle", "--timeout=30"], "tolerate": True}]
        return s
    s = [{"msg": "Make the group that shared folders belong to", "do": "ensure_group", "name": GROUP}] if c["kind"] == "smb" else []
    s.append({"msg": "Make the folder it will appear in", "do": "mkdir_mount", "path": c["mount"]})
    if c["kind"] == "smb":
        s.append({"msg": "Keep the login where only the server's administrator can read it", "do": "write", "path": f"{SECRETS}/{c['id']}.cred", "content": cred_text(c), "mode": 0o600, "secret": True})
    s += [{"msg": "Add it to /etc/fstab, so it is connected at every start", "do": "fstab_line", "path": c["mount"], "line": fstab_line(c)},
          {"msg": "Connect it", "argv": ["mount", c["mount"]]}]
    return s


def net_off_steps(c: dict) -> list[dict]:
    if c["kind"] == "iscsi":
        p, t = c["portal"], c["iqn"]
        return [{"msg": "Log out of the disk", "argv": ["iscsiadm", "-m", "node", "-T", t, "-p", p, "--logout"], "tolerate": True},
                {"msg": "Forget it, so it does not connect at the next start", "argv": ["iscsiadm", "-m", "node", "-T", t, "-p", p, "-o", "delete"], "tolerate": True}]
    s = [{"msg": "Disconnect it", "argv": ["umount", c["mount"]]},
         {"msg": "Take it out of /etc/fstab", "do": "fstab_del", "path": c["mount"]}]
    if c["kind"] == "smb":
        s.append({"msg": "Delete the saved login", "do": "rm", "path": f"{SECRETS}/{c['id']}.cred"})
    s.append({"msg": "Remove its folder", "do": "rmdir_mount", "path": c["mount"]})
    return s


# ---- cloud: rclone mounted by systemd ----------------------------------------------------------------------------------------------------------------
def cloud_check(c: dict) -> dict:
    """A cloud connection as the helper will use it. `section` = {"type", "options"} is the rclone settings the page built from the platform's form; every name and value is checked here."""
    cid = c.get("id")
    if not C.valid_id(cid):
        raise NetError("That is not a connection.")
    sec = c.get("section") or {}
    typ = str(sec.get("type") or "")
    if typ not in RCLONE_TYPES:
        raise NetError("That kind of cloud storage is not one this server can connect.")
    opts, obscure = {}, []
    for k, v in (sec.get("options") or {}).items():
        v = str(v)
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,60}", str(k)) or "\n" in v or "\r" in v or "\x00" in v or len(v) > 8192:
            raise NetError("A cloud setting is not valid.")
        opts[str(k)] = v
    for k in sec.get("obscure") or []:
        if k in opts:
            obscure.append(k)
    cache = c.get("cache") if c.get("cache") in ("off", "writes", "full") else "writes"
    gb = max(1, min(int(c.get("cache_gb") or 10), 2000))
    return {"id": cid, "kind": "cloud", "name": re.sub(r"[^\w .-]", "", str(c.get("name") or "cloud"))[:40] or "cloud", "type": typ, "options": opts, "obscure": obscure,
            "path": ("/" if typ == "sftp" and str(c.get("path") or "").strip().startswith("/") else "") + remote_path(c.get("path"), "bucket or folder"), "ro": bool(c.get("ro")), "cache": cache, "cache_gb": gb, "mount": mount_for(cid)}


def rclone_conf(c: dict, obscured: dict | None = None, mask=False) -> str:
    L = ["[yado]", f"type = {c['type']}"]
    for k, v in c["options"].items():
        if k in c["obscure"] and obscured is not None and k in obscured:
            v = obscured[k]
        if mask and (k in c["obscure"] or re.search(r"secret|key|pass|token|credential|sas", k)):
            v = "********"
        L.append(f"{k} = {v}")
    return "\n".join(L)


def unit_name(cid: str) -> str:
    return f"yado-cloud-{cid}.service"


def cloud_unit(c: dict, gid: int | str = GROUP, uid: int | str = 0) -> str:
    mode = {"off": "off", "writes": "writes", "full": "full"}[c["cache"]]
    # The files on the mount must be owned by the user Yado One runs as (vmos), not root -- the vmos service is what writes backups and archives
    # here, and with --uid 0 it could only reach them through the group, so creating a new folder like backuparchives/ failed with Permission
    # denied. The NAS (cifs) mount already uses uid=vmos for exactly this reason; the cloud mount now matches it.
    args = ["/usr/bin/rclone", "mount", f"yado:{c['path']}", c["mount"], "--config", f"{RCLONE_DIR}/{c['id']}.conf", "--allow-other", "--uid", str(uid), "--gid", str(gid), "--umask", "007",
            "--vfs-cache-mode", mode, "--cache-dir", f"{CACHE}/{c['id']}", "--vfs-cache-max-size", f"{c['cache_gb']}G", "--vfs-cache-max-age", "24h", "--dir-cache-time", "2m",
            "--poll-interval", "1m", "--contimeout", "20s", "--timeout", "1m", "--retries", "5", "--low-level-retries", "10"]
    if c["ro"]:
        args.append("--read-only")
    return "\n".join(["[Unit]", f"Description=Yado One cloud storage {c['name']} ({c['id']})", "After=network-online.target", "Wants=network-online.target", "",
                      "[Service]", "Type=notify", f"ExecStartPre=/bin/mkdir -p {c['mount']} {CACHE}/{c['id']}", "ExecStart=" + " ".join(shlex.quote(a) for a in args),
                      f"ExecStopPost=-/bin/fusermount3 -uz {c['mount']}", "Restart=on-failure", "RestartSec=15", "",
                      "[Install]", "WantedBy=multi-user.target", ""])


def cloud_steps(c: dict) -> list[dict]:
    u = unit_name(c["id"])
    return [{"msg": "Make the group that shared folders belong to", "do": "ensure_group", "name": GROUP},
            {"msg": "Keep the account's keys where only the server's administrator can read them", "do": "write_rclone", "path": f"{RCLONE_DIR}/{c['id']}.conf", "conf": c, "mode": 0o600, "secret": True},
            {"msg": "Make the service that keeps it connected", "do": "write_unit", "path": f"{UNITDIR}/{u}", "conf": c, "mode": 0o644},
            {"msg": "Reload systemd", "argv": ["systemctl", "daemon-reload"]},
            {"msg": "Connect it now, and at every start", "argv": ["systemctl", "enable", "--now", u]},
            {"msg": "Wait until the cloud storage answers", "do": "wait_mount", "path": c["mount"], "unit": u, "seconds": 45}]


def cloud_off_steps(c: dict) -> list[dict]:
    u = unit_name(c["id"])
    return [{"msg": "Disconnect it and stop it starting again", "argv": ["systemctl", "disable", "--now", u], "tolerate": True},
            {"msg": "Make sure the folder is let go", "argv": ["fusermount3", "-uz", c["mount"]], "tolerate": True},
            {"msg": "Delete the service and the saved keys", "do": "rm_many", "paths": [f"{UNITDIR}/{u}", f"{RCLONE_DIR}/{c['id']}.conf"]},
            {"msg": "Reload systemd", "argv": ["systemctl", "daemon-reload"]},
            {"msg": "Delete the files kept for speed", "do": "rm_tree", "path": f"{CACHE}/{c['id']}"},
            {"msg": "Remove its folder", "do": "rmdir_mount", "path": c["mount"]}]


def test_argv(path: str, conf: str) -> list[str]:
    return ["rclone", "lsf", f"yado:{path}", "--config", conf, "--max-depth", "1", "--contimeout", "15s", "--timeout", "30s", "--retries", "1", "--low-level-retries", "1", "--max-backlog", "50"]


# ---- showing a step to the person ----------------------------------------------------------------------------------------------------------------
def show(step: dict) -> str:
    """One step as the command the person could type, secrets hidden."""
    if step.get("argv"):
        a = list(step["argv"])
        if step.get("secret_arg"):
            a[-1] = "********"
        return " ".join(shlex.quote(x) for x in a)
    d = step.get("do")
    if d in ("write", "write_rclone"):
        body = step.get("content") if d == "write" else rclone_conf(step["conf"], mask=True)
        if step.get("secret") and d == "write":
            body = re.sub(r"(?m)^password=.*$", "password=********", body)
        return f"# write {step['path']}\n{body}"
    if d == "fstab_line":
        return f"# add to /etc/fstab\n{step['line']}"
    if d == "ensure_group":
        return f"groupadd -f {step['name']}"
    if d == "ensure_user":
        return f"useradd -M -N -g {GROUP} -s /usr/sbin/nologin {step['name']}" + ("\nsmbpasswd -a -s " + step["name"] + "   # the password is read from standard input" if step.get("password") else "")
    if d == "ensure_share_dir":
        return f"mkdir -p {shlex.quote(step['path'])}   # new folders: chown root:{GROUP}, chmod 2770"
    if d == "fix_perms":
        return f"chgrp -R {GROUP} {shlex.quote(step['path'])} && chmod -R g+rwX {shlex.quote(step['path'])}"
    if d == "smb_include":
        return f"# make sure {SMBCONF} contains the line:  {smb_include_line()}"
    if d == "write_exports":
        return f"# write {step['path']}\n{exports_conf(step['shares'], '<the NFS account id>', '<the sharing group id>')}"
    if d == "write_unit":
        return f"# write {step['path']}\n{cloud_unit(step['conf'])}"
    if d == "drop_user":
        return f"smbpasswd -x {step['name']} && userdel {step['name']}"
    if d == "mkdir_mount":
        return f"mkdir -p {step['path']} && chattr +i {step['path']}"
    if d in ("fstab_del",):
        return f"# remove the line for {step['path']} from /etc/fstab"
    if d == "rmdir_mount":
        return f"chattr -i {step['path']} && rmdir {step['path']}"
    if d == "rm":
        return f"rm -f {shlex.quote(step['path'])}"
    if d == "rm_many":
        return "rm -f " + " ".join(shlex.quote(p) for p in step["paths"])
    if d == "rm_tree":
        return f"rm -rf {shlex.quote(step['path'])}"
    if d == "wait_mount":
        return f"# wait up to {step['seconds']} seconds for {step['path']} to be mounted ({step['unit']})"
    return step.get("msg", "")
