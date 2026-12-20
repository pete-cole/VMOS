"""Cloud storage, the part that knows each platform: what to show the person (the picker and each platform's steps), how to turn the filled-in form into a connection the root helper can make, and how to attach the same storage from inside a machine.

Nothing here talks to the Internet or to the disk; the helper makes the connection and the manager keeps the records. `PLATFORMS` is the catalog (cloudcat.py, cloudcat2.py)."""
from __future__ import annotations

import json
import re
from copy import deepcopy

from . import cloudcat, cloudcat2
from . import netcmds as N

PLATFORMS = {p["id"]: p for p in cloudcat.CATALOG + cloudcat2.CATALOG}
GROUPS = cloudcat.GROUPS

# What an rclone block pasted from the person's own computer may set. Anything else (a file on this server to read, a command to run, an address to send the login to) is refused,
# so a pasted block can carry a sign-in and a few harmless choices, nothing more.
PASTE_KEYS = {"token", "client_id", "client_secret", "drive_id", "drive_type", "team_drive", "scope", "root_folder_id", "region", "hostname", "device", "mountpoint", "user", "pass", "version", "access_scopes",
              "shared_with_me", "impersonate", "auth_url", "token_url", "access_token", "username", "password", "2fa", "library", "encoding", "provider"}
SECRET_WORDS = re.compile(r"secret|key|pass|token|credential|sas|2fa", re.I)
ONE_LINE = re.compile(r"[\r\n\x00]")
MAX_FIELD = 8192


class CloudError(ValueError):
    """Something in what the person filled in is wrong; the text says what, in plain words."""


# ---- what the page shows ---------------------------------------------------------------------------------------------------------------------
def summaries() -> dict:
    """The picker: groups with their platforms (name and one line each). Nothing secret and nothing long."""
    out = []
    for gid, title, blurb in GROUPS:
        plats = [{"id": p["id"], "name": p["name"], "blurb": p["blurb"], "kind": p["kind"], "tags": p["tags"], "paste": p["paste"]} for p in PLATFORMS.values() if p["group"] == gid]
        if gid == "protocols":
            plats.append({"id": "nas", "name": "A NAS or file server (SMB, NFS or iSCSI)", "blurb": "Synology, QNAP, TrueNAS, Windows or Linux file servers on your network. It opens the NAS connection page.", "kind": "nas", "tags": ["nas", "smb", "nfs", "iscsi", "synology", "qnap", "truenas"], "paste": False})
        out.append({"id": gid, "title": title, "blurb": blurb, "platforms": plats})
    return {"groups": out, "count": len(PLATFORMS)}


def platform(pid: str) -> dict:
    p = PLATFORMS.get(str(pid))
    if not p:
        raise CloudError("That cloud service is not in the list.")
    return p


def detail(pid: str) -> dict:
    """Everything the wizard shows for one platform: the steps in the cloud, the form, the notes, and which ways there are to use it afterwards."""
    p = deepcopy(platform(pid))
    p["group_title"] = next((t for g, t, _ in GROUPS if g == p["group"]), "")
    p["uses"] = {"share": True, "machine": True, "volumes": p["kind"] in ("smb", "nfs"), "vm_direct": True}
    p["needs"] = ["rclone", "fuse3"] if p["kind"] == "rclone" else ["cifs-utils"] if p["kind"] == "smb" else ["nfs-common"]
    p["fields"] = [{**f, "required": bool(f["required"]) and not any(f["key"] in grp for grp in p["one_of"])} for f in p["fields"]]
    return p


# ---- turning the form into a connection -------------------------------------------------------------------------------------------------------
def _clean(f: dict, raw) -> str:
    v = "" if raw is None else str(raw)
    if f["kind"] != "textarea":
        v = v.strip()
        if ONE_LINE.search(v):
            raise CloudError(f"“{f['label']}” is on one line.")
    else:
        v = v.replace("\r\n", "\n").replace("\r", "\n").strip()
        if "\x00" in v:
            raise CloudError(f"“{f['label']}” has a character that is not allowed.")
    if len(v) > MAX_FIELD:
        raise CloudError(f"“{f['label']}” is too long.")
    if f["kind"] == "select" and v and v not in [o[0] for o in f["options"]]:
        raise CloudError(f"Choose one of the choices for “{f['label']}”.")
    if f["kind"] == "number" and v and not v.isdigit():
        raise CloudError(f"“{f['label']}” is a number.")
    return v


def _json_compact(v: str) -> str:
    try:
        d = json.loads(v)
    except ValueError:
        raise CloudError("That is not the JSON file Google gave you. Open the downloaded file in a text editor, select everything and paste it.") from None
    if not isinstance(d, dict) or d.get("type") != "service_account" or not d.get("private_key"):
        raise CloudError("That JSON is not a service account key (it should say \"type\": \"service_account\" and hold a private_key).")
    return json.dumps(d, separators=(",", ":"))


def _pem(v: str) -> str:
    m = re.fullmatch(r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)\s*(.+?)\s*(-----END [A-Z0-9 ]*PRIVATE KEY-----)", v, re.S)
    if not m:
        raise CloudError("A private key starts with -----BEGIN … PRIVATE KEY----- and ends with -----END … PRIVATE KEY-----. Paste the whole file, including both lines.")
    if "ENCRYPTED" in m[1] or "Proc-Type: 4,ENCRYPTED" in v:
        raise CloudError("That key is protected by a passphrase. Make a key without one for Yado One (ssh-keygen -N '').")
    body = "\n".join(x.strip() for x in m[2].splitlines() if x.strip())
    return f"{m[1]}\n{body}\n{m[3]}".replace("\n", "\\n")


def parse_config(text: str, allowed: str) -> dict:
    """The block `rclone config show` prints, as {key: value}. One section only, of the right kind, with only the keys a sign-in needs."""
    sections, cur = [], None
    for line in str(text or "").replace("\r\n", "\n").split("\n"):
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        m = re.fullmatch(r"\[([^\]]{1,40})\]", line)
        if m:
            cur = {"name": m[1], "opts": {}}
            sections.append(cur)
            continue
        if cur is None:
            continue
        k, sep, v = line.partition("=")
        if not sep:
            raise CloudError("That does not look like what rclone prints. It should be lines like “type = drive” and “token = {…}”.")
        cur["opts"][k.strip()] = v.strip()
    if not sections:
        raise CloudError("Paste the block that starts with [yado] (the output of “rclone config show yado”).")
    if len(sections) > 1:
        raise CloudError("There is more than one block. Run “rclone config show yado” (with the name yado) so that only one is printed.")
    o = sections[0]["opts"]
    typ = o.pop("type", "")
    if typ != allowed:
        raise CloudError(f"That block is for “{typ or 'something else'}”, not “{allowed}”. In rclone config, choose “{allowed}” from the list.")
    out = {}
    for k, v in o.items():
        if not re.fullmatch(r"[a-z0-9_]{1,60}", k) or k not in PASTE_KEYS:
            raise CloudError(f"The setting “{k}” is not one Yado One takes from a pasted block. Remove that line, or run rclone config again and accept the defaults.")
        if ONE_LINE.search(v) or len(v) > MAX_FIELD:
            raise CloudError(f"The value of “{k}” is not valid.")
        out[k] = v
    if not out.get("token") and not out.get("pass") and not out.get("access_token"):
        raise CloudError("That block has no sign-in in it (no “token = …” line). Finish signing in with rclone config first, then show it again.")
    return out


def build_conn(pid: str, values: dict, ro: bool = False) -> dict:
    """What the page filled in -> what the manager keeps and the helper uses.
    cloud: {"kind": "cloud", "section": {"type", "options", "obscure"}, "path"}; smb / nfs: the NAS fields. `public` is every value that is not a secret (to fill the form again later)."""
    p = platform(pid)
    values = values or {}
    got, public = {}, {}
    for f in p["fields"]:
        got[f["key"]] = _clean(f, values.get(f["key"]))
    for f in p["fields"]:
        v = got[f["key"]]
        if not v and f["default"] and not f["required"]:
            got[f["key"]] = v = f["default"]
        if f["required"] and not v and not any(f["key"] in grp for grp in p["one_of"]):
            raise CloudError(f"Fill in “{f['label']}”.")
    for grp in p["one_of"]:
        if not any(got.get(k) for k in grp):
            names = " or ".join("“" + next(f["label"] for f in p["fields"] if f["key"] == k) + "”" for k in grp)
            raise CloudError(f"Fill in {names}.")
    for f in p["fields"]:
        if not f["secret"] and f["kind"] != "textarea" and got[f["key"]]:
            public[f["key"]] = got[f["key"]]
    secret_keys = [f["key"] for f in p["fields"] if f["secret"] and got[f["key"]]]
    if p["kind"] == "smb":
        for need in ("host", "share"):
            if not got.get(need):
                raise CloudError("Fill in the server and the share name.")
        return {"platform": pid, "kind": "smb", "host": got["host"], "share": got["share"], "user": got.get("user", ""), "password": got.get("password", ""), "vers": p["nas"].get("vers", ""),
                "ro": bool(ro), "public": public, "secret_keys": secret_keys}
    if p["kind"] == "nfs":
        return {"platform": pid, "kind": "nfs", "host": got["host"], "export": got.get("export") or p["nas"].get("export", "/"), "vers": p["nas"].get("vers", ""), "ro": bool(ro), "public": public, "secret_keys": secret_keys}
    opts = {k: str(v) for k, v in p["const"].items()}
    obscure = []
    if p["paste"]:
        pasted = parse_config(got.get("config", ""), p["type"])
        for k, v in pasted.items():
            opts[k] = v
        secret_keys = ["config"]
    for f in p["fields"]:
        v = got[f["key"]]
        if not f["opt"] or not v:
            continue
        if f.get("transform") == "json":
            v = _json_compact(v)
        elif f.get("transform") == "pem":
            v = _pem(v)
        opts[f["opt"]] = v
        if f["obscure"]:
            obscure.append(f["opt"])
    parts = [x for x in (got.get("bucket", ""), got.get("prefix", "")) if x]
    path = "/".join(x.strip("/") for x in parts) if parts else ""
    if p["type"] == "sftp" and got.get("prefix", "").startswith("/") and not got.get("bucket"):
        path = "/" + got["prefix"].strip("/") if got["prefix"].strip("/") else "/"
    if p["type"] == "sftp" and path == "/":
        path = ""
    try:
        N.remote_path(path, "folder")
    except N.NetError as e:
        raise CloudError(str(e)) from None
    return {"platform": pid, "kind": "cloud", "section": {"type": p["type"], "options": opts, "obscure": obscure}, "path": path, "ro": bool(ro), "public": public, "secret_keys": secret_keys}


def masked(section: dict) -> list[dict]:
    """The settings as the page may show them later: names and values, with every secret hidden."""
    out = [{"key": "type", "value": section["type"]}]
    for k, v in section["options"].items():
        out.append({"key": k, "value": "••••••••" if (k in section["obscure"] or SECRET_WORDS.search(k)) else v})
    return out


# ---- attaching the same storage from inside a machine --------------------------------------------------------------------------------------
def _placeholder(f: dict) -> str:
    return f"<{f['label'].lower()}>"


def _env_pairs(p: dict, values: dict) -> list[tuple[str, str, bool, bool]]:
    """(rclone setting, value, is a placeholder, needs obscuring) for every setting that an environment variable can carry."""
    pairs = [("type", p["type"], False, False)]
    for k, v in p["const"].items():
        pairs.append((k, str(v), False, False))
    for f in p["fields"]:
        if not f["opt"]:
            continue
        given = str((values or {}).get(f["key"]) or "").strip()
        if f["secret"] or not given:
            if not f["required"] and not given and not f["secret"]:
                continue
            if f.get("transform") in ("json", "pem"):
                pairs.append(("key_file" if f["transform"] == "pem" else "service_account_file", "<path to the key file you saved>", True, False))
                continue
            pairs.append((f["opt"], _placeholder(f), True, f["obscure"]))
        else:
            pairs.append((f["opt"], given, False, f["obscure"]))
    return pairs


def vm_guide(pid: str, values: dict, os_name: str) -> list[dict]:
    """Steps for attaching this storage directly from inside a machine of the given kind (linux, windows, macos), with this platform's own tool when it has one. Secrets are always shown as <placeholders>:
    the person types their own, because Yado One never shows a saved key again."""
    p = platform(pid)
    os_name = os_name if os_name in ("linux", "windows", "macos") else "linux"
    out = []
    if p["kind"] == "rclone":
        v = values or {}
        pre = str(v.get("prefix") or "").strip()
        parts = [x for x in (str(v.get("bucket") or "").strip().strip("/"), pre.strip("/")) if x]
        remote = "yado:" + ("/" if p["type"] == "sftp" and pre.startswith("/") else "") + "/".join(parts)
        pairs = _env_pairs(p, values) if not p["paste"] else []
        if os_name == "linux":
            out.append({"title": "Install rclone and FUSE", "text": "Ubuntu's own rclone is old: if “rclone version” shows anything older than 1.60, use the install script from rclone.org instead.",
                        "cmd": "sudo apt install rclone fuse3\n# newer: curl https://rclone.org/install.sh | sudo bash"})
            if p["paste"]:
                out.append({"title": "Give it the sign-in", "text": "Put the [yado] block you copied from your own computer into rclone's file on this machine.", "cmd": "mkdir -p ~/.config/rclone\nnano ~/.config/rclone/rclone.conf   # paste the [yado] block, save"})
            else:
                out.append({"title": "Describe the storage (this session only)", "text": "These lines set rclone up for the current shell without writing a file. Replace each <…> with your own value.",
                            "cmd": "\n".join(f"export RCLONE_CONFIG_YADO_{k.upper()}=" + (f"$(rclone obscure '{v}')" if ob else f"'{v}'" if re.search(r"[<> ]", v) else v) for k, v, ph, ob in pairs)})
            out.append({"title": "Mount it", "text": "Files appear in ~/cloud. “writes” keeps a copy of files being written until they are uploaded; use “full” if programs need to read the same file many times.",
                        "cmd": f"mkdir -p ~/cloud\nrclone mount {remote} ~/cloud --vfs-cache-mode writes --daemon\nls ~/cloud"})
            out.append({"title": "Disconnect", "text": "", "cmd": "fusermount3 -u ~/cloud"})
        elif os_name == "windows":
            out.append({"title": "Install rclone and WinFsp", "text": "WinFsp lets Windows show the storage as a drive letter. Open PowerShell as an administrator.", "cmd": "winget install Rclone.Rclone WinFsp.WinFsp"})
            if p["paste"]:
                out.append({"title": "Give it the sign-in", "text": "Paste the [yado] block you copied from your own computer at the end of rclone's file.", "cmd": "notepad $env:APPDATA\\rclone\\rclone.conf"})
            else:
                out.append({"title": "Describe the storage (this window only)", "text": "Replace each <…> with your own value.",
                            "cmd": "\n".join(f"$env:RCLONE_CONFIG_YADO_{k.upper()} = " + (f"(rclone obscure '{v}')" if ob else f"'{v}'") for k, v, ph, ob in pairs)})
            out.append({"title": "Mount it as drive Z:", "text": "Leave the window open while you use it, or add --daemon-like behaviour with a scheduled task or NSSM.", "cmd": f"rclone mount {remote} Z: --vfs-cache-mode writes"})
            out.append({"title": "Disconnect", "text": "", "cmd": "Press Ctrl+C in that window."})
        else:
            out.append({"title": "Install rclone", "text": "Homebrew's rclone cannot mount on macOS. Use the official download, then mount through NFS (no extra drivers) or macFUSE.", "cmd": "curl https://rclone.org/install.sh | sudo bash"})
            if p["paste"]:
                out.append({"title": "Give it the sign-in", "text": "Paste the [yado] block you copied from your own computer.", "cmd": "mkdir -p ~/.config/rclone\nnano ~/.config/rclone/rclone.conf"})
            else:
                out.append({"title": "Describe the storage (this Terminal only)", "text": "Replace each <…> with your own value.",
                            "cmd": "\n".join(f"export RCLONE_CONFIG_YADO_{k.upper()}=" + (f"$(rclone obscure '{v}')" if ob else f"'{v}'" if re.search(r"[<> ]", v) else v) for k, v, ph, ob in pairs)})
            out.append({"title": "Mount it", "text": "nfsmount needs rclone 1.65 or newer and no extra software.", "cmd": f"mkdir -p ~/cloud\nrclone nfsmount {remote} ~/cloud --vfs-cache-mode writes --daemon\nls ~/cloud"})
            out.append({"title": "Disconnect", "text": "", "cmd": "umount ~/cloud"})
    for n in p["native"]:
        if n["os"] in (os_name, "any"):
            out.append({"title": n["title"], "text": n["text"], "cmd": n["cmd"]})
    if p["kind"] in ("smb", "nfs") and not any(n["os"] == os_name for n in p["native"]):
        out.append({"title": "Connect from inside the machine", "text": "Use the same address, share and login that you gave Yado One; the section “Share it” shows the easier way through this server.", "cmd": ""})
    return out
