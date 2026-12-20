"""What to type on another computer: the address of a share on this server, a NAS or file server's address written every way people write it, and the commands for each operating system.
Only text is made here. Passwords are never put in a command: where one is needed the command asks for it (or the text says “<password>”)."""
from __future__ import annotations

import re


def _s(title, text="", cmd=""):
    return {"title": title, "text": text, "cmd": cmd}


def _mnt(name):
    return re.sub(r"[^A-Za-z0-9_-]", "-", name).lower() or "share"


def share_urls(sh, host):
    """The share's address in each way it is written. `host` is the name or address of this server as the other computer sees it."""
    out = {}
    if sh.get("smb"):
        out["smb_windows"] = f"\\\\{host}\\{sh['name']}"
        out["smb_url"] = f"smb://{host}/{sh['name']}"
    if sh.get("nfs"):
        out["nfs"] = f"{host}:{sh['path']}"
        out["nfs_url"] = f"nfs://{host}{sh['path']}"
    return out


def share_guide(sh, os_name, host, user="", ro=None):
    """Steps for opening this share from a computer running linux, windows, macos or freebsd; both SMB and NFS where the share has them."""
    os_name = os_name if os_name in ("linux", "windows", "macos", "freebsd") else "linux"
    name, mnt = sh["name"], _mnt(sh["name"])
    guest = sh.get("guest", "no") != "no"
    user = user or ((sh.get("users") or [{}])[0].get("name") if sh.get("users") else "") or "<user>"
    ro = bool(sh.get("ro")) if ro is None else ro
    out = []
    if sh.get("smb"):
        if os_name == "windows":
            if guest:
                out.append(_s("Allow open (guest) sharing", "Windows 10 and 11 refuse shares that ask for no sign-in until you allow it once. Run this in PowerShell as an administrator.",
                              "Set-SmbClientConfiguration -EnableInsecureGuestLogons $true -Force"))
            out.append(_s("In File Explorer", "Click the address bar, type the address, press Enter" + ("." if guest else f", and sign in as {user} when asked (tick “Remember my credentials”)."),
                          f"\\\\{host}\\{name}"))
            out.append(_s("As a drive letter (S:)", "In Command Prompt" + ("." if guest else ": it asks for the password."),
                          f"net use S: \\\\{host}\\{name}" + ("" if guest else f" /user:{user} *") + " /persistent:yes"))
            out.append(_s("Or in PowerShell", "", f"New-SmbMapping -LocalPath S: -RemotePath \\\\{host}\\{name} -Persistent $true" + ("" if guest else f" -UserName {user}")))
        elif os_name == "macos":
            out.append(_s("In Finder", "Go → Connect to Server (⌘K), type the address, press Connect" + ("; choose Guest." if guest else f", then sign in as {user}."), f"smb://{host}/{name}"))
            out.append(_s("In Terminal", "Mounts it in a folder you choose.", f"mkdir -p ~/{mnt}\nmount_smbfs //{'guest' if guest else user}@{host}/{name} ~/{mnt}"))
        elif os_name == "freebsd":
            out.append(_s("Mount it", "", f"mkdir -p /mnt/{mnt}\nmount_smbfs -I {host} //{'guest' if guest else user}@{host}/{name} /mnt/{mnt}"))
        else:
            out.append(_s("Install the tools", "", "sudo apt install cifs-utils"))
            opts = "guest" if guest else f"username={user}"
            out.append(_s("Mount it", "Files you make belong to your own user. It asks for the password" + ("." if guest else "."),
                          f"sudo mkdir -p /mnt/{mnt}\nsudo mount -t cifs //{host}/{name} /mnt/{mnt} -o {opts},uid=$(id -u),gid=$(id -g),vers=3.0" + (",ro" if ro else "")))
            if not guest:
                out.append(_s("Keep it connected after a restart", "Put the password in a file only you can read, then add one line to /etc/fstab.",
                              f"printf 'username={user}\\npassword=<password>\\n' | sudo tee /etc/yado-{mnt}.cred && sudo chmod 600 /etc/yado-{mnt}.cred\n"
                              f"echo '//{host}/{name} /mnt/{mnt} cifs credentials=/etc/yado-{mnt}.cred,uid=1000,gid=1000,vers=3.0,_netdev,nofail 0 0' | sudo tee -a /etc/fstab"))
            out.append(_s("Open it in a file manager", "Most Linux file managers open the address directly.", f"smb://{host}/{name}"))
    if sh.get("nfs"):
        p = sh["path"]
        if os_name == "windows":
            out.append(_s("NFS on Windows (Pro, Enterprise and Server only)", "Turn on “Services for NFS → Client for NFS” in Windows Features. Home editions do not have it: use the SMB way above.",
                          f"mount -o anon,nolock \\\\{host}{p.replace('/', chr(92))} N:"))
        elif os_name == "macos":
            out.append(_s("Mount over NFS", "macOS needs “resvport” for servers like this one.", f"sudo mkdir -p /Volumes/{mnt}\nsudo mount -t nfs -o resvport,nfsvers=4 {host}:{p} /Volumes/{mnt}"))
        elif os_name == "freebsd":
            out.append(_s("Mount over NFS", "", f"mkdir -p /mnt/{mnt}\nmount -t nfs -o nfsv4 {host}:{p} /mnt/{mnt}"))
        else:
            out.append(_s("Install the tools", "", "sudo apt install nfs-common"))
            out.append(_s("Mount over NFS", "Everything you make appears owned by one account on the server, whoever you are here (that is how this share is set up)." if sh.get("nfs_squash") != "root" else "",
                          f"sudo mkdir -p /mnt/{mnt}\nsudo mount -t nfs4 {host}:{p} /mnt/{mnt}"))
            out.append(_s("Keep it connected after a restart", "", f"echo '{host}:{p} /mnt/{mnt} nfs4 defaults,_netdev,nofail 0 0' | sudo tee -a /etc/fstab"))
        out.append(_s("Allowed computers", "Only these may connect over NFS: " + ", ".join(sh.get("nfs_clients") or ["none"]) + ". Add yours on the share's page if it is not in the list."))
    return out


def nas_urls(c):
    """A connection written every way it is written, so the person can check it against the NAS's own screen."""
    k = c["kind"]
    if k == "smb":
        return {"Windows": f"\\\\{c['host']}\\{c['share'].replace('/', chr(92))}", "macOS and Linux": f"smb://{c['host']}/{c['share']}"}
    if k == "nfs":
        return {"Linux and macOS": f"{c['host']}:{c['export']}", "As a link": f"nfs://{c['host']}{c['export']}"}
    if k == "iscsi":
        return {"Portal": f"{c['host']}:{c.get('port') or 3260}", "Target": c.get("iqn", "")}
    return {}
