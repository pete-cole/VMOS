"""Making the Yado One apps for Windows and Ubuntu on this server, from pieces that can all be checked.

What goes in: Electron (the program that shows a web page in a window of its own), exactly the version and SHA-256 written in desktopapp/runtime.json, which is only used
after its hash matches; the small program in desktopapp/app (the part that pins this server's certificate, keeps every other address out and updates itself); and one file
that only this server can write, yado-server.json: this server's addresses, the authority its certificate comes from, and the key its update notices are signed with.
What comes out: a Windows installer (.exe, made with NSIS, for the person who runs it, no administrator needed) and an Ubuntu package (.deb). Nothing is downloaded by the app
builds except Electron itself, nothing from npm is run, and nothing large lives in the repository.

Electron has switches ("fuses") baked into its program file. The ones that let any program that can run it behave as plain Node.js, or take options from the environment, are turned off here."""
from __future__ import annotations

import hashlib
import json
import mmap
import os
import shutil
import stat
import subprocess
import zipfile
from pathlib import Path

HERE = Path(__file__).with_name("desktopapp")
SENTINEL = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"
# fuse positions in Electron's wire format version 1 (the first is the first byte after the length)
FUSES = {"RunAsNode": 0, "EnableCookieEncryption": 1, "EnableNodeOptionsEnvironmentVariable": 2, "EnableNodeCliInspectArguments": 3, "GrantFileProtocolExtraPrivileges": 7}
FUSE_WANT = {"RunAsNode": b"0", "EnableCookieEncryption": b"1", "EnableNodeOptionsEnvironmentVariable": b"0", "EnableNodeCliInspectArguments": b"0", "GrantFileProtocolExtraPrivileges": b"0"}
APP_FILES = ("package.json", "main.js", "guard.js", "updater.js", "preload.js", "start.html", "icon.png", "icon.ico")
DEB_DEPENDS = ("libgtk-3-0 | libgtk-3-0t64, libnotify4, libnss3, libnspr4, libxss1, libxtst6, xdg-utils, libatspi2.0-0 | libatspi2.0-0t64, libuuid1, libsecret-1-0, "
               "libasound2 | libasound2t64, libgbm1, libxkbcommon0, libcups2 | libcups2t64, libatk1.0-0 | libatk1.0-0t64, libatk-bridge2.0-0 | libatk-bridge2.0-0t64, libdbus-1-3, "
               "libxcomposite1, libxdamage1, libxfixes3, libxrandr2, libxext6, pkexec | policykit-1, python3, python3-cryptography")


class BuildError(RuntimeError):
    pass


def runtime() -> dict:
    return json.loads((HERE / "runtime.json").read_text())


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def source_hash() -> str:
    """One number for everything this build is made from, so that a change to any of it (the app, the installer scripts, Electron's version) is noticed and the apps are made again."""
    h = hashlib.sha256()
    for p in sorted(HERE.rglob("*")):
        if p.is_file() and "test" not in p.relative_to(HERE).parts and p.suffix != ".pyc":
            h.update(str(p.relative_to(HERE)).encode() + b"\0" + p.read_bytes() + b"\0")
    return h.hexdigest()


def flip_fuses(exe: Path) -> dict:
    """Turn off the switches that make Electron act as plain Node.js and the like, in the program file itself. Returns what it set."""
    with open(exe, "r+b") as f, mmap.mmap(f.fileno(), 0) as m:
        i = m.find(SENTINEL)
        if i < 0 or m.find(SENTINEL, i + 1) >= 0:
            raise BuildError("Electron's switches were not found exactly once in " + exe.name)
        i += len(SENTINEL)
        if m[i] != 1:
            raise BuildError("Electron's switches are in a format this builder does not know")
        n = m[i + 1]
        done = {}
        for name, pos in FUSES.items():
            if pos >= n:
                raise BuildError("this Electron has no switch " + name)
            m[i + 2 + pos] = FUSE_WANT[name][0]
            done[name] = FUSE_WANT[name].decode()
        m.flush()
        return done


def read_fuses(exe: Path) -> str:
    d = Path(exe).read_bytes()
    i = d.find(SENTINEL) + len(SENTINEL)
    return d[i + 2:i + 2 + d[i + 1]].decode()


def extract(zip_path: Path, dest: Path) -> None:
    """Unpack Electron's zip. Names that try to leave the folder, links, and anything odd are refused; the file modes are kept."""
    dest.mkdir(parents=True, exist_ok=True)
    root = dest.resolve()
    with zipfile.ZipFile(zip_path) as z:
        for info in z.infolist():
            name = info.filename
            target = (dest / name).resolve()
            if name.startswith("/") or ".." in Path(name).parts or not str(target).startswith(str(root)):
                raise BuildError("Electron's zip holds a path that leaves its folder: " + name)
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                raise BuildError("Electron's zip holds a link: " + name)
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(info) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out, 1 << 20)
            os.chmod(target, 0o755 if mode & 0o111 else 0o644)


def stage(platform: str, zip_path: Path, config: dict, dest: Path) -> Path:
    """Electron plus the Yado One app, ready to be packed: dest/ holds Yado.exe (Windows) or yado (Ubuntu) and resources/app."""
    extract(zip_path, dest)
    exe_from, exe_to = ("electron.exe", "Yado.exe") if platform == "win" else ("electron", "yado")
    (dest / exe_from).rename(dest / exe_to)
    flip_fuses(dest / exe_to)
    (dest / "resources" / "default_app.asar").unlink(missing_ok=True)
    loc = dest / "locales"                                    # the window's own words are English; Chromium falls back to it for every language
    if loc.is_dir():
        for p in loc.glob("*.pak"):
            if p.name != "en-US.pak":
                p.unlink()
    app = dest / "resources" / "app"
    app.mkdir(parents=True)
    for n in APP_FILES:
        src = HERE / "app" / n
        if src.exists():
            shutil.copy2(src, app / n)
            os.chmod(app / n, 0o644)
    pk = json.loads((app / "package.json").read_text())
    pk["version"] = config.get("version", pk["version"])
    (app / "package.json").write_text(json.dumps(pk, indent=2) + "\n")
    (app / "yado-server.json").write_text(json.dumps(config, indent=1) + "\n")
    os.chmod(app / "yado-server.json", 0o644)
    return dest


def build_windows(stage_dir: Path, out: Path, version: str, makensis: str = "makensis") -> Path:
    nsi = HERE / "win" / "installer.nsi"
    parts = (version.split(".") + ["0", "0", "0", "0"])[:4]
    cmd = [makensis, "-V1", "-DVERSION=" + version, "-DVERSION4=" + ".".join(parts), "-DSRC=" + str(stage_dir), "-DOUT=" + str(out), "-DICON=" + str(HERE / "app" / "icon.ico"), str(nsi)]
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode or not out.exists():
        raise BuildError("makensis failed: " + (p.stdout + p.stderr)[-600:])
    return out


def _size_kib(path: Path) -> int:
    return sum(f.stat().st_size for f in path.rglob("*") if f.is_file()) // 1024 + 1


def build_linux(stage_dir: Path, out: Path, deb_version: str, work: Path, dpkg_deb: str = "dpkg-deb") -> Path:
    root = work / "debroot"
    if root.exists():
        shutil.rmtree(root)
    opt = root / "opt" / "Yado"
    opt.parent.mkdir(parents=True)
    shutil.move(str(stage_dir), str(opt))
    L = HERE / "linux"

    def put(src: Path, dst: Path, mode: int):
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        os.chmod(dst, mode)

    (root / "usr" / "bin").mkdir(parents=True)
    os.symlink("/opt/Yado/yado", root / "usr" / "bin" / "yado")
    put(L / "yado.desktop", root / "usr/share/applications/yado.desktop", 0o644)
    for px, name in ((512, HERE / "app" / "icon.png"), (128, L / "icon-128.png"), (48, L / "icon-48.png")):
        put(name, root / f"usr/share/icons/hicolor/{px}x{px}/apps/yado.png", 0o644)
    put(L / "yado-update", root / "usr/lib/yado/yado-update", 0o755)
    put(L / "one.yado.update.policy", root / "usr/share/polkit-1/actions/one.yado.update.policy", 0o644)
    put(L / "apparmor-profile", root / "usr/share/yado/apparmor-profile", 0o644)
    os.chmod(opt / "chrome-sandbox", 0o4755)
    deb = root / "DEBIAN"
    deb.mkdir()
    put(L / "postinst", deb / "postinst", 0o755)
    put(L / "postrm", deb / "postrm", 0o755)
    (deb / "control").write_text(
        "Package: yado\nVersion: " + deb_version + "\nSection: net\nPriority: optional\nArchitecture: amd64\nMaintainer: Yado One server <root@localhost>\n"
        "Installed-Size: " + str(_size_kib(root)) + "\nDepends: " + DEB_DEPENDS + "\n"
        "Description: Yado One for your computer\n Your Yado One server's console and user portal in a window of its own. It talks to that one server only and\n"
        " trusts only the certificate authority that server made. Updates come from the same server, signed.\n")
    for d in [root, *[p for p in root.rglob("*") if p.is_dir()]]:
        os.chmod(d, 0o755)
    p = subprocess.run([dpkg_deb, "--root-owner-group", "-Zxz", "-z5", "--build", str(root), str(out)], capture_output=True, text=True)
    shutil.rmtree(root, ignore_errors=True)
    if p.returncode or not out.exists():
        raise BuildError("dpkg-deb failed: " + (p.stdout + p.stderr)[-600:])
    return out
