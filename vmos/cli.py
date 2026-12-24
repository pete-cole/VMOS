import argparse
import getpass
import os
import sys
import threading
import time


def _on_tmpfs(path):
    best, fst = "", ""
    try:
        for ln in open("/proc/mounts"):
            _, mp, fs = ln.split()[:3]
            if (str(path) == mp or str(path).startswith(mp.rstrip("/") + "/")) and len(mp) > len(best):
                best, fst = mp, fs
    except OSError:
        return False
    return fst in ("tmpfs", "ramfs")


def _restore_sets(Config, set_paths, into, vol_pw):
    """Rebuild a vault at `into` from backup set folders (oldest first), unlocking with `vol_pw`. Shared by `restore-backup` (folders already on
    disk) and `restore-archive` (folders just extracted from an archive), so the two take exactly the same, proven path. The caller has already
    checked that `into` does not exist."""
    import json
    import shutil
    from pathlib import Path
    from .blockstore import DiskStore
    from .vault import Vault
    into = Path(into)
    first = Path(set_paths[0])
    (into / "vms").mkdir(parents=True)
    shutil.copy2(first / "header.json", into / "header.json")
    v = Vault(Config(vault_dir=into))
    v.unlock(vol_pw)
    for s in map(Path, set_paths):
        for diff in sorted(s.glob("*.diff")):
            vid, disk, _ = diff.name.split(".")
            d = into / "vms" / vid
            if not (d / disk / "meta.enc").exists():
                size = json.loads(open(diff, "rb").read().split(b"\n")[1])["size"]
                DiskStore.create(d, vid, size, v.subkey(f"disk:{vid}:{disk}", 64), v.subkey(f"mac:{vid}"), v.subkey(f"meta:{vid}"), v.admin_pub, name=disk).close()
            st = DiskStore.open(d, vid, v.subkey(f"disk:{vid}:{disk}", 64), v.subkey(f"mac:{vid}"), v.subkey(f"meta:{vid}"), v.admin_pub, name=disk)
            st.import_diff(diff)
            st.close()
    last = Path(set_paths[-1])
    shutil.copy2(last / "index.enc", into / "index.enc")
    for m in last.glob("*.meta"):
        d = into / "vms" / m.stem
        shutil.copy2(m, d / "disk0" / "meta.enc")
        shutil.rmtree(d / "disk0" / "snap", ignore_errors=True)
        shutil.copytree(last / f"{m.stem}.snap", d / "disk0" / "snap")
    for o in last.glob("*.overlay"):
        shutil.copytree(o, into / "vms" / o.stem / "overlay")


def main():
    ap = argparse.ArgumentParser("vmos")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init", help="create the vault (asks for both passwords)")
    sub.add_parser("serve", help="run the control plane")
    sub.add_parser("bench", help="measure unlock + block-store throughput on this machine")
    sub.add_parser("fw-rules", help="print the nftables ruleset the firewall builds from its default settings")
    sub.add_parser("gateway-rules", help=argparse.SUPPRESS)
    sub.add_parser("verify-audit", help="check the audit hash chain")
    r = sub.add_parser("restore-backup", help="rebuild a vault from backup sets (oldest first)")
    r.add_argument("sets", nargs="+")
    r.add_argument("--into", required=True)
    ra = sub.add_parser("restore-archive", help="rebuild a vault from one Archive System Backups file (and its .header.json), e.g. one fetched from the cloud")
    ra.add_argument("archive", help="the .yobk archive file")
    ra.add_argument("--header", required=True, help="the .header.json saved next to the archive (carries the wrapped master key; opens with the volume password)")
    ra.add_argument("--into", required=True)
    a = ap.parse_args()

    from .config import Config
    cfg = Config()
    if a.cmd in ("fw-rules", "gateway-rules"):
        from .fw import compile as fwc, model as fwm
        print(fwc.build({"policy": fwm.default_policy(cfg.vm_subnet), "machines": [], "roles": [], "fqdn": {}, "uplink": {"egress_if": cfg.egress_if, "vpn_if": cfg.vpn_if}})["nft"])
    elif a.cmd == "init":
        from .crypto import PolicyError
        from .vault import Vault
        v, ad = getpass.getpass("Volume password: "), getpass.getpass("Admin password: ")
        if getpass.getpass("Repeat volume password: ") != v:
            sys.exit("volume passwords differ")
        try:
            Vault(cfg).init(v, ad)          # header only: no runtime, sockets or /run access needed
        except (PolicyError, Exception) as e:
            sys.exit(f"init failed: {e}")
        print("Vault created at", cfg.vault_dir)
    elif a.cmd == "serve":
        import uvicorn
        from .api import create_app
        if not _on_tmpfs(cfg.ram_dir):
            print(f"WARNING: {cfg.ram_dir} is not on tmpfs/ramfs - decrypted staging files could reach disk. "
                  "Set VMOS_RAM to a tmpfs path (default /dev/shm/vmos).", file=sys.stderr)
        kw = {}
        if os.environ.get("VMOS_TLS_CERT"):
            kw = dict(ssl_certfile=os.environ["VMOS_TLS_CERT"], ssl_keyfile=os.environ["VMOS_TLS_KEY"])
        app = create_app(cfg)
        core = app.state.core
        if not cfg.staging:
            core.directory_boot()                        # an Active Directory that is already running is picked up where it is, locked or not
            core.database_boot()                         # so is a database server
        try:
            # timeout_graceful_shutdown bounds uvicorn's own wait for in-flight requests/connections to finish on
            # stop -- left at its default (None = unbounded), a single slow request (observed live, 2026-12-22: the
            # periodic directory/database exposure check, which can block on a slow or unresponsive CVE-feed fetch)
            # can hold the whole shutdown open indefinitely, with nothing to end it but systemd's SIGKILL. 20s lets
            # an ordinary request finish, then uvicorn cancels whatever is left and moves on regardless.
            uvicorn.run(app, host=cfg.host, port=cfg.port, log_level="warning", ws_per_message_deflate=False, timeout_graceful_shutdown=20, **kw)     # the screen is already compressed: deflating it again only costs the server time on every frame
        finally:
            # Each of these can wait up to 30s for its own watch thread (directory.py/database.py _loop) to notice the
            # stop flag, if that thread happens to be in the middle of a slow _tick() right when stop() is called.
            # One after the other that is up to 60s of pure waiting, on top of whatever uvicorn's own shutdown takes --
            # enough, on a slow night, to run past systemd's TimeoutStopSec and be SIGKILLed before the process had
            # even finished exiting cleanly (observed live, 2026-12-22: stop logged, then SIGKILLed exactly 90s later,
            # systemd's default, with nothing else to account for the delay). Doing them at the same time halves the
            # worst case; see deploy/vmos.service's TimeoutStopSec for the other half of this fix.
            t = threading.Thread(target=core.directory_end, name="shutdown-directory")
            t.start()
            core.database_end()
            t.join()
    elif a.cmd == "bench":
        import tempfile
        from pathlib import Path
        from .blockstore import DiskStore
        from .config import Config
        from .vault import Vault
        d = Path(tempfile.mkdtemp())
        c = Config(vault_dir=d / "v")
        v = Vault(c)
        v.init("Bench-Volume-Pass-1!", "Bench-Admin-Pass-2@")
        t = time.time()
        Vault(c).unlock("Bench-Volume-Pass-1!")
        print(f"unlock (Argon2id t={c.kdf_t} m={c.kdf_m // 1024}MiB p={c.kdf_p}): {time.time() - t:.2f}s")
        s = DiskStore.create(d / "vm", "b", 256 << 20, v.subkey("d", 64), v.subkey("m"), v.subkey("x"), v.admin_pub)
        blob = os.urandom(1 << 20)
        t = time.time()
        for i in range(128):
            s.write(i << 20, blob)
        w = 128 / (time.time() - t)
        t = time.time()
        for i in range(128):
            s.read(i << 20, 1 << 20)
        print(f"encrypted write {w:.0f} MiB/s, read {128 / (time.time() - t):.0f} MiB/s")
    elif a.cmd == "verify-audit":
        from .audit import Audit
        from .vault import Vault
        v = Vault(cfg)
        v.unlock(getpass.getpass("Volume password: "))
        print(Audit(cfg.vault_dir / "audit.log", v.subkey("audit")).verify())
    elif a.cmd == "restore-backup":
        from pathlib import Path
        if Path(a.into).exists():
            sys.exit("--into must not exist")
        _restore_sets(Config, a.sets, a.into, getpass.getpass("Volume password: "))
        print("restored into", a.into)
    elif a.cmd == "restore-archive":
        import shutil
        import tempfile
        from pathlib import Path
        from . import backuparchive as _ar, backups as _b
        from .vault import Vault
        into, header, archive = Path(a.into), Path(a.header), Path(a.archive)
        if into.exists():
            sys.exit("--into must not exist")
        if not header.exists():
            sys.exit(f"header file not found: {header} (it is the .header.json saved next to the archive)")
        if not archive.exists():
            sys.exit(f"archive not found: {archive}")
        vol_pw = getpass.getpass("Volume password: ")
        # 1. the archive is encrypted with a key derived from this server's master key; the header carries that master key (wrapped), so the volume
        #    password reconstructs it on a bare machine -- without the header the archive could not be opened from nothing.
        keydir = Path(tempfile.mkdtemp(prefix="yado-ar-key-"))
        setsdir = Path(tempfile.mkdtemp(prefix="yado-ar-sets-"))
        try:
            shutil.copy2(header, keydir / "header.json")
            (keydir / "vms").mkdir()
            kv = Vault(Config(vault_dir=keydir))
            kv.unlock(vol_pw)
            # 2. decrypt and extract the backup sets the archive holds
            _ar.unpack_archive(archive, setsdir, kv.subkey("backup-archive"))
            chain = _b.restore_chain(_b.list_sets(setsdir))
            if not chain:
                sys.exit("the archive holds no complete backup set to restore from")
            # 3. rebuild from those sets exactly as restore-backup does
            _restore_sets(Config, [str(setsdir / name) for name in chain], into, vol_pw)
        finally:
            shutil.rmtree(keydir, ignore_errors=True)
            shutil.rmtree(setsdir, ignore_errors=True)
        print("restored into", into)

if __name__ == "__main__":
    main()
