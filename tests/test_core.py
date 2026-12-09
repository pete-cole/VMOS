import asyncio, struct, socket, pytest
from conftest import VOL, ADM
from vmos.vault import Vault, AuthError, LockedOut
from vmos.crypto import PolicyError, StreamEnc, stream_decrypt, check_policy
from vmos.blockstore import RotationBlocked, DiskStore
from vmos.nbd import NbdServer, Export
from vmos.audit import Audit


def test_policy_and_distinct(cfg):
    for bad in ("short1!A", "alllowercase123!", "NoSpecialChar1234", "NODIGITS-Upper!!!"):
        with pytest.raises(PolicyError): check_policy(bad)
    with pytest.raises(PolicyError): Vault(cfg).init(VOL, VOL)
    with pytest.raises(PolicyError): Vault(cfg).init(VOL, VOL + "z9")


def test_dual_credentials(vault, cfg):
    v2 = Vault(cfg)
    with pytest.raises(AuthError): v2.unlock(ADM)            # admin pw must NOT open the volume
    v2.unlock(VOL)
    with pytest.raises(AuthError): v2.admin_key(VOL)         # volume pw must NOT grant admin
    sig = v2.sign(ADM, b"x")
    from vmos.vault import verify_sig
    assert verify_sig(v2.admin_pub, b"x", sig) and not verify_sig(v2.admin_pub, b"y", sig)


def test_lockout(vault, cfg):
    v = Vault(cfg)
    for _ in range(5):
        with pytest.raises(AuthError): v.unlock("Wrong-Password-1!aa")
    with pytest.raises(LockedOut): v.unlock(VOL)


def test_password_change(vault, cfg):
    vault.change_volume_password("New-Volume-Pass-77!q", ADM)
    v = Vault(cfg); v.unlock("New-Volume-Pass-77!q")
    with pytest.raises(AuthError): Vault(cfg).unlock(VOL)
    vault.change_admin_password(ADM, "Another-Admin-88#w")
    v.admin_key("Another-Admin-88#w")
    with pytest.raises(ValueError): vault.change_admin_password("Another-Admin-88#w", "New-Volume-Pass-77!q")


def test_audit_chain(vault, cfg, tmp_path):
    a = Audit(tmp_path / "a.log", vault.subkey("audit"))
    for i in range(3): a.log("e", i=i)
    assert a.verify() == (True, None) and a.read()[-1]["i"] == 2
    lines = (tmp_path / "a.log").read_text().splitlines(); lines[1] = lines[1][:-6] + "AAAAAA"
    (tmp_path / "a.log").write_text("\n".join(lines) + "\n")
    assert a.verify()[0] is False


def test_stream_crypto():
    import io
    e = StreamEnc(b"k" * 32); blob = e.seal(b"hello") + e.seal(b"world") + e.seal(b"", final=True)
    assert b"".join(stream_decrypt(b"k" * 32, io.BytesIO(blob).read)) == b"helloworld"
    with pytest.raises(ValueError): list(stream_decrypt(b"k" * 32, io.BytesIO(blob[:-40]).read))  # truncation caught


def test_store_rw_and_encryption(store):
    data = b"SECRET-PLAINTEXT" * 700
    store.write(100, data)
    assert store.read(100, len(data)) == data and store.read(0, 100) == bytes(100)
    raw = (store.dir / "disk.xts").read_bytes()
    assert b"SECRET-PLAINTEXT" not in raw
    store.flush(); store.close()
    s2 = DiskStore.open(store.dir.parent, "vm1", store.dk, store.mk, store.metak, store.pub)
    assert s2.read(100, len(data)) == data
    with pytest.raises(ValueError): s2.read(store.size - 1, 5)


def test_snapshots_restore_and_rotation(store):
    versions = {}
    for i in range(1, 6):
        store.write(0, bytes([i]) * 5000); store.write(4096 * 10 * (i % 3 + 1), bytes([i]) * 100)
        s = store.take_snapshot(); versions[i] = (s["id"], store.read(0, 30000))
    assert len(store.snaps) == 4                              # v1 rotated out
    store.write(0, b"X" * 9000)
    sid4, expect = versions[4]
    store.restore(sid4)
    assert store.read(0, 30000) == expect
    sid3, expect3 = versions[3]
    store.restore(sid3)                                       # chain through the pre-restore log still correct
    assert store.read(0, 30000) == expect3


def test_non_deletion(store, vault):
    snaps = []
    for i in range(4):
        store.write(0, bytes([i + 1]) * 10); snaps.append(store.take_snapshot())
    store.protect(snaps[0]["id"], vault.sign(ADM, store.protect_msg(snaps[0]["id"])))
    with pytest.raises(RotationBlocked): store.take_snapshot()
    from vmos.blockstore import IntegrityError
    with pytest.raises(IntegrityError): store.protect(snaps[1]["id"], "00" * 64)   # forged flag rejected
    store.prune_oldest(); store.take_snapshot()                # admin override path
    assert snaps[0]["id"] not in [s["id"] for s in store.snaps]


def test_backup_roundtrip(store, vault, tmp_path):
    store.write(0, b"A" * 9000); store.write(4096 * 30, b"B" * 10)
    assert store.export_diff(tmp_path / "d1") == 4
    store.write(4096 * 40, b"C"); assert store.export_diff(tmp_path / "d2") == 1
    fresh = DiskStore.create(tmp_path / "vm2", "vm1", store.size, store.dk, store.mk, store.metak, store.pub)
    fresh.import_diff(tmp_path / "d1"); fresh.import_diff(tmp_path / "d2")
    assert fresh.read(0, store.size) == store.read(0, store.size)


def _nbd_client(path, use_go):
    s = socket.socket(socket.AF_UNIX); s.connect(path)
    f = s.makefile("rwb")
    assert f.read(8) == b"NBDMAGIC"; f.read(10); f.write(struct.pack(">I", 3)); f.flush()
    name = b"disk0"
    if use_go:
        f.write(struct.pack(">QII", 0x49484156454F5054, 7, 4 + len(name) + 2) + struct.pack(">I", len(name)) + name + b"\0\0"); f.flush()
        size = None
        while True:
            _, _, typ, ln = struct.unpack(">QIII", f.read(20)); body = f.read(ln)
            if typ == 3: size = struct.unpack(">HQH", body)[1]
            if typ == 1: break
    else:
        f.write(struct.pack(">QII", 0x49484156454F5054, 1, len(name)) + name); f.flush()
        size, _ = struct.unpack(">QH", f.read(10))
    def req(typ, off, ln, payload=b"", h=1):
        f.write(struct.pack(">IHHQQI", 0x25609513, 0, typ, h, off, ln) + payload); f.flush()
        _, err, _ = struct.unpack(">IIQ", f.read(16))
        return err, (f.read(ln) if typ == 0 and not err else b"")
    return size, req


@pytest.mark.parametrize("go", [False, True])
def test_nbd_roundtrip(store, tmp_path, go):
    srv = NbdServer(tmp_path / "n.sock"); srv.exports["disk0"] = Export(store); srv.start()
    try:
        size, req = _nbd_client(str(tmp_path / "n.sock"), go)
        assert size == store.size
        assert req(1, 5000, 3000, b"Z" * 3000)[0] == 0
        assert req(0, 5000, 3000) == (0, b"Z" * 3000) and req(3, 0, 0)[0] == 0
        assert store.read(5000, 3000) == b"Z" * 3000
        assert req(0, size - 10, 100)[0] == 22                 # bounds enforced
    finally:
        srv.stop()
