"""Phone approval, the parts it is built from: the sealed messages, the phone's own copies of the vault keys, and the hub's mailbox (the real relay program on real UDP sockets)."""
import os
import time

import pytest

pytestmark = pytest.mark.skip(reason="Phone approval (fingerprint / number-match) is retired in favour of TOTP two-factor; see test_totp_2fa.py. These tests and the approval code are removed in a later pass.")
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import hubkit
from conftest import ADM, VOL
from test_hub_relay import PHONE_PUB, Rig, VMOS_PUB, got, nothing
from vmos import sealed as S
from vmos.vault import AuthError, LockedOut, Vault, verify_sig


# ---- sealed messages -------------------------------------------------------------------------------------------------------------------------
@pytest.fixture
def pairing():
    vp, VP = S.new_pair()
    pp, PP = S.new_pair()
    return vp, VP, pp, PP


def test_a_request_is_read_only_by_the_phone_it_was_made_for(pairing):
    vp, VP, pp, PP = pairing
    rid = os.urandom(16)
    msg, re = S.seal_request(rid, {"p": "unlock", "code": "47"}, vp, VP, PP)
    got_rid, RE, plain = S.open_request(msg, pp, PP, VP)
    assert got_rid == rid and plain == {"p": "unlock", "code": "47"} and RE == S.public_of(re)
    other_priv, other_pub = S.new_pair()
    for args in ((other_priv, other_pub, VP), (pp, PP, other_pub), (pp, other_pub, VP)):          # another phone, or a different VMOS, or a made-up pairing
        with pytest.raises(S.SealError):
            S.open_request(msg, *args)


def test_a_request_is_not_readable_on_the_wire(pairing):
    vp, VP, pp, PP = pairing
    msg, _ = S.seal_request(os.urandom(16), {"p": "unlock", "code": "4711", "host": "vmos-server"}, vp, VP, PP)
    assert b"4711" not in msg and b"unlock" not in msg and b"vmos-server" not in msg and len(msg) < 400


def test_a_changed_message_is_refused(pairing):
    vp, VP, pp, PP = pairing
    msg, re = S.seal_request(os.urandom(16), {"p": "unlock"}, vp, VP, PP)
    for i in (2, 5, 30, 55, 70, len(msg) - 1):                                      # kind, request id, one-time key, nonce, text, tag
        bad = bytearray(msg)
        bad[i] ^= 1
        with pytest.raises(S.SealError):
            S.open_request(bytes(bad), pp, PP, VP)
    with pytest.raises(S.SealError):
        S.open_request(msg[:-1], pp, PP, VP)
    with pytest.raises(S.SealError):
        S.open_request(b"", pp, PP, VP)


def test_a_reply_opens_only_for_the_request_it_answers(pairing):
    vp, VP, pp, PP = pairing
    rid = os.urandom(16)
    msg, re = S.seal_request(rid, {"p": "unlock"}, vp, VP, PP)
    _, RE, _ = S.open_request(msg, pp, PP, VP)
    rep = S.seal_reply(rid, {"ok": True, "s": S.b64(b"\x01" * 32)}, pp, PP, VP, RE)
    assert S.request_id(rep) == rid and S.open_reply(rep, re, PP, VP) == {"ok": True, "s": S.b64(b"\x01" * 32)}
    msg2, re2 = S.seal_request(rid, {"p": "unlock"}, vp, VP, PP)                      # a second request (even with the same id) has its own one-time key
    with pytest.raises(S.SealError):
        S.open_reply(rep, re2, PP, VP)
    stranger, STRANGER = S.new_pair()
    fake = S.seal_reply(rid, {"ok": True, "s": S.b64(b"\x02" * 32)}, stranger, STRANGER, VP, RE)    # someone who knows RE (it is on the wire) but is not the paired phone
    with pytest.raises(S.SealError):
        S.open_reply(fake, re, PP, VP)


def test_a_request_cannot_be_passed_off_as_a_reply_or_back(pairing):
    vp, VP, pp, PP = pairing
    rid = os.urandom(16)
    msg, re = S.seal_request(rid, {"p": "unlock"}, vp, VP, PP)
    with pytest.raises(S.SealError):
        S.request_id(msg)
    with pytest.raises(S.SealError):
        S.open_reply(msg, re, PP, VP)
    _, RE, _ = S.open_request(msg, pp, PP, VP)
    rep = S.seal_reply(rid, {"ok": False}, pp, PP, VP, RE)
    with pytest.raises(S.SealError):
        S.open_request(rep, pp, PP, VP)


def test_a_low_order_public_key_is_refused(pairing):
    vp, VP, pp, PP = pairing
    with pytest.raises(S.SealError):
        S.seal_request(os.urandom(16), {}, vp, VP, b"\0" * 32)


# ---- the phone's copies of the vault keys ----------------------------------------------------------------------------------------------------
@pytest.fixture
def vault(cfg):
    v = Vault(cfg)
    v.init(VOL, ADM)
    return v


def admin_of(v):
    return v.admin_key(ADM)


def test_a_phone_opens_the_vault_without_either_password(cfg, vault):
    s_vol, s_adm = os.urandom(32), os.urandom(32)
    vault.add_phone_slot("p_1", s_vol, s_adm, admin_of(vault))
    mk = vault.mk
    fresh = Vault(cfg)
    assert fresh.phone_slots() == ["p_1"] and not fresh.unlocked                     # readable while locked: the list of phones
    fresh.unlock_phone("p_1", s_vol)
    assert fresh.unlocked and fresh.mk == mk and fresh.admin_pub == vault.admin_pub
    key = fresh.admin_key_phone("p_1", s_adm)
    assert verify_sig(vault.admin_pub, b"x", key.sign(b"x").hex())                   # it signs as the same admin


def test_the_two_secrets_are_not_interchangeable(cfg, vault):
    s_vol, s_adm = os.urandom(32), os.urandom(32)
    vault.add_phone_slot("p_1", s_vol, s_adm, admin_of(vault))
    fresh = Vault(cfg)
    with pytest.raises(AuthError):
        fresh.unlock_phone("p_1", s_adm)                                             # the admin secret does not open the volume
    assert not fresh.unlocked
    with pytest.raises(AuthError):
        fresh.admin_key_phone("p_1", s_vol)                                          # and the volume secret does not give the admin key
    with pytest.raises(AuthError):
        fresh.unlock_phone("p_2", s_vol)                                             # nor does it work under another phone's name
    with pytest.raises(AuthError):
        fresh.unlock_phone("p_1", b"short")


def test_one_phones_secret_does_not_open_another_phones_copy(cfg, vault):
    a, b = os.urandom(32), os.urandom(32)
    vault.add_phone_slot("p_1", a, os.urandom(32), admin_of(vault))
    vault.add_phone_slot("p_2", b, os.urandom(32), admin_of(vault))
    fresh = Vault(cfg)
    with pytest.raises(AuthError):
        fresh.unlock_phone("p_2", a)
    fresh.unlock_phone("p_2", b)
    assert fresh.unlocked


def test_removing_a_phone_removes_its_way_in(cfg, vault):
    s_vol = os.urandom(32)
    vault.add_phone_slot("p_1", s_vol, os.urandom(32), admin_of(vault))
    assert vault.remove_phone_slot("p_1") is True and vault.remove_phone_slot("p_1") is False
    assert Vault(cfg).phone_slots() == []
    with pytest.raises(AuthError):
        Vault(cfg).unlock_phone("p_1", s_vol)
    assert "p_1" not in cfg.vault_dir.joinpath("header.json").read_text()


def test_a_phone_can_only_be_added_by_the_vault_open_and_the_real_admin_key(cfg, vault):
    locked = Vault(cfg)
    with pytest.raises(AuthError):
        locked.add_phone_slot("p_1", os.urandom(32), os.urandom(32), admin_of(vault))
    with pytest.raises(AuthError):
        vault.add_phone_slot("p_1", os.urandom(32), os.urandom(32), Ed25519PrivateKey.generate())
    with pytest.raises(AuthError):
        vault.add_phone_slot("p_1", b"short", os.urandom(32), admin_of(vault))


def test_changing_the_passwords_does_not_break_or_replace_the_phone(cfg, vault):
    s_vol, s_adm = os.urandom(32), os.urandom(32)
    vault.add_phone_slot("p_1", s_vol, s_adm, admin_of(vault))
    vault.change_volume_password("A-new-volume-pass-77!", ADM)
    vault.change_admin_password(ADM, "A-new-admin-pass-88!")
    fresh = Vault(cfg)
    fresh.unlock_phone("p_1", s_vol)
    assert fresh.unlocked and fresh.mk == vault.mk
    assert fresh.admin_key_phone("p_1", s_adm).public_key().public_bytes_raw().hex() == vault.admin_pub
    fresh2 = Vault(cfg)
    fresh2.unlock("A-new-volume-pass-77!")                                           # the password still works as well
    assert fresh2.mk == vault.mk


def test_an_open_vault_checks_a_phones_secret_against_the_key_in_use(cfg, vault):
    s_vol = os.urandom(32)
    vault.add_phone_slot("p_1", s_vol, os.urandom(32), admin_of(vault))
    vault.check_phone_volume("p_1", s_vol)
    with pytest.raises(AuthError):
        vault.check_phone_volume("p_1", os.urandom(32))
    locked = Vault(cfg)
    with pytest.raises(AuthError):
        locked.check_phone_volume("p_1", s_vol)                                      # not "unlocked by checking": it only checks
    real = vault.mk
    vault.mk = os.urandom(32)                                                        # the phone's copy opens, but it is not the key this vault is running on
    try:
        with pytest.raises(AuthError):
            vault.check_phone_volume("p_1", s_vol)
    finally:
        vault.mk = real
    vault.check_phone_volume("p_1", s_vol)


def test_wrong_phone_secrets_are_counted_like_wrong_passwords(cfg, vault):
    vault.add_phone_slot("p_1", os.urandom(32), os.urandom(32), admin_of(vault))
    fresh = Vault(cfg)
    for _ in range(Vault.MAX_FAILS):
        with pytest.raises(AuthError):
            fresh.unlock_phone("p_1", os.urandom(32))
    with pytest.raises(LockedOut):
        fresh.unlock_phone("p_1", os.urandom(32))
    assert fresh._fails["vol"] == [] and fresh._fails["admin"] == []                  # the password's own counts are separate


def test_no_secret_of_the_phone_is_stored_in_the_header(cfg, vault):
    s_vol, s_adm = os.urandom(32), os.urandom(32)
    vault.add_phone_slot("p_1", s_vol, s_adm, admin_of(vault))
    raw = cfg.vault_dir.joinpath("header.json").read_bytes()
    assert s_vol.hex().encode() not in raw and s_adm.hex().encode() not in raw and vault.mk.hex().encode() not in raw


# ---- the hub's mailbox ------------------------------------------------------------------------------------------------------------------------
@pytest.fixture
def rig(tmp_path):
    r = Rig(tmp_path)
    r.lanes(("a", PHONE_PUB, VMOS_PUB))
    yield r
    r.close()


def to_hub(rig, s, side, typ, body=b""):
    """A datagram from the phone (side "phone", checked with VMOS's public key) or from VMOS (checked with the phone's)."""
    pub = VMOS_PUB if side == "phone" else PHONE_PUB
    port = rig.phone_port() if side == "phone" else rig.vmos_port()
    s.sendto(rig.P.mb_pack(typ, body, pub), ("127.0.0.1", port))


def listen(rig, s, side):
    """The two-step hello: cookie first, then the registration. Returns what the hub said to the second."""
    to_hub(rig, s, side, rig.P.MB_HELLO)
    d, _ = s.recvfrom(2048)
    typ, body = rig.P.mb_unpack(d, None)
    assert typ == rig.P.MB_COOKIE and len(body) == 16
    to_hub(rig, s, side, rig.P.MB_HELLO, body)
    return rig.P.mb_unpack(s.recvfrom(2048)[0], None), body


def test_a_listener_is_registered_only_after_it_echoes_its_cookie(rig):
    P, s = rig.P, rig.sock()
    (typ, body), cookie = listen(rig, s, "phone")
    assert typ == P.MB_ACK and body == b"\0"
    other = rig.sock()
    to_hub(rig, other, "phone", P.MB_HELLO, cookie)                                   # somebody else repeating a cookie that was made for another address
    typ2, _ = P.mb_unpack(other.recvfrom(2048)[0], None)
    assert typ2 == P.MB_COOKIE
    assert rig.counters()["mb_in"] >= 3
    # and it is not registered by that: a message for the phone side is still waiting, not pushed to the stranger
    to_hub(rig, rig.sock(), "vmos", P.MB_MSG, b"hello phone")
    other.settimeout(0.6)
    with pytest.raises(OSError):
        other.recvfrom(2048)


def test_a_message_goes_to_the_listener_on_the_other_side_only(rig):
    P = rig.P
    phone, vmos = rig.sock(), rig.sock()
    listen(rig, phone, "phone")
    listen(rig, vmos, "vmos")
    to_hub(rig, vmos, "vmos", P.MB_MSG, b"request-bytes")
    assert P.mb_unpack(vmos.recvfrom(2048)[0], None) == (P.MB_ACK, b"\x01")           # VMOS gets only the hub's "delivered" note, not its own message back
    assert nothing(vmos)
    assert P.mb_unpack(phone.recvfrom(2048)[0], None) == (P.MB_MSG, b"request-bytes")
    to_hub(rig, phone, "phone", P.MB_MSG, b"reply-bytes")
    assert P.mb_unpack(phone.recvfrom(2048)[0], None) == (P.MB_ACK, b"\x01")
    assert P.mb_unpack(vmos.recvfrom(2048)[0], None) == (P.MB_MSG, b"reply-bytes")


def test_a_message_waits_for_a_listener_that_is_not_there_yet(rig):
    P = rig.P
    phone, vmos = rig.sock(), rig.sock()
    to_hub(rig, vmos, "vmos", P.MB_MSG, b"wait-for-me")
    assert P.mb_unpack(vmos.recvfrom(2048)[0], None) == (P.MB_ACK, b"\x00")           # queued, nobody to give it to
    assert nothing(phone)
    to_hub(rig, phone, "phone", P.MB_HELLO)
    cookie = P.mb_unpack(phone.recvfrom(2048)[0], None)[1]
    to_hub(rig, phone, "phone", P.MB_HELLO, cookie)
    seen = [P.mb_unpack(d, None) for d, _ in got(phone, 3)]
    assert (P.MB_ACK, b"\x01") in seen and (P.MB_MSG, b"wait-for-me") in seen          # "one waiting", and then it


def test_a_message_is_kept_until_the_listener_says_it_is_done(rig):
    P = rig.P
    phone, vmos = rig.sock(), rig.sock()
    to_hub(rig, vmos, "vmos", P.MB_MSG, b"again-and-again")
    vmos.recvfrom(2048)
    for _ in range(2):                                                                # a hello that finds it, twice: it is delivered each time
        (typ, _), _ = listen(rig, phone, "phone")
        assert typ == P.MB_ACK
        seen = [P.mb_unpack(d, None) for d, _ in got(phone, 2)]
        assert (P.MB_MSG, b"again-and-again") in seen
    to_hub(rig, phone, "phone", P.MB_DROP, P.mb_tag(b"again-and-again"))
    time.sleep(0.1)
    (typ, body), _ = listen(rig, phone, "phone")
    assert (typ, body) == (P.MB_ACK, b"\0") and nothing(phone)


def test_only_the_registered_listener_may_drop_a_message(rig):
    P = rig.P
    phone, vmos, thief = rig.sock(), rig.sock(), rig.sock()
    to_hub(rig, vmos, "vmos", P.MB_MSG, b"keep-me")
    vmos.recvfrom(2048)
    listen(rig, phone, "phone")
    got(phone, 3)
    to_hub(rig, thief, "phone", P.MB_DROP, P.mb_tag(b"keep-me"))
    time.sleep(0.1)
    (typ, body), _ = listen(rig, phone, "phone")
    assert body == b"\x01"


def test_datagrams_without_the_lanes_check_are_ignored(rig):
    P, s = rig.P, rig.sock()
    s.sendto(P.mb_pack(P.MB_HELLO, b"", b"\x09" * 32), ("127.0.0.1", rig.phone_port()))     # a check made from some other key
    s.sendto(P.mb_pack(P.MB_HELLO, b"", PHONE_PUB), ("127.0.0.1", rig.phone_port()))        # the right key but for the other direction
    s.sendto(P.MB_MAGIC + b"\x01", ("127.0.0.1", rig.phone_port()))
    s.sendto(P.MB_MAGIC + bytes([P.MB_MSG]) + b"x" * 40, ("127.0.0.1", rig.phone_port()))
    assert nothing(s)
    assert rig.counters()["mb_bad"] == 4


def test_a_message_that_is_too_big_or_empty_is_dropped(rig):
    P, s = rig.P, rig.sock()
    to_hub(rig, s, "vmos", P.MB_MSG, b"")
    to_hub(rig, s, "vmos", P.MB_MSG, b"x" * (P.MB_MAX_MSG + 1))
    assert nothing(s)


def test_only_a_few_messages_are_kept_and_the_oldest_go(rig):
    P, phone, vmos = rig.P, rig.sock(), rig.sock()
    for i in range(P.MB_QUEUE + 3):
        to_hub(rig, vmos, "vmos", P.MB_MSG, b"m%d" % i)
        vmos.recvfrom(2048)
    listen(rig, phone, "phone")
    seen = [P.mb_unpack(d, None)[1] for d, _ in got(phone, 8) if P.mb_unpack(d, None)[0] == P.MB_MSG]
    assert seen == [b"m%d" % i for i in range(3, P.MB_QUEUE + 3)]


def test_old_messages_are_forgotten(rig, monkeypatch):
    P, phone, vmos = rig.P, rig.sock(), rig.sock()
    monkeypatch.setattr(P, "MB_TTL_S", 0.3)
    to_hub(rig, vmos, "vmos", P.MB_MSG, b"stale")
    vmos.recvfrom(2048)
    time.sleep(0.5)
    (typ, body), _ = listen(rig, phone, "phone")
    assert body == b"\0" and nothing(phone)


def test_the_vmos_side_works_when_vmos_has_not_said_hello_by_ssh_for_a_long_time(rig):
    """The vault is locked, so VMOS cannot log in to the hub; its mailbox must still work (the WireGuard side would be closed)."""
    P = rig.P
    rig.vmos_ip("127.0.0.1", at=time.time() - 10 ** 6)
    rig.tick()
    vmos = rig.sock()
    (typ, _), _ = listen(rig, vmos, "vmos")
    assert typ == P.MB_ACK


def test_the_mailbox_does_not_disturb_the_tunnel_packets(rig):
    P = rig.P
    phone, vmos = rig.sock(), rig.sock()
    listen(rig, phone, "phone")
    init = hubkit.init_packet(P, VMOS_PUB)
    vmos.sendto(hubkit.data_packet(32), ("127.0.0.1", rig.vmos_port()))
    phone.sendto(init, ("127.0.0.1", rig.phone_port()))
    assert got(vmos, 3)[-1][0] == init


def test_a_stale_mailbox_listener_is_not_pushed_to(rig, monkeypatch):
    P, phone, vmos = rig.P, rig.sock(), rig.sock()
    monkeypatch.setattr(P, "MB_LISTEN_S", 0.2)
    listen(rig, phone, "phone")
    time.sleep(0.4)
    to_hub(rig, vmos, "vmos", P.MB_MSG, b"late")
    assert P.mb_unpack(vmos.recvfrom(2048)[0], None) == (P.MB_ACK, b"\x00")
    assert nothing(phone)


def test_the_mailbox_is_covered_by_the_lanes_rate_limit(tmp_path):
    r = Rig(tmp_path, pps=50)
    try:
        r.lanes(("a", PHONE_PUB, VMOS_PUB))
        P, s = r.P, r.sock()
        for _ in range(400):
            to_hub(r, s, "vmos", P.MB_MSG, b"x")
        time.sleep(0.2)
        assert r.counters()["limited"] > 0
    finally:
        r.close()
