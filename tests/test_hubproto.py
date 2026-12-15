"""The rules VMOS and the hub share (vmos/hubproto.py): what a WireGuard-shaped packet looks like from outside, keys, ports and lanes."""
import hashlib
import ipaddress

import pytest

import hubkit
from vmos import hubproto as P

PHONE, VMOS = hubkit.pubkey(1), hubkit.pubkey(2)


def test_key_bytes_accepts_only_the_canonical_spelling():
    k = hubkit.b64(PHONE)
    assert P.key_bytes(k) == PHONE
    for bad in ("", "x", k[:-1], k + "A", k.replace("=", "A"), "!" * 44, None, 5, hubkit.b64(b"a" * 31) + "A", " " + k[1:]):
        with pytest.raises(P.ProtoError):
            P.key_bytes(bad)
    # a 44-character string that decodes but is not the canonical form of its bytes (non-zero padding bits) is refused, so keys compare as text
    with pytest.raises(P.ProtoError):
        P.key_bytes(k[:42] + "B=" if k[42] != "B" else k[:42] + "C=")


def test_packet_shapes():
    assert P.packet_kind(hubkit.init_packet(P, VMOS)) == 1
    assert P.packet_kind(hubkit.resp_packet(P, PHONE)) == 2
    assert P.packet_kind(hubkit.cookie_packet()) == 3
    assert P.packet_kind(hubkit.data_packet(32)) == 4        # a keepalive
    assert P.packet_kind(hubkit.data_packet(1424)) == 4
    for bad in (b"", b"\x01", b"\x01\0\0\0" + b"a" * 143,                       # wrong length for an initiation
                hubkit.init_packet(P, VMOS) + b"\0", hubkit.data_packet(48)[:-1],  # data must be a multiple of 16
                b"\x05\0\0\0" + b"a" * 60, b"\0\0\0\0" + b"a" * 60,              # unknown types
                b"\x01\x01\0\0" + hubkit.init_packet(P, VMOS)[4:],               # the three reserved bytes must be zero
                b"\x04\0\0\0" + b"a" * 12, b"\x04\0\0\0" + b"a" * (P.MAX_PACKET + 12)):
        assert P.packet_kind(bad) == 0


def test_mac1_is_the_wireguard_one_and_binds_the_receiver():
    pkt = hubkit.init_packet(P, VMOS)
    # the formula from the WireGuard paper, written out again here: mac1 = BLAKE2s-128(key = BLAKE2s-256("mac1----" || receiver public key), message up to the macs)
    want = hashlib.blake2s(pkt[:116], key=hashlib.blake2s(b"mac1----" + VMOS).digest(), digest_size=16).digest()
    assert pkt[116:132] == want and pkt[132:148] == b"\0" * 16
    assert P.mac1_ok(pkt, 1, VMOS)
    assert not P.mac1_ok(pkt, 1, PHONE)                      # made for VMOS: the phone's key does not open it
    assert not P.mac1_ok(pkt[:20] + bytes([pkt[20] ^ 1]) + pkt[21:], 1, VMOS)
    resp = hubkit.resp_packet(P, PHONE)
    want = hashlib.blake2s(resp[:60], key=hashlib.blake2s(b"mac1----" + PHONE).digest(), digest_size=16).digest()
    assert resp[60:76] == want and P.mac1_ok(resp, 2, PHONE) and not P.mac1_ok(resp, 2, VMOS)
    assert P.mac1_ok(hubkit.data_packet(), 4, VMOS) and P.mac1_ok(hubkit.cookie_packet(), 3, VMOS)     # nothing to check on these
    with pytest.raises(P.ProtoError):
        P.with_mac1(b"short", 1, VMOS)


def test_ports():
    assert P.check_ports(51800, 51899) == (51800, 51899) and P.max_lanes(51800, 51899) == 50
    for lo, hi in ((51801, 51899), (1000, 2000), (51899, 51800), (51800, 51800), (51800, 70000), (0, 100), (2000, 2001 - 1)):
        with pytest.raises(P.ProtoError):
            P.check_ports(lo, hi)
    assert P.check_ports(2000, 2001) == (2000, 2001) and P.max_lanes(2000, 2001) == 1


def lane(i, **kw):
    return {"id": f"p{i}", "phone_pub": hubkit.b64(hubkit.pubkey(10 + i)), "vmos_pub": hubkit.b64(hubkit.pubkey(100 + i)), **kw}


def test_check_lanes_keeps_only_what_it_needs_and_refuses_the_rest():
    out = P.check_lanes([{**lane(1), "extra": "x", "phone_port": 1}])
    assert out == [lane(1)]
    assert P.check_lanes([]) == []
    for bad in ("x", None, [None], [{}], [{**lane(1), "id": ""}], [{**lane(1), "id": "a b"}], [{**lane(1), "id": "x" * 25}], [{**lane(1), "id": "a\n"}], [{**lane(1), "id": "../x"}],
                [lane(1), lane(1)], [{**lane(1), "phone_pub": "nope"}], [{**lane(1), "vmos_pub": None}], [lane(i) for i in range(201)]):
        with pytest.raises(P.ProtoError):
            P.check_lanes(bad)


def test_assign_ports_is_stable_and_never_shares_a_pair():
    first = P.assign_ports(P.check_lanes([lane(1), lane(2), lane(3)]), [], 51800, 51899)
    assert [(x["phone_port"], x["vmos_port"]) for x in first] == [(51800, 51801), (51802, 51803), (51804, 51805)]
    # a phone is removed and another added: the others keep their ports; the new one takes the freed pair
    second = P.assign_ports(P.check_lanes([lane(1), lane(3), lane(4)]), first, 51800, 51899)
    got = {x["id"]: x["phone_port"] for x in second}
    assert got == {"p1": 51800, "p3": 51804, "p4": 51802}
    # a damaged list (two lanes on one pair, a port outside the range, an odd one) cannot make two phones share ports
    cur = [{"id": "p1", "phone_port": 51800}, {"id": "p2", "phone_port": 51800}, {"id": "p3", "phone_port": 70000}, {"id": "p4", "phone_port": 51801}, "junk", {"id": "p5", "phone_port": "x"}]
    third = P.assign_ports(P.check_lanes([lane(i) for i in range(1, 6)]), cur, 51800, 51899)
    ports = [x["phone_port"] for x in third]
    assert len(set(ports)) == 5 and all(p % 2 == 0 and 51800 <= p < 51899 for p in ports) and third[0]["phone_port"] == 51800
    assert all(x["vmos_port"] == x["phone_port"] + 1 for x in third)


def test_assign_ports_runs_out_in_plain_words():
    many = P.check_lanes([lane(i) for i in range(4)])
    with pytest.raises(P.ProtoError, match="room for 2 lanes"):
        P.assign_ports(many, [], 51800, 51803)
    assert len(P.assign_ports(many[:2], [], 51800, 51803)) == 2


def test_client_ip_is_ipv4_only():
    assert P.client_ip("203.0.113.9 50222 10.0.0.5 22") == "203.0.113.9"
    for bad in ("", None, "203.0.113.9", "x 1 2 3", "2001:db8::1 5 2001:db8::2 22", "203.0.113.9 1 2 3 4", "999.1.1.1 1 2 3"):
        with pytest.raises(P.ProtoError):
            P.client_ip(bad)
    assert ipaddress.ip_address(P.client_ip("127.0.0.1 1 127.0.0.1 22")).is_loopback
