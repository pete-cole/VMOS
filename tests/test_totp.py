"""TOTP codes against RFC 6238's own SHA-1 test vector, plus the window, the secret and the URI."""
from vmos import totp

RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"   # base32 of ASCII "12345678901234567890", the RFC 6238 SHA-1 key


def test_matches_the_rfc_6238_vector():
    assert totp.code_now(RFC_SECRET, now=59) == "287082"                  # RFC's 8-digit 94287082 -> last 6
    assert totp.code_now(RFC_SECRET, now=1111111109) == "081804"


def test_verify_accepts_the_current_code_and_the_drift_window():
    assert totp.verify(RFC_SECRET, "287082", now=59)
    assert totp.verify(RFC_SECRET, "287082", now=59 + 29)                 # same 30s step
    assert totp.verify(RFC_SECRET, "287082", now=59 + 30)                 # next step, within ±1 window
    assert not totp.verify(RFC_SECRET, "287082", now=59 + 90)             # two steps away: no
    assert totp.verify(RFC_SECRET, " 287 082 ", now=59)                   # spaces tolerated


def test_verify_rejects_junk():
    for bad in ["", "12345", "1234567", "abcdef", "12 34", None]:
        assert not totp.verify(RFC_SECRET, bad, now=59)
    assert not totp.verify("", "287082", now=59)


def test_new_secret_is_base32_and_usable():
    s = totp.new_secret()
    assert s and s == s.strip() and "=" not in s
    assert totp.verify(s, totp.code_now(s, now=1000), now=1000)


def test_uri_is_otpauth_with_issuer_and_secret():
    u = totp.uri("ABCDEF", account="admin")
    assert u.startswith("otpauth://totp/") and "secret=ABCDEF" in u and "issuer=Yado+One" in u and "digits=6" in u


def test_recovery_codes_hash_stably_and_ignore_formatting():
    codes = totp.recovery_codes(10)
    assert len(codes) == 10 and all("-" in c for c in codes)
    c = codes[0]
    assert totp.recovery_hash(c) == totp.recovery_hash(c.upper().replace("-", "")) != totp.recovery_hash(codes[1])
