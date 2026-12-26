"""Who a visitor is and where from, as far as one web request can tell.

The address. Through the Cloudflare tunnel every visitor reaches Yado One from this server's own loopback address (cloudflared runs here), and Cloudflare puts the real address in
``cf-connecting-ip``. That header is believed only when the request was really handed over on this server itself (``_from_this_server``), and only if it holds a public address: a
request from anywhere else could write anything in it. Otherwise the address the connection came from is used.

The web server (uvicorn, as ``vmos serve`` starts it) has usually put the visitor's address in place of the tunnel's loopback one by the time a request gets here, from the
X-Forwarded-For header Cloudflare wrote. That address is then used as it is. For the place, "handed over on this server itself" is therefore told by the address the request ARRIVED ON
being the loopback one, not only by the address it came from: looking only at where it came from took every visitor through the tunnel for one who had not come through it, and the
place was always *Unknown*.

The place. Cloudflare says which country a visitor is in (``cf-ipcountry``) on every request, and the city and region as well (``cf-ipcity``, ``cf-region``) when the "Add visitor
location headers" setting is on for the domain. They are believed only for a request that was handed over on this server itself, and only when the address they are about
(``cf-connecting-ip``) is the address being shown. Nothing is sent to any other company: an address that Cloudflare gives no place for is shown as *Unknown*. Addresses that are not on the internet are named for what they are (this server, the local network, Tailscale).
"""
from __future__ import annotations

import csv
import io
import ipaddress
import re
from urllib.parse import unquote

COUNTRIES = {
    "AD": "Andorra", "AE": "United Arab Emirates", "AF": "Afghanistan", "AG": "Antigua and Barbuda", "AI": "Anguilla", "AL": "Albania", "AM": "Armenia", "AO": "Angola",
    "AQ": "Antarctica", "AR": "Argentina", "AS": "American Samoa", "AT": "Austria", "AU": "Australia", "AW": "Aruba", "AX": "Åland Islands", "AZ": "Azerbaijan",
    "BA": "Bosnia and Herzegovina", "BB": "Barbados", "BD": "Bangladesh", "BE": "Belgium", "BF": "Burkina Faso", "BG": "Bulgaria", "BH": "Bahrain", "BI": "Burundi",
    "BJ": "Benin", "BL": "Saint Barthélemy", "BM": "Bermuda", "BN": "Brunei", "BO": "Bolivia", "BQ": "Caribbean Netherlands", "BR": "Brazil", "BS": "Bahamas", "BT": "Bhutan",
    "BV": "Bouvet Island", "BW": "Botswana", "BY": "Belarus", "BZ": "Belize", "CA": "Canada", "CC": "Cocos (Keeling) Islands", "CD": "DR Congo", "CF": "Central African Republic",
    "CG": "Republic of the Congo", "CH": "Switzerland", "CI": "Côte d'Ivoire", "CK": "Cook Islands", "CL": "Chile", "CM": "Cameroon", "CN": "China", "CO": "Colombia",
    "CR": "Costa Rica", "CU": "Cuba", "CV": "Cape Verde", "CW": "Curaçao", "CX": "Christmas Island", "CY": "Cyprus", "CZ": "Czechia", "DE": "Germany", "DJ": "Djibouti",
    "DK": "Denmark", "DM": "Dominica", "DO": "Dominican Republic", "DZ": "Algeria", "EC": "Ecuador", "EE": "Estonia", "EG": "Egypt", "EH": "Western Sahara", "ER": "Eritrea",
    "ES": "Spain", "ET": "Ethiopia", "FI": "Finland", "FJ": "Fiji", "FK": "Falkland Islands", "FM": "Micronesia", "FO": "Faroe Islands", "FR": "France", "GA": "Gabon",
    "GB": "United Kingdom", "GD": "Grenada", "GE": "Georgia", "GF": "French Guiana", "GG": "Guernsey", "GH": "Ghana", "GI": "Gibraltar", "GL": "Greenland", "GM": "Gambia",
    "GN": "Guinea", "GP": "Guadeloupe", "GQ": "Equatorial Guinea", "GR": "Greece", "GS": "South Georgia and the South Sandwich Islands", "GT": "Guatemala", "GU": "Guam",
    "GW": "Guinea-Bissau", "GY": "Guyana", "HK": "Hong Kong", "HM": "Heard Island and McDonald Islands", "HN": "Honduras", "HR": "Croatia", "HT": "Haiti", "HU": "Hungary",
    "ID": "Indonesia", "IE": "Ireland", "IL": "Israel", "IM": "Isle of Man", "IN": "India", "IO": "British Indian Ocean Territory", "IQ": "Iraq", "IR": "Iran", "IS": "Iceland",
    "IT": "Italy", "JE": "Jersey", "JM": "Jamaica", "JO": "Jordan", "JP": "Japan", "KE": "Kenya", "KG": "Kyrgyzstan", "KH": "Cambodia", "KI": "Kiribati", "KM": "Comoros",
    "KN": "Saint Kitts and Nevis", "KP": "North Korea", "KR": "South Korea", "KW": "Kuwait", "KY": "Cayman Islands", "KZ": "Kazakhstan", "LA": "Laos", "LB": "Lebanon",
    "LC": "Saint Lucia", "LI": "Liechtenstein", "LK": "Sri Lanka", "LR": "Liberia", "LS": "Lesotho", "LT": "Lithuania", "LU": "Luxembourg", "LV": "Latvia", "LY": "Libya",
    "MA": "Morocco", "MC": "Monaco", "MD": "Moldova", "ME": "Montenegro", "MF": "Saint Martin", "MG": "Madagascar", "MH": "Marshall Islands", "MK": "North Macedonia",
    "ML": "Mali", "MM": "Myanmar", "MN": "Mongolia", "MO": "Macao", "MP": "Northern Mariana Islands", "MQ": "Martinique", "MR": "Mauritania", "MS": "Montserrat", "MT": "Malta",
    "MU": "Mauritius", "MV": "Maldives", "MW": "Malawi", "MX": "Mexico", "MY": "Malaysia", "MZ": "Mozambique", "NA": "Namibia", "NC": "New Caledonia", "NE": "Niger",
    "NF": "Norfolk Island", "NG": "Nigeria", "NI": "Nicaragua", "NL": "Netherlands", "NO": "Norway", "NP": "Nepal", "NR": "Nauru", "NU": "Niue", "NZ": "New Zealand",
    "OM": "Oman", "PA": "Panama", "PE": "Peru", "PF": "French Polynesia", "PG": "Papua New Guinea", "PH": "Philippines", "PK": "Pakistan", "PL": "Poland",
    "PM": "Saint Pierre and Miquelon", "PN": "Pitcairn Islands", "PR": "Puerto Rico", "PS": "Palestine", "PT": "Portugal", "PW": "Palau", "PY": "Paraguay", "QA": "Qatar",
    "RE": "Réunion", "RO": "Romania", "RS": "Serbia", "RU": "Russia", "RW": "Rwanda", "SA": "Saudi Arabia", "SB": "Solomon Islands", "SC": "Seychelles", "SD": "Sudan",
    "SE": "Sweden", "SG": "Singapore", "SH": "Saint Helena", "SI": "Slovenia", "SJ": "Svalbard and Jan Mayen", "SK": "Slovakia", "SL": "Sierra Leone", "SM": "San Marino",
    "SN": "Senegal", "SO": "Somalia", "SR": "Suriname", "SS": "South Sudan", "ST": "São Tomé and Príncipe", "SV": "El Salvador", "SX": "Sint Maarten", "SY": "Syria",
    "SZ": "Eswatini", "TC": "Turks and Caicos Islands", "TD": "Chad", "TF": "French Southern Territories", "TG": "Togo", "TH": "Thailand", "TJ": "Tajikistan", "TK": "Tokelau",
    "TL": "Timor-Leste", "TM": "Turkmenistan", "TN": "Tunisia", "TO": "Tonga", "TR": "Türkiye", "TT": "Trinidad and Tobago", "TV": "Tuvalu", "TW": "Taiwan", "TZ": "Tanzania",
    "UA": "Ukraine", "UG": "Uganda", "UM": "U.S. Minor Outlying Islands", "US": "United States", "UY": "Uruguay", "UZ": "Uzbekistan", "VA": "Vatican City",
    "VC": "Saint Vincent and the Grenadines", "VE": "Venezuela", "VG": "British Virgin Islands", "VI": "U.S. Virgin Islands", "VN": "Vietnam", "VU": "Vanuatu",
    "WF": "Wallis and Futuna", "WS": "Samoa", "XK": "Kosovo", "YE": "Yemen", "YT": "Mayotte", "ZA": "South Africa", "ZM": "Zambia", "ZW": "Zimbabwe",
}
SPECIAL = {"T1": "Tor network"}                                             # Cloudflare's own codes: "XX" is "no country known", "T1" is a Tor exit
TAILSCALE = ipaddress.ip_network("100.64.0.0/10")
PASSED_ON = ("x-forwarded-for", "forwarded", "x-real-ip", "cf-connecting-ip", "true-client-ip", "x-forwarded-host", "via")       # the marks a tunnel or a proxy puts on a request it passes on
CLOUDFLARE = ("cf-ray", "cf-connecting-ip")                                 # on every request that came through Cloudflare: a visitor cannot take them off
_ODD = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069<>]")


def _loopback(addr) -> bool:
    try:
        return ipaddress.ip_address(str(addr or "").split("%")[0]).is_loopback
    except ValueError:
        return False


def _peer(request) -> str:
    """The address the web server gives for where the request came from ("" when it gives none)."""
    return (request.client.host if request.client else "") or ""


def _arrived_on(request) -> str:
    """The address of this server that the request arrived on ("" when that cannot be told: a Unix socket, or something that is not a real request)."""
    srv = (getattr(request, "scope", None) or {}).get("server")
    try:
        return str(srv[0] or "")
    except (TypeError, IndexError, KeyError):
        return ""


def _text(raw: str, limit: int = 80) -> str:
    """A place name from a header: undo the UTF-8 that was read as Latin-1, drop anything odd, keep it short."""
    t = unquote(str(raw or "")).strip()
    try:
        t = t.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        pass
    return " ".join(_ODD.sub("", t).split())[:limit]


def arrival(request) -> str:
    """How a request reached this server, for whoever has to decide what the address it shows is worth:

      "direct"  straight from the computer it seems to come from: the address is the connection's own;
      "public"  through Cloudflare (it carries Cloudflare's marks): from somewhere on the Internet, whatever address it shows. A visitor cannot take the marks off; a computer on the
                network can put them on its own request, which only makes its address count for less;
      "passed"  handed on by some other program, so the address is only what that program said, or it cannot be told how it came.

    A request is direct only if it arrived on one of this server's network addresses and carries no mark of having been passed on. One that arrived on the server's own loopback address
    was handed over by a program on this server: the Cloudflare tunnel delivers every visitor of the public address that way. The web server (uvicorn) then takes the address from the last
    entry of the X-Forwarded-For header that program wrote, or has only this server's own. Cloudflare writes the visitor's real address there, so a visitor cannot choose it, but it is still
    an address somebody else reported; and a program that handed a visitor's own header on untouched would let the visitor choose. A Unix socket has no address at all: everything is
    handed on then. None of these means refused. They say how much the address may be trusted for."""
    if any(h in request.headers for h in CLOUDFLARE):
        return "public"
    try:
        here = ipaddress.ip_address(_arrived_on(request).split("%")[0])
    except ValueError:
        return "passed"
    return "passed" if here.is_loopback or any(h in request.headers for h in PASSED_ON) else "direct"


def _from_this_server(request) -> bool:
    """Was this request handed over by a program on this server itself, the way the Cloudflare tunnel hands over every visitor of the public address? Then, and only then, what
    Cloudflare's headers say is believed. Either the connection came from this server's loopback address, or (the web server has already put the visitor's address in its place) it
    arrived ON the loopback address. Nobody on the network or out on the Internet can make a connection arrive there."""
    return _loopback(_peer(request)) or _loopback(_arrived_on(request))


def client_ip(request) -> str:
    """The address the visitor really came from (see the top of this file). When the web server has already taken the visitor's address from what the tunnel wrote, that address is used
    as it is: cf-connecting-ip is only turned to while the request still shows this server's own address. (A forwarder other than Cloudflare may hand a visitor's own cf-connecting-ip
    on untouched, and the limits on signing in are counted by this address.)"""
    peer = _peer(request)
    if _loopback(peer):
        try:
            seen = ipaddress.ip_address((request.headers.get("cf-connecting-ip") or "").strip())
            if seen.is_global:
                return str(seen)
        except ValueError:
            pass
    return peer


def place_of(request, ip: str) -> str:
    """Where that address is: a place name from Cloudflare's headers, or what kind of private address it is."""
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return ""
    if a.is_loopback:
        return "This server"
    if a.version == 4 and a in TAILSCALE:
        return "Tailscale network"
    if not a.is_global:
        return "Local network"
    if not _from_this_server(request):                                           # not through the tunnel: nobody has said where this address is
        return "Unknown"
    named = (request.headers.get("cf-connecting-ip") or "").strip()
    if named:                                                                    # the place Cloudflare gives is the place of the address it names: is that this one?
        try:
            if ipaddress.ip_address(named) != a:
                return "Unknown"
        except ValueError:
            return "Unknown"
    code = _text(request.headers.get("cf-ipcountry"), 2).upper()
    if code in SPECIAL:
        return SPECIAL[code]
    city, region = _text(request.headers.get("cf-ipcity")), _text(request.headers.get("cf-region"))
    country = COUNTRIES.get(code, "")
    parts = [city, region if region.lower() != city.lower() else "", country]
    return ", ".join(p for p in parts if p) or "Unknown"


def who(request) -> tuple[str, str]:
    """(address, place) for one request."""
    ip = client_ip(request)
    return ip, place_of(request, ip)


# ---- CSV ---------------------------------------------------------------------------------------------------------------------------------
def safe_cell(v) -> str:
    """One cell of a spreadsheet file. A cell that starts with = + - @ (or a tab or return) is read by Excel and others as a formula, so visitors' words get a quote mark in front."""
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def csv_bytes(header: list[str], rows: list[list]) -> bytes:
    """A UTF-8 CSV with a byte-order mark, so Excel shows accents and other scripts right."""
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\r\n")
    w.writerow(header)
    for r in rows:
        w.writerow([safe_cell(c) for c in r])
    return b"\xef\xbb\xbf" + out.getvalue().encode("utf-8")
