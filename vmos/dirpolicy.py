"""Directory Services Policy: what a policy can set, the ready-made policies, and the code that turns choices into the files Windows reads (and back).

A policy is a Group Policy object on the directory server. Windows computers that joined the domain read it by themselves: a settings file (Registry.pol) and, for
sign-in and file auditing, an audit file. This module knows nothing about the network: it only builds those files from a list of choices, and reads them back into choices,
so it can be tested without a directory server. Linux computers read the Samba settings in the same files, if they run Samba's policy client.
"""
from __future__ import annotations

import base64
import copy
import json
import re
import struct
import time
import uuid

# ---- the file formats ---------------------------------------------------------------------------------------------------------
REG_TYPES = {"sz": 1, "expand": 2, "binary": 3, "dword": 4, "multi": 7, "qword": 11}
REG_NAMES = {v: k for k, v in REG_TYPES.items()}
PREG_HEAD = b"PReg\x01\x00\x00\x00"
MAX_FILE = 500 * 1024


def _u16(s: str) -> bytes:
    return s.encode("utf-16-le")


def preg_encode(entries) -> bytes:
    """Registry.pol: [(key, value name, type, data)]. dword/qword take a number, sz/expand a text, multi a list of texts, binary bytes."""
    out = bytearray(PREG_HEAD)
    for key, name, typ, data in entries:
        if typ == "dword":
            raw = struct.pack("<I", int(data) & 0xFFFFFFFF)
        elif typ == "qword":
            raw = struct.pack("<Q", int(data))
        elif typ == "binary":
            raw = bytes(data)
        elif typ == "multi":
            raw = _u16("\0".join(data) + "\0\0") if data else _u16("\0\0")
        else:
            raw = _u16(str(data) + "\0")
        out += _u16("[") + _u16(key + "\0") + _u16(";") + _u16(name + "\0") + _u16(";") + struct.pack("<I", REG_TYPES[typ]) + _u16(";") + struct.pack("<I", len(raw)) + _u16(";") + raw + _u16("]")
    return bytes(out)


def _read_z(raw: bytes, at: int):
    """A NUL-terminated UTF-16 text starting at `at`: (text, position after the NUL)."""
    i = at
    while i + 1 < len(raw):
        if raw[i] == 0 and raw[i + 1] == 0:
            return raw[at:i].decode("utf-16-le"), i + 2
        i += 2
    raise ValueError("The policy file is cut short.")


def preg_decode(raw: bytes) -> list[tuple]:
    if raw[:8] != PREG_HEAD:
        raise ValueError("This is not a Registry.pol file.")
    i, out = 8, []
    while i < len(raw):
        if raw[i:i + 2] != _u16("["):
            raise ValueError("The policy file is not valid.")
        key, i = _read_z(raw, i + 2)
        if raw[i:i + 2] != _u16(";"):
            raise ValueError("The policy file is not valid.")
        name, i = _read_z(raw, i + 2)
        if raw[i:i + 2] != _u16(";") or raw[i + 6:i + 8] != _u16(";") or raw[i + 12:i + 14] != _u16(";"):
            raise ValueError("The policy file is not valid.")
        typ = struct.unpack("<I", raw[i + 2:i + 6])[0]
        size = struct.unpack("<I", raw[i + 8:i + 12])[0]
        i += 14
        data = raw[i:i + size]
        if len(data) != size or raw[i + size:i + size + 2] != _u16("]"):
            raise ValueError("The policy file is not valid.")
        i += size + 2
        t = REG_NAMES.get(typ, "binary")
        if t == "dword" and size == 4:
            val = struct.unpack("<I", data)[0]
        elif t == "qword" and size == 8:
            val = struct.unpack("<Q", data)[0]
        elif t in ("sz", "expand"):
            val = data.decode("utf-16-le", "replace").rstrip("\0")
        elif t == "multi":
            val = [x for x in data.decode("utf-16-le", "replace").split("\0") if x]
        else:
            val = bytes(data)
            t = "binary" if t not in ("dword", "qword") else t
        out.append((key, name, t, val))
    return out


# Advanced audit settings: the name, the id the audit file wants.
_AG = "-69AE-11D9-BED3-505054503030"
AUDIT_SUBS = {
    "Audit Credential Validation": "{0CCE923F" + _AG + "}", "Audit User Account Management": "{0CCE9235" + _AG + "}", "Audit Security Group Management": "{0CCE9237" + _AG + "}",
    "Audit Computer Account Management": "{0CCE9236" + _AG + "}", "Audit Process Creation": "{0CCE922B" + _AG + "}", "Audit Logon": "{0CCE9215" + _AG + "}",
    "Audit Logoff": "{0CCE9216" + _AG + "}", "Audit Account Lockout": "{0CCE9217" + _AG + "}", "Audit Special Logon": "{0CCE921B" + _AG + "}",
    "Audit Audit Policy Change": "{0CCE922F" + _AG + "}", "Audit Authentication Policy Change": "{0CCE9230" + _AG + "}", "Audit Sensitive Privilege Use": "{0CCE9228" + _AG + "}",
    "Audit Security State Change": "{0CCE9210" + _AG + "}", "Audit Security System Extension": "{0CCE9211" + _AG + "}", "Audit System Integrity": "{0CCE9212" + _AG + "}",
    "Audit Removable Storage": "{0CCE9245" + _AG + "}", "Audit Detailed File Share": "{0CCE9244" + _AG + "}",
}
AUDIT_GUID_NAME = {v.upper(): k for k, v in AUDIT_SUBS.items()}
AUDIT_WORDS = {0: "No Auditing", 1: "Success", 2: "Failure", 3: "Success and Failure"}
AUDIT_HEAD = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value"


def audit_encode(rows: dict) -> bytes:
    lines = [AUDIT_HEAD] + [f",System,{sub},{AUDIT_SUBS[sub]},{AUDIT_WORDS[v]},,{v}" for sub, v in rows.items()]
    return ("\r\n".join(lines) + "\r\n").encode("utf-8")


def audit_decode(raw: bytes) -> dict:
    out = {}
    for line in raw.decode("utf-8-sig", "replace").splitlines()[1:]:
        p = line.split(",")
        if len(p) >= 7 and p[3].upper() in AUDIT_GUID_NAME and p[6].strip().isdigit():
            out[AUDIT_GUID_NAME[p[3].upper()]] = int(p[6])
    return out


# The kinds of settings Windows has an extension for, and the ids it wants in a policy's list.
CSE_REGISTRY, TOOL_REGISTRY_M, TOOL_REGISTRY_U = "{35378EAC-683F-11D2-A89A-00C04FBBCFA2}", "{D02B1F72-3407-48AE-BA88-E8213C6761F1}", "{D02B1F73-3407-48AE-BA88-E8213C6761F1}"
CSE_AUDIT, TOOL_AUDIT = "{F3CCC681-B74C-4060-9F26-CD84525DCA2A}", "{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}"


def extension_text(parts: list[tuple[str, str]]) -> str:
    return "".join(f"[{a}{b}]" for a, b in sorted(parts))


# ---- the catalog of settings --------------------------------------------------------------------------------------------------
AREAS = ["Sign-in and accounts", "Network and firewall", "Malware protection", "Updates", "Logging and auditing", "Devices and data", "Remote access",
         "Privacy and diagnostics", "Browser (Edge)", "Desktop and users", "Linux computers"]

CATALOG: list[dict] = []
BY_ID: dict[str, dict] = {}


def R(key, name, data, typ="dword", scope="machine"):
    return ("reg", scope, key, name, typ, data)


def A(sub, value):
    return ("aud", sub, value)


def _add(d):
    d.setdefault("os", "windows")
    d.setdefault("scope", "computer")
    d.setdefault("note", "")
    d.setdefault("restart", False)
    assert d["id"] not in BY_ID, d["id"]
    CATALOG.append(d)
    BY_ID[d["id"]] = d
    return d


def toggle(id, area, title, help, on, off=None, **kw):
    values = [("on", "On")] + ([("off", "Off")] if off is not None else [])
    table = {"on": on, "off": off}
    return _add(dict(id=id, area=area, title=title, help=help, kind="toggle", values=values, default="on", options={k: table[k] for k, _ in values},
                     make=lambda v, ctx, t=table: list(t[v]), **kw))


def choice(id, area, title, help, options, **kw):
    return _add(dict(id=id, area=area, title=title, help=help, kind="choice", values=[(k, label) for k, label, _ in options], default=options[0][0],
                     options={k: em for k, _, em in options}, make=lambda v, ctx, o={k: em for k, _, em in options}: list(o[v]), **kw))


def number(id, area, title, help, lo, hi, unit, default, make, back, **kw):
    return _add(dict(id=id, area=area, title=title, help=help, kind="number", lo=lo, hi=hi, unit=unit, default=default, make=lambda v, ctx: make(int(v)), back=back, **kw))


def text(id, area, title, help, make, back, maxlen=200, multiline=False, default="", **kw):
    return _add(dict(id=id, area=area, title=title, help=help, kind="text", maxlen=maxlen, multiline=multiline, default=default, make=make, back=back, **kw))


SYS = "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"
LSA = "System\\CurrentControlSet\\Control\\Lsa"
LMW = "System\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters"
LMS = "System\\CurrentControlSet\\Services\\LanmanServer\\Parameters"
FW = "Software\\Policies\\Microsoft\\WindowsFirewall\\"
PROFILES = ("DomainProfile", "StandardProfile", "PublicProfile")
DEF = "Software\\Policies\\Microsoft\\Windows Defender"
WU = "Software\\Policies\\Microsoft\\Windows\\WindowsUpdate"
WUAU = WU + "\\AU"
TS = "Software\\Policies\\Microsoft\\Windows NT\\Terminal Services"
EDGE = "Software\\Policies\\Microsoft\\Edge"
EVT = "Software\\Policies\\Microsoft\\Windows\\EventLog\\"
USBK = "Software\\Policies\\Microsoft\\Windows\\RemovableStorageDevices\\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}"
EXPL = "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer"
UNIX = "Software\\Policies\\Samba\\Unix Settings\\"
A_ = "Sign-in and accounts"
N_ = "Network and firewall"
M_ = "Malware protection"
U_ = "Updates"
L_ = "Logging and auditing"
D_ = "Devices and data"
RA = "Remote access"
P_ = "Privacy and diagnostics"
E_ = "Browser (Edge)"
DU = "Desktop and users"
LX = "Linux computers"

# -- sign-in and accounts
toggle("signin_cad", A_, "Ask people to press Ctrl+Alt+Del before signing in", "Stops fake sign-in screens from stealing passwords, because only Windows itself reacts to that key combination.",
       [R(SYS, "DisableCAD", 0)], [R(SYS, "DisableCAD", 1)])
toggle("signin_hide_last", A_, "Do not show the name of the last person who signed in", "The sign-in screen starts empty, so a visitor cannot see a valid account name.",
       [R(SYS, "DontDisplayLastUserName", 1)], [R(SYS, "DontDisplayLastUserName", 0)])
number("signin_idle_lock", A_, "Lock the screen after the computer sits idle", "After this many minutes without keyboard or mouse use the screen locks, and the password is needed again.",
       1, 240, "minutes", 15, lambda v: [R(SYS, "InactivityTimeoutSecs", v * 60)], lambda d: int(d) // 60 if int(d) % 60 == 0 else None)
number("signin_cached", A_, "How many past sign-ins a computer remembers when the directory is unreachable", "A laptop needs a few so people can still sign in away from the office. A server or a shared PC should remember none.",
       0, 10, "sign-ins", 2, lambda v: [R("Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "CachedLogonsCount", str(v), "sz")], lambda d: int(d),
       note="Stays on the computer after the policy is removed.")
text("signin_notice_title", A_, "Sign-in notice: title", "The heading of a message people must accept before they can sign in (many rules and insurers ask for one).",
     lambda v, ctx: [R(SYS, "LegalNoticeCaption", v, "sz")], lambda d: str(d), maxlen=100, default="Authorised use only")
text("signin_notice_text", A_, "Sign-in notice: message", "The message itself, for example who may use the computer and that use may be recorded.",
     lambda v, ctx: [R(SYS, "LegalNoticeText", v, "sz")], lambda d: str(d), maxlen=900, multiline=True,
     default="This computer is for authorised use only. Your use may be monitored and recorded. By continuing you agree to the company's acceptable use rules.")
toggle("signin_uac", A_, "Keep “Do you want to allow this app to make changes?” prompts on", "Administrators confirm elevated actions on a protected screen, and standard users cannot approve them at all.",
       [R(SYS, "EnableLUA", 1), R(SYS, "ConsentPromptBehaviorAdmin", 2), R(SYS, "ConsentPromptBehaviorUser", 0), R(SYS, "PromptOnSecureDesktop", 1)])
toggle("signin_ntlmv2", A_, "Use only the modern password check (NTLMv2) between computers", "Old password-check methods can be cracked in minutes. Very old devices (some old network drives and printers) may stop connecting.",
       [R(LSA, "LmCompatibilityLevel", 5), R(LSA, "NoLMHash", 1)], note="Stays on the computer after the policy is removed.")
toggle("signin_anon", A_, "Refuse anonymous questions about accounts and shares", "A computer will not tell strangers which accounts and shared folders it has.",
       [R(LSA, "RestrictAnonymous", 1), R(LSA, "RestrictAnonymousSAM", 1), R(LSA, "EveryoneIncludesAnonymous", 0)], note="Stays on the computer after the policy is removed.")
toggle("signin_lsa", A_, "Protect the sign-in service from password-stealing tools", "Windows runs its security service in a protected mode, which blocks tools that read passwords from memory.",
       [R(LSA, "RunAsPPL", 1)], restart=True, note="Needs a restart. Some older security programs are not compatible. Stays on the computer after the policy is removed.")
toggle("signin_wdigest", A_, "Do not keep readable copies of passwords in memory", "Turns off an old sign-in method (WDigest) that kept the password in memory where attack tools can read it.",
       [R("System\\CurrentControlSet\\Control\\SecurityProviders\\WDigest", "UseLogonCredential", 0)], note="Stays on the computer after the policy is removed.")

# -- network and firewall
toggle("fw_on", N_, "Windows Firewall switched on", "The built-in firewall is on for the office network, home networks and public networks.",
       [R(FW + p, "EnableFirewall", 1) for p in PROFILES], [R(FW + p, "EnableFirewall", 0) for p in PROFILES])
toggle("fw_inbound", N_, "Block connections nobody asked for", "Other computers cannot start a connection to this one unless a rule allows it.",
       [R(FW + p, "DefaultInboundAction", 1) for p in PROFILES], [R(FW + p, "DefaultInboundAction", 0) for p in PROFILES])
toggle("fw_log", N_, "Keep a log of blocked connections", "Records connections the firewall refused, which helps to see scans and attacks afterwards (16 MB log).",
       [R(FW + p + "\\Logging", n, v) for p in PROFILES for n, v in (("LogDroppedPackets", 1), ("LogFileSize", 16384))])
toggle("net_smb1", N_, "Turn off the old SMB 1 file-sharing protocol", "SMB 1 is more than 30 years old and is how several big worms spread. Almost nothing needs it today.",
       [R(LMS, "SMB1", 0)], restart=True, note="Needs a restart. Stays on the computer after the policy is removed.")
toggle("net_smb_sign", N_, "Require signed file-sharing traffic", "Shared-folder traffic is signed, so it cannot be changed on the way. Can be a little slower on very old equipment.",
       [R(LMW, "RequireSecuritySignature", 1), R(LMW, "EnableSecuritySignature", 1), R(LMS, "RequireSecuritySignature", 1), R(LMS, "EnableSecuritySignature", 1)],
       note="Stays on the computer after the policy is removed.")
toggle("net_guest", N_, "Refuse guest sign-ins to shared folders", "A computer will not connect to a shared folder that lets anybody in without a password.",
       [R("Software\\Policies\\Microsoft\\Windows\\LanmanWorkstation", "AllowInsecureGuestAuth", 0)])
toggle("net_llmnr", N_, "Turn off LLMNR name guessing", "When a name is not found, Windows shouts the name to the whole network and believes any answer. Attackers love it.",
       [R("Software\\Policies\\Microsoft\\Windows NT\\DNSClient", "EnableMulticast", 0)])

# -- malware protection
toggle("def_realtime", M_, "Microsoft Defender real-time protection", "Files, downloads and running programs are checked for malware as they are used.",
       [R(DEF + "\\Real-Time Protection", n, 0) for n in ("DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableIOAVProtection")],
       [R(DEF + "\\Real-Time Protection", n, 1) for n in ("DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableIOAVProtection")])
toggle("def_cloud", M_, "Ask Microsoft's cloud about unknown files", "New threats are recognised within seconds, long before a normal update. Only fingerprints of suspicious files are sent.",
       [R(DEF + "\\Spynet", "SpynetReporting", 2), R(DEF + "\\Spynet", "SubmitSamplesConsent", 1)], [R(DEF + "\\Spynet", "SpynetReporting", 0), R(DEF + "\\Spynet", "SubmitSamplesConsent", 2)])
choice("def_cloud_level", M_, "How cautious Defender is with unknown files", "A higher level blocks more unknown files until the cloud has judged them. A few legitimate new programs may be held for a short while.",
       [("high", "High", [R(DEF + "\\MpEngine", "MpCloudBlockLevel", 2)]), ("high_plus", "High plus (blocks more, waits up to 50 seconds)", [R(DEF + "\\MpEngine", "MpCloudBlockLevel", 4), R(DEF + "\\MpEngine", "MpBafsExtendedTimeout", 50)]),
        ("normal", "Normal", [R(DEF + "\\MpEngine", "MpCloudBlockLevel", 0)])])
choice("def_pua", M_, "Unwanted programs (adware, bundled toolbars)", "Programs that are not exactly viruses but nobody wants: bundled toolbars, coin miners, aggressive adware.",
       [("block", "Block them", [R(DEF, "PUAProtection", 1)]), ("audit", "Only record them", [R(DEF, "PUAProtection", 2)]), ("off", "Allow them", [R(DEF, "PUAProtection", 0)])])
choice("def_netprot", M_, "Block connections to dangerous websites from any program", "Defender stops programs (not just the browser) from reaching sites known for scams and malware.",
       [("block", "Block", [R(DEF + "\\Windows Defender Exploit Guard\\Network Protection", "EnableNetworkProtection", 1)]),
        ("audit", "Only record", [R(DEF + "\\Windows Defender Exploit Guard\\Network Protection", "EnableNetworkProtection", 2)]),
        ("off", "Off", [R(DEF + "\\Windows Defender Exploit Guard\\Network Protection", "EnableNetworkProtection", 0)])])
ASR_RULES = ["be9ba2d9-53ea-4cdc-84e5-9b1eeee46550", "d4f940ab-401b-4efc-aadc-ad5f3c50688a", "3b576869-a4ec-4529-8536-b80a7769e899", "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84",
             "d3e037e1-3eb8-44c8-a917-57927947596d", "5beb7efe-fd9a-4556-801d-275e5ffc04cc", "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b", "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2",
             "56a863a9-875e-4185-98a7-b882c64b5ce5"]
_ASR = DEF + "\\Windows Defender Exploit Guard\\ASR"
choice("def_asr", M_, "Block the tricks malware uses to get in (attack surface reduction)", "Nine rules from Microsoft's recommended set: e-mail attachments that start programs, Office files that launch other programs, hidden scripts, password theft from memory and more. "
       "“Only record” lets you see what would be blocked before you switch it on.",
       [("block", "Block", [R(_ASR, "ExploitGuard_ASR_Rules", 1)] + [R(_ASR + "\\Rules", g, "1", "sz") for g in ASR_RULES]),
        ("audit", "Only record", [R(_ASR, "ExploitGuard_ASR_Rules", 1)] + [R(_ASR + "\\Rules", g, "2", "sz") for g in ASR_RULES])])
number("def_scan_hour", M_, "Run a quick virus scan every day at", "The hour of the day (0 is midnight, 13 is 1 pm) when Defender scans the most-used places. Pick a time when computers are on but not busy.",
       0, 23, "o'clock", 12, lambda v: [R(DEF + "\\Scan", "ScheduleDay", 0), R(DEF + "\\Scan", "ScheduleQuickScanTime", v * 60)], lambda d: int(d) // 60 if int(d) % 60 == 0 else None, primary=1)

# -- updates
choice("wu_auto", U_, "Windows updates", "Updates close the holes attackers use. Installing them by themselves is the single most useful thing to switch on.",
       [("install", "Download and install automatically", [R(WUAU, "NoAutoUpdate", 0), R(WUAU, "AUOptions", 4), R(WUAU, "ScheduledInstallDay", 0)]),
        ("notify", "Tell an administrator first (servers)", [R(WUAU, "NoAutoUpdate", 0), R(WUAU, "AUOptions", 2)]), ("off", "Do not update automatically", [R(WUAU, "NoAutoUpdate", 1)])])
number("wu_hour", U_, "Install updates at", "The hour (0 is midnight) when automatic updates are installed. Choose a time when computers are on but nobody is working.",
       0, 23, "o'clock", 3, lambda v: [R(WUAU, "ScheduledInstallTime", v)], lambda d: int(d))
toggle("wu_noreboot", U_, "Never restart a computer that somebody is signed in to", "An update that needs a restart waits until the person has signed out, so nobody loses unsaved work.",
       [R(WUAU, "NoAutoRebootWithLoggedOnUsers", 1)], [R(WUAU, "NoAutoRebootWithLoggedOnUsers", 0)])
number("wu_defer", U_, "Wait this long before installing monthly updates", "Gives Microsoft time to withdraw a faulty update. 0 means as soon as it is released; 7 is a common compromise.",
       0, 30, "days", 7, lambda v: [R(WU, "DeferQualityUpdates", 1), R(WU, "DeferQualityUpdatesPeriodinDays", v)], lambda d: int(d), primary=1)
toggle("wu_nodrivers", U_, "Do not install drivers through Windows Update", "Drivers come from the computer maker or are installed by an administrator, so a new driver cannot surprise anybody.",
       [R(WU, "ExcludeWUDriversInQualityUpdate", 1)])

# -- logging and auditing
toggle("audit_logon", L_, "Record who signs in and out, and failed sign-ins", "The security log gets a line for every sign-in, sign-out, locked account and special-privilege sign-in.",
       [A("Audit Logon", 3), A("Audit Logoff", 1), A("Audit Account Lockout", 2), A("Audit Special Logon", 1)])
toggle("audit_accounts", L_, "Record changes to accounts and groups", "New accounts, password resets, group changes and password checks are written to the security log.",
       [A("Audit Credential Validation", 3), A("Audit User Account Management", 3), A("Audit Security Group Management", 1), A("Audit Computer Account Management", 1)])
toggle("audit_changes", L_, "Record changes to security settings", "Policy changes, switching the audit system off and other tampering with security leave a trace.",
       [A("Audit Audit Policy Change", 1), A("Audit Authentication Policy Change", 1), A("Audit Security State Change", 1), A("Audit Security System Extension", 1), A("Audit System Integrity", 3)])
toggle("audit_process", L_, "Record every program that starts, with its full command", "The single most useful record after a break-in: what was started, by whom, and with what options. Makes the security log grow faster.",
       [A("Audit Process Creation", 1), R("Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit", "ProcessCreationIncludeCmdLine_Enabled", 1)])
toggle("audit_priv", L_, "Record use of powerful privileges", "Actions such as taking ownership of files or loading drivers are logged. Produces a lot of entries on busy servers.",
       [A("Audit Sensitive Privilege Use", 3)])
toggle("audit_media", L_, "Record USB drives and shared-folder access", "Shows when a USB drive was used and who tried to open shared files they may not use.",
       [A("Audit Removable Storage", 3), A("Audit Detailed File Share", 2)])
toggle("log_powershell", L_, "Record everything PowerShell runs", "Most modern attacks use PowerShell. This keeps a copy of every script and command it runs, even hidden ones.",
       [R("Software\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging", "EnableScriptBlockLogging", 1), R("Software\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging", "EnableModuleLogging", 1),
        R("Software\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging\\ModuleNames", "*", "*", "sz")])
toggle("log_size", L_, "Keep bigger event logs", "The security log keeps about 190 MB and the others 32 MB, so evidence is not overwritten within days.",
       [R(EVT + "Security", "MaxSize", 196608), R(EVT + "Application", "MaxSize", 32768), R(EVT + "System", "MaxSize", 32768)])

# -- devices and data
choice("usb_storage", D_, "USB drives and memory cards", "Keeps company data from walking out on a USB stick, and malware from walking in.",
       [("readonly", "Can be read but not written to", [R(USBK, "Deny_Write", 1)]),
        ("block", "Blocked completely", [R(USBK, "Deny_Read", 1), R(USBK, "Deny_Write", 1), R(USBK, "Deny_Execute", 1)])])
toggle("autoplay_off", D_, "Turn off AutoPlay and AutoRun", "Nothing starts by itself when a USB drive or disc is inserted.",
       [R(EXPL, "NoDriveTypeAutoRun", 255), R(EXPL, "NoAutorun", 1)])

# -- remote access
choice("rdp_access", RA, "Remote Desktop connections to this computer", "Remote Desktop lets people (and attackers) use the computer from elsewhere. Switch it off wherever it is not needed.",
       [("allow", "Allow", [R(TS, "fDenyTSConnections", 0)]), ("deny", "Do not allow", [R(TS, "fDenyTSConnections", 1)])])
toggle("rdp_secure", RA, "Make Remote Desktop safer", "People must sign in before the connection is set up (network level authentication), traffic uses TLS and the highest encryption.",
       [R(TS, "UserAuthentication", 1), R(TS, "SecurityLayer", 2), R(TS, "MinEncryptionLevel", 3)])
number("rdp_idle", RA, "Disconnect an idle Remote Desktop session after", "A forgotten session stays open forever otherwise, and anybody who reaches that screen has the person's access.",
       1, 1440, "minutes", 30, lambda v: [R(TS, "MaxIdleTime", v * 60000)], lambda d: int(d) // 60000 if int(d) % 60000 == 0 else None)
toggle("rdp_drives", RA, "Do not share this computer's drives into Remote Desktop sessions", "Files cannot be copied silently between the remote computer and the person's own computer.",
       [R(TS, "fDisableCdm", 1)])

# -- privacy and diagnostics
toggle("priv_telemetry", P_, "Send only the required diagnostic data to Microsoft", "Windows sends the least it can. Feedback pop-ups are switched off.",
       [R("Software\\Policies\\Microsoft\\Windows\\DataCollection", "AllowTelemetry", 1), R("Software\\Policies\\Microsoft\\Windows\\DataCollection", "DoNotShowFeedbackNotifications", 1)])
toggle("priv_consumer", P_, "No suggested apps, ads or tips", "Turns off the “suggested” apps, promoted tiles and the advertising number, so work PCs stay work PCs.",
       [R("Software\\Policies\\Microsoft\\Windows\\CloudContent", "DisableWindowsConsumerFeatures", 1), R("Software\\Policies\\Microsoft\\Windows\\AdvertisingInfo", "DisabledByGroupPolicy", 1)])
toggle("time_sync", P_, "Keep the clock in step with the domain", "Sign-in only works when clocks agree within five minutes. This makes every computer follow the directory server.",
       [R("Software\\Policies\\Microsoft\\W32time\\Parameters", "Type", "NT5DS", "sz"), R("Software\\Policies\\Microsoft\\W32time\\TimeProviders\\NtpClient", "Enabled", 1)])

# -- debloat (reversible: these switch Windows's consumer extras off through policy, nothing is removed, so a computer still updates, syncs time and applies policy normally)
toggle("priv_onedrive", P_, "Do not install or run OneDrive", "Stops the personal OneDrive sync client from installing and running on the computer. Removing the policy lets it come back.",
       [R("Software\\Policies\\Microsoft\\Windows\\OneDrive", "DisableFileSyncNGSC", 1)], [R("Software\\Policies\\Microsoft\\Windows\\OneDrive", "DisableFileSyncNGSC", 0)])
toggle("priv_websearch", P_, "No web results or Cortana in search", "The Start-menu search looks only on this computer: no Bing web results and no Cortana.",
       [R("Software\\Policies\\Microsoft\\Windows\\Windows Search", "DisableWebSearch", 1), R("Software\\Policies\\Microsoft\\Windows\\Windows Search", "ConnectedSearchUseWeb", 0), R("Software\\Policies\\Microsoft\\Windows\\Windows Search", "AllowCortana", 0)])
toggle("priv_widgets", P_, "Hide the Widgets board (news and interests)", "Turns off the Widgets panel and its news feed on the taskbar.",
       [R("Software\\Policies\\Microsoft\\Dsh", "AllowNewsAndInterests", 0)], [R("Software\\Policies\\Microsoft\\Dsh", "AllowNewsAndInterests", 1)])
toggle("priv_chat", P_, "Remove the consumer Chat (Teams) taskbar icon", "Hides the built-in personal Microsoft Teams chat icon. The full Teams app, if installed, is unaffected.",
       [R("Software\\Policies\\Microsoft\\Windows\\Windows Chat", "ChatIcon", 3)], [R("Software\\Policies\\Microsoft\\Windows\\Windows Chat", "ChatIcon", 0)])

# -- browser
toggle("edge_smartscreen", E_, "Edge warns about dangerous sites and downloads, and cannot be told to ignore it", "SmartScreen checks sites and files against Microsoft's list. People cannot click through the warning.",
       [R(EDGE, n, 1) for n in ("SmartScreenEnabled", "SmartScreenPuaEnabled", "PreventSmartScreenPromptOverride", "PreventSmartScreenPromptOverrideForFiles")])
toggle("edge_passwords", E_, "Edge does not offer to save passwords", "Passwords belong in a password manager, not in a browser profile that anyone with the PC can open.",
       [R(EDGE, "PasswordManagerEnabled", 0)], [R(EDGE, "PasswordManagerEnabled", 1)])
toggle("edge_tls", E_, "Edge only uses TLS 1.2 or newer", "Older connection security (TLS 1.0 and 1.1) is broken.", [R(EDGE, "SSLVersionMin", "tls1.2", "sz")])
toggle("edge_popups", E_, "Edge blocks pop-up windows", "Pop-ups are a common way to trick people into clicking.", [R(EDGE, "DefaultPopupsSetting", 2)])

# -- desktop and users (these follow the person, not the computer)
_CP = "Software\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop"
number("user_screensaver", DU, "Lock each person's screen after being idle for", "The screen saver comes on after this many minutes and asks for the password. People cannot change it.",
       1, 120, "minutes", 10, lambda v: [R(_CP, "ScreenSaveActive", "1", "sz", "user"), R(_CP, "ScreenSaverIsSecure", "1", "sz", "user"), R(_CP, "SCRNSAVE.EXE", "scrnsave.scr", "sz", "user"),
                                         R(_CP, "ScreenSaveTimeOut", str(v * 60), "sz", "user")], lambda d: int(d) // 60 if int(d) % 60 == 0 else None, scope="user", primary=3)
toggle("user_no_controlpanel", DU, "Hide Control Panel and Settings", "People cannot open Control Panel or the Settings app.", [R(EXPL, "NoControlPanel", 1, scope="user")], scope="user")
toggle("user_no_cmd", DU, "Block the Command Prompt", "The Command Prompt and batch files do not run for these people.", [R("Software\\Policies\\Microsoft\\Windows\\System", "DisableCMD", 1, scope="user")], scope="user")
toggle("user_no_regedit", DU, "Block the Registry Editor", "People cannot open regedit or use .reg files.", [R(SYS, "DisableRegistryTools", 1, scope="user")], scope="user")
toggle("user_no_taskmgr", DU, "Block Task Manager", "People cannot open Task Manager.", [R(SYS, "DisableTaskMgr", 1, scope="user")], scope="user")
text("user_wallpaper", DU, "Company wallpaper", "A picture file that every desktop shows. Use a path every computer can read, such as \\\\server\\share\\wallpaper.jpg. People cannot change it.",
     lambda v, ctx: [R(SYS, "Wallpaper", v, "sz", "user"), R(SYS, "WallpaperStyle", "4", "sz", "user")], lambda d: str(d), maxlen=250, scope="user")

# -- Linux computers
text("linux_issue", LX, "Warning shown before a Linux sign-in", "The text of /etc/issue: shown on the console before the sign-in prompt.",
     lambda v, ctx: [R(UNIX + "Messages", "issue", v if v.endswith("\n") else v + "\n", "sz")], lambda d: str(d).rstrip("\n"), maxlen=900, multiline=True, os="linux",
     default="Authorised use only. Activity on this computer may be monitored and recorded.",
     note="Needs Samba's policy client (samba-gpupdate) on the Linux computer. Windows computers ignore it.")
text("linux_motd", LX, "Message shown after a Linux sign-in", "The text of /etc/motd: shown to everyone who signs in on this Linux computer.",
     lambda v, ctx: [R(UNIX + "Messages", "motd", v if v.endswith("\n") else v + "\n", "sz")], lambda d: str(d).rstrip("\n"), maxlen=900, multiline=True, os="linux",
     default="This computer is managed by your IT administrator. Please do not change system settings.",
     note="Needs Samba's policy client (samba-gpupdate) on the Linux computer. Windows computers ignore it.")


def _sudo_make(v, ctx):
    return [R(UNIX + "Sudo Rights", "yado-sudo-1", f"%{v.replace(' ', chr(92) + ' ')}@{(ctx or {}).get('realm', 'example.com')} ALL=(ALL:ALL) ALL", "sz")]


def _sudo_back(d):
    m = re.match(r"^%(.+)@\S+ ALL=\(ALL:ALL\) ALL$", str(d))
    return m.group(1).replace("\\ ", " ") if m else None


text("linux_sudo", LX, "Administrator rights (sudo) on Linux for the group", "Everyone in this domain group can run commands as administrator on the Linux computer. Type the group's name exactly as in Users and groups.",
     _sudo_make, _sudo_back, maxlen=64, os="linux", default="Domain Admins", note="Needs Samba's policy client (samba-gpupdate) on the Linux computer. Windows computers ignore it.")
BY_ID["linux_sudo"]["kind"] = "group"

# What a person can do with one value of a setting.


def check_value(st: dict, value) -> str:
    k = st["kind"]
    if k in ("toggle", "choice"):
        return "" if value in [v for v, _ in st["values"]] else "That choice is not available."
    if k == "number":
        if isinstance(value, bool) or not isinstance(value, (int, float)) or int(value) != value:
            return "Enter a whole number."
        return "" if st["lo"] <= int(value) <= st["hi"] else f"Enter a number from {st['lo']} to {st['hi']}."
    if not isinstance(value, str) or not value.strip():
        return "This cannot be empty."
    if "\x00" in value or len(value) > st["maxlen"]:
        return f"Use at most {st['maxlen']} characters."
    if k == "group" and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _.\-]{0,63}", value):
        return "Use the group's name: letters, numbers, spaces, dots, dashes and underscores."
    if k == "text" and not st.get("multiline") and ("\n" in value or "\r" in value):
        return "Use a single line."
    return ""


def value_label(st: dict, value) -> str:
    k = st["kind"]
    if k in ("toggle", "choice"):
        return dict(st["values"]).get(value, str(value))
    if k == "number":
        return f"{int(value)} {st['unit']}"
    s = str(value).replace("\n", " ")
    return s if len(s) <= 70 else s[:67] + "…"


def public_setting(st: dict) -> dict:
    out = {k: st[k] for k in ("id", "area", "title", "help", "kind", "os", "scope", "note", "restart") if k in st}
    out["default"] = st["default"]
    if st["kind"] in ("toggle", "choice"):
        out["values"] = [{"key": k, "label": v} for k, v in st["values"]]
    if st["kind"] == "number":
        out.update(lo=st["lo"], hi=st["hi"], unit=st["unit"])
    if st["kind"] in ("text", "group"):
        out.update(maxlen=st["maxlen"], multiline=bool(st.get("multiline")))
    return out


# ---- compile: choices into files ---------------------------------------------------------------------------------------------
RAW_TYPES = ("dword", "sz", "expand", "multi")
SCE = "System\\CurrentControlSet\\Control\\Lsa"


def clean_raw(raw) -> tuple[list[dict], list[str]]:
    out, problems = [], []
    for i, e in enumerate(raw or [], 1):
        if not isinstance(e, dict):
            problems.append(f"Registry value {i} is not valid.")
            continue
        scope, key, name, typ, data = e.get("scope", "machine"), str(e.get("key", "")).strip().strip("\\"), str(e.get("name", "")), e.get("type", "dword"), e.get("data")
        why = ""
        if scope not in ("machine", "user"):
            why = "Choose whether it is for the computer or for the person."
        elif not key or len(key) > 255 or "\x00" in key or re.match(r"(?i)^(HKEY_|HKLM|HKCU)", key):
            why = "Write the key without HKLM or HKCU in front, for example Software\\Policies\\Contoso."
        elif not name or len(name) > 255 or "\x00" in name:
            why = "Give the value a name."
        elif typ not in RAW_TYPES:
            why = "Choose a value type."
        elif typ == "dword":
            try:
                data = int(data)
                if not 0 <= data <= 0xFFFFFFFF:
                    raise ValueError
            except (TypeError, ValueError):
                why = "A number type needs a whole number from 0 to 4294967295."
        elif typ == "multi":
            data = [x for x in (data if isinstance(data, list) else str(data or "").split("\n")) if x]
            if any("\x00" in str(x) for x in data):
                why = "The text is not valid."
        elif not isinstance(data, str) or "\x00" in data or len(data) > 2000:
            why = "The value must be text of at most 2000 characters."
        if why:
            problems.append(f"Registry value “{key}\\{name}”: {why}" if key else f"Registry value {i}: {why}")
        else:
            out.append({"scope": scope, "key": key, "name": name, "type": typ, "data": data})
    return out, problems


MAX_ADMX = 400                                                          # Windows template settings in one policy


def _admx_into(reg: dict, admx, tpl, target: str, problems: list) -> dict:
    """Add the registry entries of settings from the Windows policy templates (dirtemplates.py) to `reg`. Returns what each one wrote, for the policy's own record."""
    from .dirtemplates import TemplateError
    out: dict[str, dict] = {}
    if not admx:
        return out
    if not isinstance(admx, dict):
        problems.append("The Windows template settings are not valid.")
        return out
    if len(admx) > MAX_ADMX:
        problems.append(f"A policy can hold at most {MAX_ADMX} Windows template settings. Split it into two policies.")
        return out
    if tpl is None or tpl.catalog() is None:
        problems.append("The Windows policy templates are not imported (any more), so their settings cannot be written. Import the templates again on the Policy page.")
        return out
    owner: dict[tuple, str] = {}
    for pid in sorted(admx):
        try:
            res = tpl.compile(pid, admx[pid])
        except TemplateError as e:
            problems.append(f"“{pid}”: {e}")
            continue
        problems += res["problems"]
        if not res["ok"]:
            continue
        if target == "machines" and res["scope"] == "user":
            problems.append(f"“{res['title']}” follows the person, not the computer, so it cannot be limited to chosen computers. Apply it to the whole domain, or remove it.")
            continue
        clash = next((owner.get(k) or "another setting of this policy" for k in ((i[1], i[2].lower(), i[3].lower()) for i in res["reg"]) if k in reg), None)
        if clash:
            problems.append(f"“{res['title']}” writes a registry value that {clash} also writes. Keep only one of them.")
            continue
        for item in res["reg"]:
            _, sc, key, name, typ, data = item
            k = (sc, key.lower(), name.lower())
            reg[k] = (sc, key, name, typ, data)
            owner[k] = f"“{res['title']}”"
        out[pid] = {"title": res["title"], "path": res["path"], "scope": res["scope"], "state": res["entry"]["state"], "values": res["entry"]["values"], "label": res["label"],
                    "keys": [[i[1], i[2], i[3]] for i in res["reg"]]}
    return out


def compile_policy(settings: dict, raw=None, ctx: dict | None = None, target: str = "domain", admx=None, tpl=None) -> dict:
    """The files for a set of choices. `target` is "domain" or "machines" (per-person settings cannot be limited to computers). `admx` holds settings from the Windows
    policy templates ({"File/Name@m": {state, values}}) and `tpl` is the `Templates` store that knows them.
    Returns {files: {machine_pol, user_pol, audit}, machine_ext, user_ext, problems, tattoo, admx}; files hold bytes or None."""
    ctx, problems = ctx or {}, []
    reg: dict[tuple, tuple] = {}
    audit: dict[str, int] = {}
    for sid, value in (settings or {}).items():
        st = BY_ID.get(sid)
        if not st:
            problems.append(f"“{sid}” is not a setting this version knows.")
            continue
        why = check_value(st, value)
        if why:
            problems.append(f"{st['title']}: {why}")
            continue
        if target == "machines" and st["scope"] == "user":
            problems.append(f"“{st['title']}” follows the person, not the computer, so it cannot be limited to chosen computers. Apply it to the whole domain, or remove it.")
            continue
        for item in st["make"](value, ctx):
            if item[0] == "reg":
                _, scope, key, name, typ, data = item
                reg[(scope, key.lower(), name.lower())] = (scope, key, name, typ, data)
            else:
                audit[item[1]] = item[2]
    rawc, rp = clean_raw(raw)
    problems += rp
    for e in rawc:
        if target == "machines" and e["scope"] == "user":
            problems.append(f"Registry value “{e['key']}\\{e['name']}” is for the person, so it cannot be limited to chosen computers.")
            continue
        reg[(e["scope"], e["key"].lower(), e["name"].lower())] = (e["scope"], e["key"], e["name"], e["type"], e["data"])
    adm = _admx_into(reg, admx, tpl, target, problems)
    if audit:                                                           # the sub-categories only count when the old audit categories step aside
        reg[("machine", SCE.lower(), "scenoapplylegacyauditpolicy")] = ("machine", SCE, "SCENoApplyLegacyAuditPolicy", "dword", 1)
    mach = [(k, n, t, d) for sc, k, n, t, d in reg.values() if sc == "machine"]
    user = [(k, n, t, d) for sc, k, n, t, d in reg.values() if sc == "user"]
    files = {"machine_pol": preg_encode(mach) if mach else None, "user_pol": preg_encode(user) if user else None, "audit": audit_encode(audit) if audit else None}
    if any(v and len(v) > MAX_FILE for v in files.values()):
        problems.append("This policy is too large to store. Split it into two policies.")
    m_ext = ([(CSE_REGISTRY, TOOL_REGISTRY_M)] if mach else []) + ([(CSE_AUDIT, TOOL_AUDIT)] if audit else [])
    tattoo = sorted({f"{k}\\{n}" for sc, k, n, t, d in reg.values() if "\\policies\\" not in k.lower()})
    return {"files": files, "machine_ext": extension_text(m_ext), "user_ext": extension_text([(CSE_REGISTRY, TOOL_REGISTRY_U)] if user else []), "problems": problems,
            "tattoo": tattoo, "count": len(reg) + len(audit), "admx": adm}


# ---- decode: files back into choices -------------------------------------------------------------------------------------------
def _maps(files: dict, skip=None) -> tuple[dict, dict]:
    reg: dict[tuple, tuple] = {}
    for fk, scope in (("machine_pol", "machine"), ("user_pol", "user")):
        raw = files.get(fk)
        if raw:
            for key, name, typ, data in preg_decode(raw):
                if skip and (scope, key.lower(), name.lower()) in skip:         # written by a Windows template setting: told apart from the ready-made settings
                    continue
                reg[(scope, key.lower(), name.lower())] = (scope, key, name, typ, data)
    aud = audit_decode(files["audit"]) if files.get("audit") else {}
    return reg, aud


def _present(items, reg, aud) -> bool:
    if not items:
        return False
    for it in items:
        if it[0] == "reg":
            have = reg.get((it[1], it[2].lower(), it[3].lower()))
            if have is None or have[3] != it[4] or have[4] != it[5]:
                return False
        elif aud.get(it[1]) != it[2]:
            return False
    return True


def decode_files(files: dict, ctx: dict | None = None, skip=None) -> dict:
    """What the files say, as choices: {settings: {id: value}, raw: [entries no setting explains]}. A policy that cannot be read raises ValueError.
    `skip` holds (scope, key, name) of registry values (lower case) that a Windows template setting explains: they are left out of both."""
    ctx = ctx or {}
    reg, aud = _maps(files, skip)
    found: dict[str, object] = {}
    used: set = set()
    for st in CATALOG:
        k, best, best_items = st["kind"], None, None
        if k in ("toggle", "choice"):
            for key, items in st["options"].items():
                if items and _present(items, reg, aud) and (best_items is None or len(items) > len(best_items)):
                    best, best_items = key, items
        else:
            probe = st["make"](st.get("lo", 0) if k == "number" else (st.get("default") or "x"), ctx)
            i = min(st.get("primary", 0), len(probe) - 1)
            it = probe[i]
            if it[0] != "reg":
                continue
            have = reg.get((it[1], it[2].lower(), it[3].lower()))
            if have is None:
                continue
            try:
                v = st["back"](have[4])
            except (TypeError, ValueError):
                continue
            if v is None or check_value(st, v):
                continue
            items = st["make"](v, ctx)
            if _present(items, reg, aud):
                best, best_items = v, items
        if best is not None:
            found[st["id"]] = best
            for it in best_items:
                used.add(("r", it[1], it[2].lower(), it[3].lower()) if it[0] == "reg" else ("a", it[1]))
    extra = []
    for (scope, key, name), (sc, k, n, t, d) in reg.items():
        if ("r", sc, key, name) in used or (key == SCE.lower() and name == "scenoapplylegacyauditpolicy" and aud):
            continue
        extra.append({"scope": sc, "key": k, "name": n, "type": t, "data": d if not isinstance(d, bytes) else base64.b64encode(d).decode()})
    return {"settings": found, "raw": extra}


def describe(settings: dict) -> list[dict]:
    out = []
    for sid, v in settings.items():
        st = BY_ID.get(sid)
        if st:
            out.append({"id": sid, "area": st["area"], "title": st["title"], "value": v, "label": value_label(st, v), "scope": st["scope"], "os": st["os"], "restart": st["restart"]})
    return sorted(out, key=lambda x: (AREAS.index(x["area"]), x["title"]))


def describe_admx(adm: dict) -> list[dict]:
    """The rows of the review step for settings from the Windows policy templates (what `compile_policy` returned as `admx`)."""
    rows = [{"id": "admx:" + pid, "area": a["path"], "title": a["title"], "value": a["state"], "label": a["label"], "scope": a["scope"], "os": "windows", "restart": False} for pid, a in (adm or {}).items()]
    return sorted(rows, key=lambda x: (x["area"], x["title"]))


# ---- which computers a policy can go to ----------------------------------------------------------------------------------------
def computer_kind(os_name: str) -> str:
    o = (os_name or "").lower()
    if "windows" in o:
        return "windows_server" if "server" in o else "windows_client"
    if any(w in o for w in ("ubuntu", "debian", "linux", "centos", "red hat", "rhel", "fedora", "suse", "rocky", "alma", "mint", "arch", "kali")):
        return "linux"
    if "mac" in o or "darwin" in o:
        return "mac"
    return "unknown"


KIND_LABEL = {"windows_client": "Windows PC", "windows_server": "Windows server", "linux": "Linux", "mac": "Mac", "unknown": "Operating system not reported"}


def template_fits(tos: str, kind: str) -> str:
    """"" when a ready-made policy can go to a computer of this kind, otherwise the reason it cannot."""
    if kind == "unknown":
        return ""
    if kind == "mac":
        return "Mac computers do not use Group Policy."
    if tos == "linux":
        return "" if kind == "linux" else "Linux-only policy — it cannot be applied to a Windows computer."
    if kind == "linux":
        return "Windows-only policy — it cannot be applied to a Linux computer."
    if tos == "windows_client" and kind == "windows_server":
        return "This policy is made for Windows PCs, not servers."
    if tos == "windows_server" and kind == "windows_client":
        return "This policy is made for Windows servers, not PCs."
    return ""


def settings_fit(settings: dict, raw, kind: str, admx=None) -> str:
    """The same for a policy made of single settings: it fits a computer when at least one setting is meant for that kind of system. Windows template settings are Windows-only."""
    if kind == "unknown":
        return ""
    if kind == "mac":
        return "Mac computers do not use Group Policy."
    oses = {BY_ID[s]["os"] for s in settings if s in BY_ID} | ({"windows"} if raw or admx else set())
    if kind == "linux":
        return "" if "linux" in oses else "Windows-only policy — it cannot be applied to a Linux computer."
    return "" if "windows" in oses else "Linux-only policy — it cannot be applied to a Windows computer."


# ---- the ready-made policies ---------------------------------------------------------------------------------------------------
PW_GOOD = {"min_len": 14, "complexity": True, "history": 24, "min_age": 0, "max_age": 0, "lock_threshold": 5, "lock_minutes": 15}

TEMPLATES: list[dict] = []
T_BY_ID: dict[str, dict] = {}


def tpl(id, target, group, title, blurb, why, os, settings, source="", account=None, notes=()):
    d = dict(id=id, target=target, group=group, title=title, blurb=blurb, why=why, os=os, settings=dict(settings), source=source, account=account, notes=list(notes))
    assert id not in T_BY_ID, id
    TEMPLATES.append(d)
    T_BY_ID[id] = d
    return d


_FW = {"fw_on": "on", "fw_inbound": "on", "fw_log": "on"}
_DEFENDER = {"def_realtime": "on", "def_cloud": "on", "def_cloud_level": "high", "def_pua": "block", "def_netprot": "block", "def_asr": "block"}
_UPDATES = {"wu_auto": "install", "wu_hour": 3, "wu_noreboot": "on", "wu_defer": 3}
_AUDIT = {"audit_logon": "on", "audit_accounts": "on", "audit_changes": "on", "audit_process": "on", "audit_priv": "on", "log_powershell": "on", "log_size": "on"}
_LEGACY = {"net_smb1": "on", "net_guest": "on", "net_llmnr": "on", "signin_wdigest": "on"}
_RDP = {"rdp_secure": "on", "rdp_idle": 30, "rdp_drives": "on"}
_SIGNIN = {"signin_cad": "on", "signin_hide_last": "on", "signin_uac": "on"}
_DEBLOAT = {"priv_consumer": "on", "priv_telemetry": "on", "priv_onedrive": "on", "priv_websearch": "on", "priv_widgets": "on", "priv_chat": "on"}
SRC_MS = "Microsoft security baselines and CIS Benchmarks (Level 1)"

# for the whole domain
G1, G2, G3, G4, G5, G6, G7, G8, G9 = ("Start here", "Passwords and sign-in", "Network and firewall", "Malware and updates", "Logging and auditing", "USB drives and devices", "Remote access",
                                       "Privacy, time and browser", "Linux computers")
tpl("dom_baseline", "domain", G1, "Recommended baseline for every computer",
    "A balanced, widely used starting point for a small or medium organisation: firewall on, malware protection and updates automatic, safer sign-in, old unsafe network protocols off, "
    "security events recorded and Remote Desktop hardened. Strong password rules are included.",
    "These are the settings that appear in nearly every security guide, chosen so that a normal office keeps working. Unwanted-program blocking and attack surface reduction start in “only record” mode so you can see what they would stop.",
    "windows", {**_FW, "def_realtime": "on", "def_cloud": "on", "def_pua": "block", "def_netprot": "audit", "def_asr": "audit", **_UPDATES, **_SIGNIN, "signin_idle_lock": 15, "signin_ntlmv2": "on", "signin_anon": "on",
                **_LEGACY, "audit_logon": "on", "audit_accounts": "on", "audit_changes": "on", "log_powershell": "on", "log_size": "on", "autoplay_off": "on", **_RDP, "priv_telemetry": "on", "time_sync": "on"},
    SRC_MS + ", NIST SP 800-63B and the Australian Essential Eight", account=PW_GOOD,
    notes=["Computers pick up a new policy within about 90 minutes, or when someone runs “gpupdate /force”.", "Old devices that only speak NTLM or SMB 1 (some old network drives and printers) will stop connecting."])
tpl("dom_passwords", "domain", G2, "Strong passwords and account lockout",
    "Long passwords instead of complicated ones, no re-use of the last 24 passwords, and an account that locks for 15 minutes after 5 wrong tries. This changes the domain's password rules, which apply to every account.",
    "Modern guidance (NIST SP 800-63B, Microsoft) prefers long passwords and lockout over forcing everyone to change passwords every few weeks, which only teaches people to add a number. You can still set an expiry below.",
    "windows", {}, "NIST SP 800-63B, CIS Benchmarks and Microsoft guidance", account=PW_GOOD,
    notes=["These are the same password rules as in the Directory page's settings."])
tpl("dom_signin", "domain", G2, "Safer sign-in screen",
    "Press Ctrl+Alt+Del to sign in, the last user's name is hidden, the screen locks after 15 idle minutes and laptops remember four sign-ins. Elevation prompts stay on.",
    "A fake sign-in screen cannot see Ctrl+Alt+Del, a visitor cannot read a valid account name, and an unattended computer locks itself. Every security baseline has these.",
    "windows", {**_SIGNIN, "signin_idle_lock": 15, "signin_cached": 4}, SRC_MS)
tpl("dom_modern_auth", "domain", G2, "Modern password checks only (NTLMv2, no anonymous questions)",
    "Computers use only the modern password check (NTLMv2), refuse anonymous questions about accounts and shares, and stop keeping readable passwords in memory.",
    "The old methods can be cracked in minutes with free tools. This is a standard hardening step, with the one cost that very old devices may stop connecting.",
    "windows", {"signin_ntlmv2": "on", "signin_anon": "on", "signin_wdigest": "on"}, SRC_MS, notes=["Very old network drives, printers and scanners may need an update, or an exception."])
tpl("dom_notice", "domain", G2, "Warning message before sign-in",
    "Shows a notice that people have to accept before signing in: who may use the computer, and that use may be recorded. Change the wording below.",
    "Many insurers, auditors and laws ask for a notice; it also makes “I did not know” a weaker excuse.", "windows", {"signin_notice_title": "Authorised use only", "signin_notice_text": BY_ID["signin_notice_text"]["default"]}, "CIS Benchmarks")
tpl("dom_firewall", "domain", G3, "Windows Firewall on everywhere",
    "The built-in firewall is switched on, blocks connections nobody asked for and keeps a log of what it refused.",
    "The firewall is the first line of defence on every computer, and the log shows scans and attacks afterwards.", "windows", dict(_FW), SRC_MS)
tpl("dom_legacy", "domain", G3, "Retire old and unsafe network protocols",
    "Turns off SMB 1, LLMNR name guessing, guest sign-ins to shared folders and old readable password storage, and requires signed file-sharing traffic.",
    "Each of these is a known way in for worms and password thieves, and nearly nothing needs them any more.", "windows", {**_LEGACY, "net_smb_sign": "on"}, SRC_MS,
    notes=["SMB 1 needs a restart to switch off."])
tpl("dom_defender", "domain", G4, "Malware protection (Microsoft Defender)",
    "Real-time protection, cloud checking at a high level, unwanted programs blocked, dangerous websites blocked for every program and the nine most useful attack surface reduction rules, plus a quick scan every day at noon.",
    "This is the “standard protection” set Microsoft recommends for every computer, and the one that stops most e-mail and macro attacks.", "windows", {**_DEFENDER, "def_scan_hour": 12},
    "Microsoft Defender security baseline", notes=["If a program stops working, switch attack surface reduction to “Only record” to find out which rule is responsible."])
tpl("dom_updates", "domain", G4, "Automatic Windows updates at night",
    "Updates install by themselves at 3 am, a computer is never restarted while someone is signed in, and monthly updates wait 3 days so a faulty one can be withdrawn.",
    "Unpatched software is the most common way in. Installing updates automatically, at night, with a short delay is the usual compromise.", "windows", dict(_UPDATES), "Microsoft Windows Update for Business guidance and the Essential Eight")
tpl("dom_audit", "domain", G5, "Record security events",
    "Writes who signs in, which accounts and groups change, which programs start (with their full command), use of powerful privileges and everything PowerShell runs, and keeps bigger event logs.",
    "When something goes wrong, the security log is the evidence. Without it nobody can say what happened.", "windows", dict(_AUDIT), "Microsoft recommended audit policy and CIS Benchmarks",
    notes=["The security log grows faster, so the logs are enlarged to about 190 MB."])
tpl("dom_usb_ro", "domain", G6, "USB drives: read only",
    "People can open files from a USB drive but cannot copy files onto it. AutoPlay is switched off.", "Stops a USB stick from becoming the way company data leaves, while still letting people receive files.",
    "windows", {"usb_storage": "readonly", "autoplay_off": "on"}, "CIS Benchmarks")
tpl("dom_usb_block", "domain", G6, "USB drives: blocked",
    "USB drives and memory cards cannot be used at all. Keyboards, mice and printers are not affected. AutoPlay is switched off.", "The strictest choice, for places where data must not leave on a stick.",
    "windows", {"usb_storage": "block", "autoplay_off": "on"}, "CIS Benchmarks")
tpl("dom_rdp", "domain", G7, "Safer Remote Desktop",
    "Remote Desktop connections need the person to sign in first (NLA), use TLS and the highest encryption, disconnect after 30 idle minutes and do not share local drives.",
    "Remote Desktop is the most attacked service on the Internet. These settings do not turn it on or off; they make it safer wherever it is used.", "windows", dict(_RDP), SRC_MS)
tpl("dom_privacy", "domain", G8, "Less data sent, fewer distractions",
    "Windows sends only the required diagnostic data, and the suggested apps, advertising number and tips are switched off.", "Work PCs stay work PCs, and less data leaves the company.",
    "windows", {"priv_telemetry": "on", "priv_consumer": "on"}, "Microsoft privacy baseline")
tpl("dom_debloat", "domain", G8, "Debloat Windows the reversible way",
    "Switches off the consumer extras that clutter a work PC — suggested apps and ads, OneDrive personal sync, Bing and Cortana in search, the Widgets news board and the personal Chat icon — and holds diagnostic data to the minimum.",
    "A policy turns these off and leaves Windows whole, so the computer still takes updates, sets its clock from the domain and applies policy normally. It is the safe alternative to stripping services or apps out of the image: that quietly breaks domain membership — time, locating a domain controller and reaching SYSVOL all depend on services a debloat script often removes — and cannot be undone without a rebuild.",
    "windows", dict(_DEBLOAT), "Microsoft and CIS guidance",
    notes=["Reversible: remove the policy and the extras return.", "Nothing is removed, so this cannot break domain join. Keep debloating out of the image itself and apply it here instead.",
           "Blocking the Microsoft Store is deliberately left out, because it also stops legitimate app installs and updates; add it separately if you want it."])
tpl("dom_time", "domain", G8, "Keep every clock in step", "Computers set their clock from the directory server. Sign-in stops working when a clock is more than five minutes out.",
    "Kerberos, the sign-in system, depends on clocks that agree.", "windows", {"time_sync": "on"}, "Microsoft domain time guidance")
tpl("dom_edge", "domain", G8, "Safer browsing in Microsoft Edge",
    "Edge warns about dangerous sites and downloads (and cannot be told to ignore the warnings), blocks pop-ups and needs TLS 1.2 or newer.", "The browser is where most attacks start.",
    "windows", {"edge_smartscreen": "on", "edge_popups": "on", "edge_tls": "on"}, "Microsoft Edge security baseline")
tpl("dom_linux_banner", "domain", G9, "Linux: warning and welcome messages",
    "Shows a warning before the sign-in on Linux computers and a welcome message after it.", "A notice before sign-in is expected by most security standards.",
    "linux", {"linux_issue": BY_ID["linux_issue"]["default"], "linux_motd": BY_ID["linux_motd"]["default"]}, "CIS Benchmarks (Linux)",
    notes=["Windows computers ignore this policy.", "Linux computers need Samba's policy client (samba-gpupdate) to read it; computers joined only with the SSSD steps do not."])
tpl("dom_linux_sudo", "domain", G9, "Linux: administrators of the domain may use sudo",
    "Members of Domain Admins can run commands as administrator on Linux computers. You can choose another group below.", "Administrator rights follow the person's group, so nothing has to be set up on each computer.",
    "linux", {"linux_sudo": "Domain Admins"}, "Samba and Ubuntu documentation", notes=["Windows computers ignore this policy.", "Needs Samba's policy client (samba-gpupdate) on the Linux computer."])

# for single computers
tpl("mach_workstation", "machine", "Windows PCs", "Secure office PC",
    "A hardened everyday PC: firewall, Defender, nightly updates, sign-in with Ctrl+Alt+Del, a screen lock after 10 minutes, no AutoPlay, USB drives read-only and the old network protocols switched off.",
    "A sensible mix of the Microsoft baseline and CIS Level 1 for a PC that people use all day.", "windows_client",
    {**_FW, "def_realtime": "on", "def_cloud": "on", "def_pua": "block", **_UPDATES, **_SIGNIN, "signin_idle_lock": 10, "signin_cached": 4, "net_smb1": "on", "net_llmnr": "on", "usb_storage": "readonly", "autoplay_off": "on",
     "audit_logon": "on", "priv_telemetry": "on"}, SRC_MS)
tpl("mach_server", "machine", "Windows servers", "Hardened Windows server",
    "For servers: the firewall, Defender and modern password checks, signed file sharing, no remembered sign-ins, Remote Desktop only with NLA and a 15 minute idle limit, every security event recorded and updates that wait for an administrator.",
    "Servers hold the valuable data, so they get the strict settings, and updates are left for an administrator to schedule.", "windows_server",
    {**_FW, "def_realtime": "on", "def_cloud": "on", "wu_auto": "notify", "signin_cad": "on", "signin_hide_last": "on", "signin_cached": 0, "signin_idle_lock": 10, "signin_ntlmv2": "on", "signin_anon": "on",
     "signin_wdigest": "on", "net_smb1": "on", "net_smb_sign": "on", "net_guest": "on", "net_llmnr": "on", "rdp_secure": "on", "rdp_idle": 15, "rdp_drives": "on", "autoplay_off": "on", "time_sync": "on",
     "priv_consumer": "on", **_AUDIT}, "CIS Benchmarks for Windows Server (Level 1) and the Microsoft server baseline",
    notes=["Updates are not installed automatically: an administrator decides when a server restarts."])
tpl("mach_kiosk", "machine", "Windows PCs", "Kiosk or shared PC",
    "For a PC that many people share, such as a reception desk or a workshop: no remembered sign-ins, a 5 minute screen lock, no USB drives, no Remote Desktop and no AutoPlay.",
    "A shared PC should keep nothing of the last person and let nobody carry data away.", "windows_client",
    {**_FW, "def_realtime": "on", "def_pua": "block", **_UPDATES, "signin_cad": "on", "signin_hide_last": "on", "signin_cached": 0, "signin_idle_lock": 5, "usb_storage": "block", "autoplay_off": "on",
     "rdp_access": "deny", "priv_consumer": "on", "edge_popups": "on", "edge_passwords": "on"}, "CIS Benchmarks and Microsoft kiosk guidance")
tpl("mach_public", "machine", "Windows PCs", "Public or guest PC",
    "For a PC that the public uses: a notice that must be accepted, no remembered sign-ins, a 5 minute screen lock, no USB drives, no Remote Desktop, safer browsing and nightly updates.",
    "People using a public PC need to know the rules, and the PC must keep nothing and trust nothing.", "windows_client",
    {**_FW, "def_realtime": "on", "def_cloud": "on", "def_pua": "block", "def_netprot": "block", **_UPDATES, "signin_cad": "on", "signin_hide_last": "on", "signin_cached": 0, "signin_idle_lock": 5,
     "signin_notice_title": "Public computer", "signin_notice_text": "This computer is for public use. Do not enter private passwords or financial details. Everything on it is erased when you sign out.",
     "usb_storage": "block", "autoplay_off": "on", "rdp_access": "deny", "edge_smartscreen": "on", "edge_passwords": "on", "edge_popups": "on", "priv_consumer": "on"}, "CIS Benchmarks")
tpl("mach_admin", "machine", "Windows PCs", "Privileged admin workstation",
    "For the PC an administrator signs in to with powerful accounts: password-theft protection, modern password checks only, attack surface reduction in blocking mode, no remembered sign-ins, no Remote Desktop in, USB drives read-only and everything recorded.",
    "An administrator's PC is the most valuable target. This follows the principle of Microsoft's privileged access guidance: the strictest settings go where the strongest accounts are used.", "windows_client",
    {**_FW, **_DEFENDER, **_UPDATES, "signin_cad": "on", "signin_hide_last": "on", "signin_cached": 0, "signin_idle_lock": 5, "signin_ntlmv2": "on", "signin_anon": "on", "signin_lsa": "on", "signin_wdigest": "on",
     "net_smb1": "on", "net_guest": "on", "net_llmnr": "on", "usb_storage": "readonly", "autoplay_off": "on", "rdp_access": "deny", **_AUDIT}, "Microsoft Privileged Access guidance and CIS Level 2",
    notes=["Needs a restart for the password-theft protection to start.", "Some older security programs do not work with the password-theft protection."])
tpl("mach_patch", "machine", "Windows PCs and servers", "Patch at night, never during work",
    "Windows updates install at 2 am, the computer never restarts while someone is signed in, and updates wait 3 days so a faulty one can be withdrawn.",
    "The usual compromise between staying patched and not losing work.", "windows", {"wu_auto": "install", "wu_hour": 2, "wu_noreboot": "on", "wu_defer": 3}, "Microsoft Windows Update for Business guidance")
tpl("mach_rdp_on", "machine", "Windows PCs and servers", "Allow Remote Desktop, safely",
    "Lets people connect with Remote Desktop, but only after signing in first, over TLS with the highest encryption, with a 30 minute idle limit and no shared drives.",
    "Remote Desktop is useful and, set up like this, reasonably safe. Combine it with the firewall.", "windows", {"rdp_access": "allow", **_RDP}, SRC_MS)
tpl("mach_rdp_off", "machine", "Windows PCs and servers", "Block Remote Desktop",
    "Nobody can connect to this computer with Remote Desktop.", "If a computer does not need to be reached remotely, it should not offer to be.", "windows", {"rdp_access": "deny"}, "CIS Benchmarks")
tpl("mach_no_usb", "machine", "Windows PCs and servers", "Block USB drives",
    "USB drives and memory cards cannot be used on this computer. Keyboards, mice and printers still work. AutoPlay is off.", "A simple way to stop data leaving, and malware arriving, on a stick.",
    "windows", {"usb_storage": "block", "autoplay_off": "on"}, "CIS Benchmarks")
tpl("mach_audit", "machine", "Windows PCs and servers", "Record security events on this computer",
    "Records sign-ins, account changes, started programs, privilege use and PowerShell, and keeps bigger event logs.", "Switch it on for the computers you most want to know about.",
    "windows", dict(_AUDIT), "Microsoft recommended audit policy")
tpl("mach_linux_server", "machine", "Linux computers", "Linux server baseline",
    "A warning before sign-in, a welcome message and sudo rights for the Domain Admins group on a Linux server.", "Administrator rights follow the person's group, and everyone sees the rules before they sign in.",
    "linux", {"linux_issue": BY_ID["linux_issue"]["default"], "linux_motd": BY_ID["linux_motd"]["default"], "linux_sudo": "Domain Admins"}, "CIS Benchmarks (Linux)",
    notes=["Needs Samba's policy client (samba-gpupdate) on the Linux computer."])
tpl("mach_linux_banner", "machine", "Linux computers", "Linux: login warning",
    "Shows a warning before the sign-in prompt on a Linux computer.", "Most security standards expect a notice before sign-in.", "linux", {"linux_issue": BY_ID["linux_issue"]["default"]}, "CIS Benchmarks (Linux)",
    notes=["Needs Samba's policy client (samba-gpupdate) on the Linux computer."])


def public_template(t: dict) -> dict:
    out = {k: t[k] for k in ("id", "target", "group", "title", "blurb", "why", "os", "source", "notes")}
    out["settings"] = [{"id": s, "value": v} for s, v in t["settings"].items()]
    out["account"] = t.get("account")
    out["changes"] = [f"{d['title']}: {d['label']}" for d in describe(t["settings"])] + (["Password rules for every account: at least %d characters, remembers %d passwords, locks for %d minutes after %d wrong tries"
                                                                                           % (t["account"]["min_len"], t["account"]["history"], t["account"]["lock_minutes"], t["account"]["lock_threshold"])] if t.get("account") else [])
    return out


def public_catalog() -> dict:
    return {"areas": AREAS, "settings": [public_setting(s) for s in CATALOG], "templates": [public_template(t) for t in TEMPLATES],
            "kinds": KIND_LABEL}


# ---- the health-check deploy GPO (installs the check-in program on domain computers at start-up) -----------------------------------
# A real Group Policy start-up script written straight into SYSVOL, so computers on Yado One's own directory get the check-in
# program with no manual GPMC paste: the PowerShell file in Machine\Scripts\Startup, a psscripts.ini that names it, and the
# Scripts client-side extension so Windows runs it. Built here, written by the guest agent's gpo.write (keys ps_startup,
# psscripts_ini -- DEPLOY_SCRIPT_NAME must match agent.py GPO_FILES["ps_startup"]). See dirpolicysvc.deploy_health_agent.
DEPLOY_GPO_NAME = "Yado One health check"
DEPLOY_SCRIPT_NAME = "Yado-One-health-deploy.ps1"
SCRIPTS_CSE = "[{42B5FAAE-6536-11D2-AE5A-0000F87571E3}{40B6664F-4972-11D1-A7CA-0000F87571E3}]"   # the Scripts CSE GUID and the scripts snap-in tool GUID, as GPMC writes them into gPCMachineExtensionNames


def psscripts_ini(script_name: str = DEPLOY_SCRIPT_NAME) -> bytes:
    """The index Windows reads to run a PowerShell start-up script (Machine\\Scripts\\psscripts.ini). UTF-16 LE with a BOM and
    CRLF line endings, the way Group Policy itself writes it."""
    text = "\r\n".join(["[Startup]", f"0CmdLine={script_name}", "0Parameters=", ""])
    return b"\xff\xfe" + text.encode("utf-16-le")


# ---- the policy as stored with the policy itself ---------------------------------------------------------------------------------
META_VERSION = 1


def meta_encode(meta: dict) -> bytes:
    return json.dumps({"v": META_VERSION, "by": "yado", **meta}, separators=(",", ":"), sort_keys=True).encode()


def meta_decode(raw: bytes | None) -> dict:
    try:
        d = json.loads(raw.decode()) if raw else {}
    except (ValueError, UnicodeDecodeError):
        return {}
    return d if isinstance(d, dict) and d.get("by") == "yado" else {}


# ---- the effective policy of one computer -----------------------------------------------------------------------------------------
def effective(computer: dict, policies: list[dict], order: list[str], account: dict | None = None) -> dict:
    """What a computer ends up with. `policies` are the policies as `Directory.policy_list` describes them (decoded settings, who they apply to, link state),
    `order` is the order they are applied in, weakest first, so the last one that sets something wins."""
    kind = computer_kind(computer.get("os", ""))
    name = (computer.get("name") or "").upper()
    by_guid = {p["guid"]: p for p in policies}
    applied, skipped = [], []
    for g in order:
        p = by_guid.get(g)
        if not p:
            continue
        if not p.get("linked"):
            continue
        if not p.get("enabled"):
            skipped.append({"guid": g, "name": p["name"], "why": "Switched off"})
            continue
        ap = p.get("applies") or {}
        if not ap.get("all") and name not in [n.upper() for n in ap.get("names", [])]:
            skipped.append({"guid": g, "name": p["name"], "why": "Meant for other computers"})
            continue
        applied.append(p)
    eff: dict[str, dict] = {}
    raw: dict[tuple, dict] = {}
    na: dict[str, dict] = {}
    for p in applied:
        for sid, v in (p.get("values") or {}).items():
            st = BY_ID.get(sid)
            if not st:
                continue
            fit = (kind == "linux" and st["os"] == "windows") or (kind in ("windows_client", "windows_server") and st["os"] == "linux") or kind == "mac"
            if fit:
                na[sid] = {"id": sid, "title": st["title"], "area": st["area"], "label": value_label(st, v), "by": p["name"], "guid": p["guid"],
                           "why": "Windows-only setting: it cannot be applied to a Linux computer." if kind == "linux" else
                                  ("Mac computers do not use Group Policy." if kind == "mac" else "Linux-only setting: Windows ignores it.")}
                continue
            prev = eff.get(sid)
            eff[sid] = {"id": sid, "title": st["title"], "area": st["area"], "help": st["help"], "scope": st["scope"], "value": v, "label": value_label(st, v), "by": p["name"], "guid": p["guid"],
                        "restart": st["restart"], "overridden": ((prev or {}).get("overridden") or []) + ([{"by": prev["by"], "label": prev["label"]}] if prev else [])}
        for a in p.get("admx") or []:
            sid = "admx:" + a["id"]
            if kind in ("linux", "mac"):
                na[sid] = {"id": sid, "title": a["title"], "area": a["path"], "label": a["label"], "by": p["name"], "guid": p["guid"],
                           "why": "Mac computers do not use Group Policy." if kind == "mac" else "Windows-only setting: it cannot be applied to a Linux computer."}
                continue
            prev = eff.get(sid)
            eff[sid] = {"id": sid, "title": a["title"], "area": a["path"], "help": "", "scope": a["scope"], "value": a["state"], "label": a["label"], "by": p["name"], "guid": p["guid"],
                        "restart": False, "overridden": ((prev or {}).get("overridden") or []) + ([{"by": prev["by"], "label": prev["label"]}] if prev else [])}
        for e in p.get("raw") or []:
            key = (e["scope"], e["key"].lower(), e["name"].lower())
            if kind == "linux" and e["scope"] != "machine":
                continue
            raw[key] = {**e, "by": p["name"], "guid": p["guid"]}
    notes = []
    if kind == "linux":
        notes.append("Linux computers read these settings only if they run Samba's policy client (samba-gpupdate). A computer joined with the SSSD steps does not read them, and Yado One cannot check from here.")
    elif kind in ("windows_client", "windows_server", "unknown"):
        notes.append("A Windows computer reads policies when it starts, when someone signs in, and about every 90 minutes. “gpupdate /force” does it at once.")
    if any(v["restart"] for v in eff.values()):
        notes.append("Some settings need the computer to restart before they take effect.")
    return {"computer": {"name": computer.get("name", ""), "os": computer.get("os", ""), "kind": kind, "kind_label": KIND_LABEL.get(kind, "")},
            "policies": [{"guid": p["guid"], "name": p["name"]} for p in applied], "skipped": skipped,
            "settings": sorted(eff.values(), key=lambda x: (AREAS.index(x["area"]) if x["area"] in AREAS else len(AREAS), x["area"], x["title"])), "raw": list(raw.values()),
            "not_applicable": sorted(na.values(), key=lambda x: x["title"]), "account": account, "notes": notes}


# ---- an imitation of the directory server's policy commands (for previews and tests) ------------------------------------------------
class DemoDC:
    """Answers the same commands as the guest program's gpo.* commands, in memory, so a preview shows real behaviour without a directory server."""
    BUILTIN = [("{31B2F340-016D-11D2-945F-00C04FB984F9}", "Default Domain Policy"), ("{6AC1786C-016F-11D2-945F-00C04FB984F9}", "Default Domain Controllers Policy")]

    def __init__(self, domain="corp.local", computers=()):
        self.domain = domain
        self.computers = {c.upper() for c in computers}
        self.p: dict[str, dict] = {}
        self.order: list[str] = [self.BUILTIN[0][0]]

    @staticmethod
    def _stamp() -> str:
        return time.strftime("%Y%m%d%H%M%S", time.gmtime())

    def _summary(self, g, p):
        return {"guid": g, "name": p["name"], "builtin": g in dict(self.BUILTIN), "version": p["ver"], "machine_version": p["ver"] & 0xFFFF, "user_version": p["ver"] >> 16, "flags": 0,
                "created": p["created"], "changed": p["changed"], "machine_ext": p["mext"], "user_ext": p["uext"],
                "links": [{"container": "DC=" + self.domain.replace(".", ",DC="), "name": "the whole domain", "domain": True, "off": p["off"], "enforced": False,
                           "place": self.order.index(g) + 1, "of": len(self.order)}] if g in self.order else [],
                "applies": {"all": p["filter"] == "all", "names": [] if p["filter"] == "all" else sorted(p["filter"])}}

    def _all(self):
        out = {g: {"name": n, "ver": 0, "created": "20261101090000", "changed": "20261101090000", "mext": "", "uext": "", "off": False, "filter": "all", "files": {}} for g, n in self.BUILTIN}
        out.update(self.p)
        return out

    def handle(self, cmd: str, a: dict) -> dict:
        from .dirmodel import DirError
        allp = self._all()
        if cmd == "gpo.list":
            return {"policies": sorted((self._summary(g, p) for g, p in allp.items()), key=lambda x: x["name"].lower()), "domain_order": list(self.order)}
        if cmd == "gpo.read":
            g = str(a.get("guid", "")).upper()
            if g not in allp:
                raise DirError("That policy does not exist.")
            return {**self._summary(g, allp[g]), "files": {k: (base64.b64encode(allp[g]["files"][k]).decode() if allp[g]["files"].get(k) else None) for k in ("machine_pol", "user_pol", "inf", "audit", "meta")}}
        if cmd == "gpo.write":
            return self._write(a)
        if cmd == "gpo.link":
            if a.get("order") is not None:
                want = [g.upper() for g in a["order"] if g.upper() in self.order]
                self.order = [g for g in self.order if g not in want] + want
            if a.get("guid") and a.get("off") is not None:
                g = a["guid"].upper()
                if g not in self.order:
                    raise DirError("That policy is not linked to the domain.")
                self.p[g]["off"] = bool(a["off"])
            return {"order": list(self.order)}
        if cmd == "gpo.delete":
            g = str(a.get("guid", "")).upper()
            if g in dict(self.BUILTIN):
                raise DirError("The built-in policies cannot be deleted.")
            if g not in self.p:
                raise DirError("That policy does not exist.")
            del self.p[g]
            self.order = [x for x in self.order if x != g]
            return {"deleted": g}
        raise DirError("Unknown request")

    def _write(self, a):
        from .dirmodel import DirError
        creating = not a.get("guid")
        if creating:
            name = str(a.get("name") or "")
            if not name.strip() or len(name) > 64:
                raise DirError("The policy needs a name of 1 to 64 characters.")
            if any(p["name"].lower() == name.lower() for p in self._all().values()):
                raise DirError("A policy with that name already exists. Pick another name.")
            g = "{%s}" % str(uuid.uuid4()).upper()
            self.p[g] = {"name": name, "ver": 0, "created": self._stamp(), "changed": self._stamp(), "mext": "", "uext": "", "off": False, "filter": "all", "files": {}}
        else:
            g = str(a["guid"]).upper()
            if g in dict(self.BUILTIN):
                raise DirError("The built-in policies are not changed from here.")
            if g not in self.p:
                raise DirError("That policy does not exist.")
            if a.get("name") is not None and a["name"] != self.p[g]["name"]:
                if any(p["name"].lower() == a["name"].lower() for k, p in self._all().items() if k != g):
                    raise DirError("A policy with that name already exists. Pick another name.")
                self.p[g]["name"] = a["name"]
        p = self.p[g]
        mach, user = creating, False
        for k, v in (a.get("files") or {}).items():
            raw = base64.b64decode(v) if v else None
            if p["files"].get(k) != raw:
                if k == "user_pol":
                    user = True
                elif k != "meta":
                    mach = True
            p["files"][k] = raw
        for k, f in (("machine", "mext"), ("user", "uext")):
            if a.get(k + "_ext") is not None and a[k + "_ext"] != p[f]:
                p[f] = a[k + "_ext"]
                mach, user = mach or k == "machine", user or k == "user"
        if mach:
            p["ver"] = (p["ver"] & ~0xFFFF) | (((p["ver"] & 0xFFFF) + 1) & 0xFFFF)
        if user:
            p["ver"] = (p["ver"] & 0xFFFF) | ((((p["ver"] >> 16) + 1) & 0xFFFF) << 16)
        flt = a.get("filter", "keep")
        if flt == "all":
            p["filter"] = "all"
        elif isinstance(flt, list):
            for n in flt:
                if n.rstrip("$").upper() not in self.computers:
                    raise DirError(f"The computer {n} is not in the domain.")
            p["filter"] = {n.rstrip("$").upper() for n in flt}
        link, off = a.get("link"), a.get("off")
        if link is False and g in self.order:
            self.order.remove(g)
        elif link or (link is None and g in self.order):
            if g not in self.order:
                self.order.append(g)
            if off is not None:
                p["off"] = bool(off)
        p["changed"] = self._stamp()
        return {"guid": g, "version": p["ver"], "created": creating}


def new_library_id() -> str:
    return uuid.uuid4().hex[:12]


def copy_settings(s):
    return copy.deepcopy(s)
