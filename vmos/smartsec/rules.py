"""The behaviour rules: what a clean Windows start and normal business software do, and what does not belong.

A rule looks at one thing a machine did (a program that started, a connection it opened, a command line, a file it touched) and either says nothing or returns a finding:

  {rule, guard, level, points, strong, fatal, text, fix, tech, evidence, sig}

    points   how suspicious on its own (0-100)
    strong   suspicious enough to act on alone (a system program that never needs the Internet connecting out, Windows's own tools run to fetch code, ...)
    fatal    the sign that only ever comes with an attack (backups deleted, decoy files encrypted, a known criminal server): quarantine at once
    sig      a short stable name for exactly this behaviour, so "this is normal for us" can be taught once and remembered
    tech     the MITRE ATT&CK technique, for the IT security person

Nothing here touches the network or the disk: plain functions, so every rule can be tested with a made-up report. service.py puts the findings together into a verdict.
"""
from __future__ import annotations

from . import catalog as K

import hashlib
import ipaddress
import math
import re
import statistics
import time

# ---- what a clean Windows start looks like ----------------------------------------------------------------------------------------------------
CLEAN_BOOT = {n.lower() for n in """
system registry smss.exe csrss.exe wininit.exe winlogon.exe services.exe lsass.exe lsaiso.exe svchost.exe fontdrvhost.exe dwm.exe sihost.exe taskhostw.exe explorer.exe
runtimebroker.exe searchhost.exe searchindexer.exe searchapp.exe startmenuexperiencehost.exe shellexperiencehost.exe textinputhost.exe ctfmon.exe conhost.exe dllhost.exe
spoolsv.exe audiodg.exe wudfhost.exe dashost.exe securityhealthservice.exe securityhealthsystray.exe msmpeng.exe nissrv.exe mpdefendercoreservice.exe smartscreen.exe
msedge.exe msedgewebview2.exe onedrive.exe microsoftedgeupdate.exe backgroundtaskhost.exe applicationframehost.exe useroobebroker.exe wmiprvse.exe wmiadap.exe
sppsvc.exe trustedinstaller.exe tiworker.exe musnotification.exe musnotificationux.exe usocoreworker.exe usoclient.exe wlms.exe unsecapp.exe lockapp.exe logonui.exe
widgets.exe widgetservice.exe phoneexperiencehost.exe ngciso.exe gamebarpresencewriter.exe cmd.exe powershell.exe wuauclt.exe compattelrunner.exe msiexec.exe
vmtoolsd.exe qemu-ga.exe vgpusrv.exe viostor.exe vmos-sensor.exe
""".split()}

# Programs that never need to speak to the Internet. If one does, something has been planted in it or is borrowing its name.
NEVER_NET = {"explorer.exe": 75, "notepad.exe": 80, "calc.exe": 80, "mspaint.exe": 80, "wordpad.exe": 80, "winver.exe": 80, "write.exe": 80, "charmap.exe": 80, "snippingtool.exe": 70,
             "lsass.exe": 90, "csrss.exe": 90, "smss.exe": 90, "wininit.exe": 90, "winlogon.exe": 90, "services.exe": 90, "dwm.exe": 85, "conhost.exe": 80, "dllhost.exe": 70, "taskhostw.exe": 70,
             "regsvr32.exe": 80, "mshta.exe": 80, "wscript.exe": 65, "cscript.exe": 65, "installutil.exe": 70, "regasm.exe": 70, "regsvcs.exe": 70, "cmstp.exe": 80, "odbcconf.exe": 80}
# Some of those DO talk to their maker in a healthy Windows 11: Explorer lists your Office files, Calculator fetches exchange rates, Notepad and Paint have online features, and sign-in and
# certificate checks go out from lsass. So for these, where the connection goes decides: Microsoft's own services (and the certificate authorities' checking addresses) are normal, a
# connection whose owner the watcher could not name is only recorded, and anything else is the strong sign it always was.
MS_TALKERS = {"explorer.exe", "lsass.exe", "dllhost.exe", "taskhostw.exe", "notepad.exe", "calc.exe", "calculatorapp.exe", "mspaint.exe", "snippingtool.exe"}
# Only names their owner alone controls. Not here on purpose: azurewebsites.net, blob.core.windows.net, azureedge.net, sharepoint.com and the like, where anybody can rent a name.
VENDOR_SUFFIXES = ("microsoft.com", "microsoftonline.com", "microsoftonline-p.com", "msftauth.net", "msauth.net", "msftconnecttest.com", "msftncsi.com", "windows.com", "windowsupdate.com", "live.com", "live.net",
                   "office.com", "office.net", "office365.com", "msn.com", "bing.com", "bing.net", "skype.com", "onenote.com", "msedge.net", "s-microsoft.com", "msocdn.com", "cloud.microsoft", "aka.ms",
                   "digicert.com", "lencr.org", "letsencrypt.org", "pki.goog", "globalsign.com", "globalsign.net", "sectigo.com", "comodoca.com", "usertrust.com", "entrust.net", "godaddy.com", "amazontrust.com",
                   "identrust.com", "verisign.com", "symcd.com", "symcb.com")
# Places where anybody can put a file. A name here on a list of malware sites says nothing about a machine that looked it up.
RENTABLE = ("github.com", "githubusercontent.com", "github.io", "gitlab.com", "gitlab.io", "bitbucket.org", "google.com", "googleusercontent.com", "googleapis.com", "gstatic.com", "youtube.com", "blogspot.com",
            "dropbox.com", "dropboxusercontent.com", "box.com", "onedrive.com", "1drv.ms", "sharepoint.com", "windows.net", "azurewebsites.net", "azureedge.net", "amazonaws.com", "cloudfront.net",
            "cloudflare.com", "pages.dev", "workers.dev", "r2.dev", "netlify.app", "vercel.app", "herokuapp.com", "web.app", "firebaseapp.com", "discord.com", "discordapp.com", "discordapp.net", "telegram.org", "t.me",
            "pastebin.com", "mediafire.com", "mega.nz", "archive.org", "wetransfer.com", "icloud.com", "apple.com", "wordpress.com", "weebly.com", "wixsite.com", "ngrok.io", "ngrok-free.app",
            "trycloudflare.com", "duckdns.org", "facebook.com", "fbcdn.net", "whatsapp.net", "whatsapp.com", "twitter.com", "x.com", "linkedin.com", "notion.so", "atlassian.net", "slack.com", "zoom.us")
SHARED_PLATFORMS = RENTABLE + VENDOR_SUFFIXES


def under(host: str, suffixes) -> bool:
    """Is this name one of those, or a name inside one of them (whole labels only: notmicrosoft.com is not microsoft.com)."""
    h = str(host or "").lower().strip(".")
    return bool(h) and any(h == x or h.endswith("." + x) for x in suffixes)


def vendor_host(host: str) -> bool:
    return under(host, VENDOR_SUFFIXES)
# Programs that really are fine to use the Internet (not an exhaustive list: an unknown program is judged by where it lives and whether it is signed)
NET_OK = {n.lower() for n in """
svchost.exe msedge.exe msedgewebview2.exe chrome.exe firefox.exe brave.exe opera.exe iexplore.exe onedrive.exe teams.exe ms-teams.exe outlook.exe olk.exe winword.exe excel.exe powerpnt.exe
officeclicktorun.exe microsoftedgeupdate.exe msmpeng.exe nissrv.exe backgroundtaskhost.exe searchhost.exe wuauclt.exe usoclient.exe tiworker.exe zoom.exe slack.exe dropbox.exe
googleupdate.exe code.exe git.exe curl.exe ssh.exe thunderbird.exe vmos-sensor.exe msteams.exe webex.exe skype.exe spotify.exe discord.exe 7zg.exe wmiprvse.exe
""".split()}
SYSTEM_NAMES = {"svchost.exe", "lsass.exe", "csrss.exe", "smss.exe", "wininit.exe", "winlogon.exe", "services.exe", "explorer.exe", "taskhostw.exe", "spoolsv.exe", "dwm.exe", "conhost.exe"}
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "mspub.exe", "onenote.exe", "visio.exe", "acrord32.exe", "acrobat.exe"}
BROWSERS = {"chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "brave.exe", "opera.exe"}
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "bitsadmin.exe", "certutil.exe", "wmic.exe"}
INSTALLERS = {"msiexec.exe", "setup.exe", "tiworker.exe", "trustedinstaller.exe", "wuauclt.exe", "usoclient.exe", "ninite.exe", "choco.exe", "winget.exe", "update.exe"}
# Programs that show whatever a web page, a message or a document tells them to. A connection one of them opens proves little (any page can make a browser fetch from any address), and a word
# in its command line is only the name of what it has open.
RENDERERS = BROWSERS | OFFICE | {"msedgewebview2.exe", "vivaldi.exe", "olk.exe", "thunderbird.exe", "teams.exe", "ms-teams.exe", "msteams.exe", "slack.exe", "discord.exe", "zoom.exe", "webex.exe", "skype.exe",
                                 "chrome", "chromium", "firefox", "firefox-bin", "thunderbird", "soffice.bin"}
READERS = RENDERERS | {"notepad.exe", "notepad++.exe", "wordpad.exe", "write.exe", "code.exe", "sublime_text.exe", "explorer.exe", "searchhost.exe", "searchindexer.exe", "gedit", "nano", "vim", "vi", "less", "more", "cat"}

LINUX_TRUSTED = re.compile(r"^/(usr|bin|sbin|lib|lib32|lib64|opt|snap|nix)/|^/var/lib/(snapd|flatpak)/")
LINUX_WRITABLE = re.compile(r"^/(tmp|var/tmp|dev/shm|run/user)/|^/home/[^/]+/(\.[^/]+/|Downloads/|Desktop/)|^/root/\.[^/]+/")
USER_WRITABLE = re.compile(r"(?i)(\\users\\[^\\]+\\(appdata\\(local\\temp|roaming|local)|downloads|desktop|music|videos|pictures)\\|\\users\\public\\|\\windows\\temp\\|\\programdata\\[^\\]+\\|\\temp\\|\\\$recycle\.bin\\|\\perflogs\\)")
TRUSTED_DIRS = re.compile(r"(?i)^[a-z]:\\(windows\\(system32|syswow64|winsxs|servicing|systemapps|immersivecontrolpanel|explorer\.exe|notepad\.exe)|program files( \(x86\))?\\)")

BAD_PORTS = {6666: "IRC", 6667: "IRC", 6668: "IRC", 6669: "IRC", 6697: "IRC", 4444: "a common attack-tool port", 1337: "a common attack-tool port", 31337: "a common attack-tool port",
             9001: "Tor", 9030: "Tor", 9050: "Tor", 9051: "Tor", 9150: "Tor", 8333: "cryptocurrency mining", 3333: "cryptocurrency mining", 14444: "cryptocurrency mining", 5555: "Android debug / botnets"}
CLEAN_PORTS = {53, 80, 123, 443, 465, 587, 993, 995, 143, 110, 25, 8080, 8443, 22, 21, 3389, 445, 139, 5228, 5223, 3478, 19302}
LATERAL_PORTS = {445: "Windows file sharing", 139: "Windows file sharing", 135: "Windows remote calls", 3389: "Remote Desktop", 5985: "Remote management", 5986: "Remote management", 22: "SSH", 23: "Telnet", 5900: "VNC"}
SKETCHY_TLDS = {"top", "xyz", "click", "icu", "cyou", "gq", "tk", "ml", "cf", "ga", "buzz", "rest", "monster", "sbs", "cfd", "bond", "zip", "mov"}
RANSOM_EXT = {".locked", ".encrypted", ".crypt", ".crypto", ".enc", ".lockbit", ".akira", ".blackcat", ".royal", ".play", ".basta", ".hive", ".conti", ".ryk", ".wncry", ".cerber", ".cry", ".zepto", ".djvu", ".medusa"}

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
LEVELS = ("info", "low", "medium", "high", "critical")


def level_for(points: int) -> str:
    return "critical" if points >= 85 else "high" if points >= 60 else "medium" if points >= 30 else "low" if points >= 10 else "info"


def sig_of(*parts) -> str:
    return hashlib.sha1("|".join(str(p).lower() for p in parts).encode()).hexdigest()[:12]


def F(rule, guard, points, text, fix, tech="", strong=False, fatal=False, evidence="", sig_parts=(), dst="", urgent=False):
    """dst: the one address the finding is about, kept as a field of its own (never read back out of the words shown to people).
    urgent: acts even during the learning time or a maintenance window, but, unlike fatal, the Business Continuity Brake still counts it."""
    f = {"rule": rule, "guard": guard, "level": level_for(points), "points": int(points), "strong": bool(strong or fatal or urgent), "fatal": bool(fatal), "text": text, "fix": fix, "tech": tech,
         "evidence": str(evidence)[:300], "sig": sig_of(rule, *sig_parts)}
    if urgent:
        f["urgent"] = True
    if dst:
        f["dst"] = str(dst)[:45]
    return f


def is_public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if any(a in n for n in DOC_NETS):
        return True                              # the documentation ranges are never used inside a business, so the examples and the preview treat them as the Internet
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified or a.is_reserved)


def entropy(s: str) -> float:
    if not s:
        return 0.0
    from collections import Counter
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def base(path_or_name: str) -> str:
    return str(path_or_name or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


def where(path: str) -> str:
    """trusted (Windows, Program Files), userland (a folder any user program can write to) or other."""
    p = str(path or "")
    if p.startswith("/"):
        return "trusted" if LINUX_TRUSTED.search(p) else "userland" if LINUX_WRITABLE.search(p) else "other"
    if TRUSTED_DIRS.search(p):
        return "trusted"
    if USER_WRITABLE.search(p):
        return "userland"
    return "other"


def odd_name(name: str) -> bool:
    """A name that looks made up by a program (random letters or digits) rather than by a person."""
    stem = re.sub(r"\.[a-z0-9]{1,4}$", "", str(name or "").lower())
    if len(stem) < 8:
        return False
    return (entropy(stem) > 3.4 and not re.search(r"[aeiou]{1}.*[aeiou]{1}.*[aeiou]", stem)) or bool(re.fullmatch(r"[0-9a-f]{12,}", stem)) or bool(re.fullmatch(r"[a-z]{1,3}\d{6,}", stem))


# ---- command lines ------------------------------------------------------------------------------------------------------------------------------
# What a command line can prove is limited: administrators, backup tools and installers type many of the same words an attacker does. So no single command is ever "fatal" (acted on whatever
# else is true): the strongest ones are strong signs, which the learning time, a maintenance window and the Business Continuity Brake still weigh. What IS fatal is the combination only
# ransomware makes: two or more different ways of making a machine unrecoverable in one go (evaluate_report "ransom-prelude").
#
# Housekeeping that looks similar and is NOT flagged: deleting the OLDEST shadow copy or one named copy, resizing the shadow storage to a sane size, pruning old backups while keeping some
# (wbadmin -keepVersions:N with N above 0), saving the SYSTEM registry hive.
CMD_LEN = 500                                            # how much of one command line is read
CMD_RULES = [
    # (id, words one of which must be there, regex, points, guard, text, fix, tech)      strong = 70 points or more
    ("shadow-delete", ("vssadmin", "shadowcopy", "shadowstorage"),
     r"(vssadmin(\.exe)?\"?\s+delete\s+shadows\b[^|&]{0,80}/all|wmic(\.exe)?\"?\s+shadowcopy\s+delete|win32_shadowcopy.{0,120}(\.delete\(|remove-wmiobject|remove-ciminstance)"
     r"|vssadmin(\.exe)?\"?\s+resize\s+shadowstorage[^|&]{0,120}/maxsize=(\d{1,3}mb|[1-3]%))",
     88, "ransom_tripwire", "Every restore point Windows keeps on this machine (its shadow copies) was deleted. Ransomware does this just before it locks the files; a few clean-up scripts do it too.",
     ["Ask whether IT ran a clean-up. If not, quarantine and do not restart the machine.", "Check VM Backups for the newest backup from before this."], "T1490"),
    ("backup-delete", ("wbadmin",), r"(wbadmin(\.exe)?\"?\s+delete\s+catalog|wbadmin(\.exe)?\"?\s+delete\s+(systemstatebackup|backup)\b[^|&]{0,120}-keepversions:0\b)",
     80, "ransom_tripwire", "This machine's own Windows backups, or the list of them, were deleted outright (not pruned to the newest few).", ["Ask whether IT did this. If not, quarantine."], "T1490"),
    ("recovery-off", ("bcdedit",), r"bcdedit(\.exe)?\"?\s[^|&]{0,80}recoveryenabled\s+no", 72, "ransom_tripwire", "Windows's own start-up repair was switched off.", ["Ask whether IT did this. If not, quarantine."], "T1490"),
    ("boot-ignore", ("bcdedit",), r"bcdedit(\.exe)?\"?\s[^|&]{0,80}bootstatuspolicy\s+ignoreallfailures", 40, "ransom_tripwire", "Windows was told to carry on starting whatever fails. Kiosks are set up like this; so is a machine about to be locked by ransomware.",
     ["Nothing to do unless other signs appear."], "T1490"),
    ("cred-dump", ("::", "lsass", "comsvcs", "reg", "mimikatz", "minidump"),
     r"((sekurlsa|lsadump|dpapi|kerberos)::[a-z]+|\bprivilege::debug|procdump(64)?(\.exe)?\"?\s[^|&]{0,80}lsass|comsvcs(\.dll)?[^|&]{0,40}(minidump|#\+?24)|reg(\.exe)?\"?\s+save\s+hklm\\(sam|security)\b|invoke-mimikatz|out-minidump)",
     92, "script_guard", "A program is copying Windows passwords out of memory or out of the password store.", ["Quarantine. Treat every password this person and this machine's accounts used as stolen: change them from a clean machine."], "T1003"),
    ("ntds-copy", ("ntdsutil",), r"ntdsutil(\.exe)?\"?\s[^|&]{0,160}(\bifm\b|ac(tivate)?\s+i(nstance)?\s+ntds)", 70, "script_guard",
     "A copy of the whole domain's password database is being made (ntdsutil). Administrators do this to set up a new domain controller; a thief does it to take every password at once.", ["Ask whether IT is setting up a domain controller. If not, quarantine."], "T1003.003"),
    ("cred-words", ("mimikatz", "sekurlsa", "lsadump"), r"\b(mimikatz|sekurlsa|lsadump)\b", 45, "script_guard", "A command names a well-known password-stealing tool.", ["Check who ran it and why."], "T1003"),
    ("amsi-bypass", ("amsi",), r"(amsiutils|amsiinitfailed|amsi\.dll.{0,80}patch|\[ref\]\.assembly\.gettype.{0,80}amsi)", 85, "script_guard",
     "A script is switching off Windows's own malware scanning of scripts (AMSI).", ["Isolate and examine the machine."], "T1562.001"),
    ("defender-off", ("mppreference", "windefend", "wdnissvc", "sense", "disableantispyware"),
     r"(set-mppreference\s[^|;]{0,200}-disable(realtime|behavior|ioav|script)\w*\s+(\$?true|1)\b|sc(\.exe)?\"?\s+(stop|config|delete)\s+\"?(windefend|sense|wdnissvc)\b|reg(\.exe)?\"?\s+add\s[^|&]{0,160}disableantispyware)",
     72, "script_guard", "Something is switching Windows Defender off.", ["Check who started it. Switch Defender back on from a clean source."], "T1562.001"),
    ("defender-exclusion", ("mppreference",), r"add-mppreference\s[^|;]{0,200}-exclusion(path|process|extension)", 35, "script_guard",
     "A folder or program was put on Windows Defender's list of things it does not look at. Developer tools and some installers do this; so does malware, for its own folder.", ["Check which folder or program it was."], "T1562.001"),
    ("log-clear", ("wevtutil", "eventlog"), r"(wevtutil(\.exe)?\"?\s+(cl|clear-log)\b|clear-eventlog|remove-eventlog)", 62, "script_guard", "Windows event logs are being wiped, which hides what happened.", ["Keep this machine sealed so its disk can be examined."], "T1070.001"),
    ("fw-off", ("netsh",), r"netsh(\.exe)?\"?\s+(adv)?firewall\s+set\s+(all|current|domain|private|public)profiles?\s+state\s+off", 55, "script_guard", "The Windows firewall is being switched off from a command line.", ["Switch it on again and find who ran it."], "T1562.004"),
    ("cradle", ("iex", "invoke-expression"),
     r"((iex|invoke-expression)[^|]{0,120}(downloadstring|downloadfile|net\.webclient|invoke-webrequest|iwr|invoke-restmethod|irm)|(downloadstring|net\.webclient)[^|]{0,160}(iex|invoke-expression)|\|\s*(iex|invoke-expression)\b)",
     62, "script_guard", "A one-line command downloads code from the Internet and runs it straight from memory without saving a file. Many attacks begin like this; so do a few well-known installers.", ["Find which file, e-mail or person started it."], "T1059.001"),
    ("encoded-ps", ("powershell", "pwsh"), r"(powershell|pwsh)(\.exe)?\"?\s+([^|]{0,200}\s)?-(e|ec|enc|encodedcommand)\s+[a-z0-9+/=]{40,}", 52, "script_guard", "PowerShell was given a hidden, encoded command so that nobody can read what it does.", ["Decode it from the evidence below and see what it does."], "T1027"),
    ("ps-hidden", ("hidden",), r"(powershell|pwsh)(\.exe)?\"?\s+[^|]{0,300}-(w|win|windowstyle)\s+hidden", 22, "script_guard", "PowerShell was started with its window hidden.", ["Often harmless in installers. Check what started it."], "T1564.003"),
    ("b64-exec", ("frombase64string",), r"frombase64string[^|]{0,200}(iex|invoke-expression|assembly\]::load|\.invoke)", 55, "script_guard", "A script decodes hidden data and runs it.", ["Isolate and examine."], "T1140"),
    ("lolbin-fetch", ("certutil", "mshta", "regsvr32", "rundll32"),
     r"(certutil(\.exe)?\"?\s[^|&]{0,200}-urlcache|certutil(\.exe)?\"?\s[^|&]{0,200}-(decode|encode)\b[^|&]{0,200}\.(exe|dll|ps1)|mshta(\.exe)?\"?\s+\"?(https?:|vbscript:|javascript:)|regsvr32(\.exe)?\"?\s[^|&]{0,200}/i:https?:|rundll32(\.exe)?\"?\s+(javascript:|[^|&]{0,200},\s*#?\d+\s*https?:))",
     72, "script_guard", "A Windows built-in tool is being used to fetch or run something from the Internet, a trick attackers use so no virus file is ever seen.", ["Isolate and find what called it."], "T1218"),
    ("net-install", ("bitsadmin", "msiexec", "curl", "wget"),
     r"(bitsadmin(\.exe)?\"?\s+/transfer|msiexec(\.exe)?\"?\s[^|&]{0,200}/q[^|&]{0,200}https?://|(curl|wget)(\.exe)?\s[^|]{0,300}https?://[^|]{0,300}\|\s*(sudo\s+)?(sh|bash|cmd)\b)",
     30, "script_guard", "A program was fetched from the Internet and run in one line. Installers do this every day; so do attacks.", ["Nothing to do if IT or the person was installing something."], "T1105"),
    ("net-recon", ("net", "nltest", "dsquery", "adfind", "hound", "whoami"), r"(net1?(\.exe)?\"?\s+(group|user|localgroup)\s[^|&]{0,80}(domain admins|administrators)|nltest(\.exe)?\"?\s+/(dclist|domain_trusts)|\bdsquery\b|\badfind\b|bloodhound|sharphound|whoami(\.exe)?\"?\s+/(all|priv|groups))",
     28, "script_guard", "A program is mapping who the administrators are and how the network is built.", ["Ask the person whether IT did this. If not, quarantine."], "T1087"),
    ("add-admin", ("/add", "new-localuser"), r"(net1?(\.exe)?\"?\s+user\s+\S+\s+\S+\s+/add|net1?(\.exe)?\"?\s+localgroup\s+administrators\s+\S+\s+/add|new-localuser)", 60, "persistence_watch", "A new Windows account was created or given administrator rights.", ["Remove the account and check who created it."], "T1136.001"),
    ("persist-cmd", ("schtasks", "currentversion\\run", "binpath"),
     r"(schtasks(\.exe)?\"?\s+/create[^|&]{0,300}(powershell|cmd|mshta|wscript|rundll32|\\temp\\|appdata)|reg(\.exe)?\"?\s+add\s[^|&]{0,200}\\currentversion\\run|sc(\.exe)?\"?\s+create\s[^|&]{0,200}binpath[^|&]{0,200}(\\temp\\|appdata|powershell|cmd))",
     38, "persistence_watch", "Something is setting itself up to start again on every boot.", ["Look at the start-up entry listed with this alert."], "T1053"),
    ("cipher-wipe", ("cipher",), r"cipher(\.exe)?\"?\s+/w:", 60, "ransom_tripwire", "Free disk space is being wiped so deleted files cannot be recovered.", ["Quarantine."], "T1485"),
    ("kill-av", ("taskkill", "stop"),
     r"(taskkill(\.exe)?\"?\s[^|&]{0,120}/im\s+\"?(msmpeng|msseces|mbam\w*|sentinel\w*|csfalcon\w*|sophos\w*|avp|ekrn|bdagent)\b|(net1?|sc)(\.exe)?\"?\s+stop\s+\"?(windefend|sophos\w*|mbamservice|sentinelagent|csagent)\b)",
     60, "ransom_tripwire", "An antivirus or protection service is being stopped.", ["Find who ran it. Quarantine if nobody did it on purpose."], "T1489"),
]
CMD_RE = [(i, nd, re.compile(rx, re.I), p, g, t, fx, te) for i, nd, rx, p, g, t, fx, te in CMD_RULES]
RECOVERY = {"cmd:shadow-delete", "cmd:backup-delete", "cmd:recovery-off", "cmd:boot-ignore"}       # the ways of making a machine unrecoverable: two different ones together are the ransomware prelude
# A word like "mimikatz" in a command line proves nothing when the program is only showing or searching text: a document about it, a web page, a log search.
TEXT_RULES = {"cred-dump", "cred-words", "amsi-bypass"}
SEARCH_RE = re.compile(r"(select-string|\bsls\b|findstr|\bgrep\b|\brg\b|get-content|\bgc\b|\btype\s|\bmore\s|write-(host|output)|\becho\s|out-file|get-help|man\s)")
SCRIPT_HOSTS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "python.exe", "pythonw.exe", "rundll32.exe", "bash", "sh"}
CRADLE_BAD = re.compile(r"https?://(\d{1,3}(\.\d{1,3}){3}\b|[^/\s'\"]{1,120}\.(" + "|".join(sorted(SKETCHY_TLDS)) + r")\b)")      # fetched from a bare address or a throw-away name: not an installer
STOP_RE = re.compile(r"(?:net1?(?:\.exe)?\"?\s+stop|sc(?:\.exe)?\"?\s+stop|stop-service(?:\s+-name)?|taskkill(?:\.exe)?\"?\s[^|&]{0,60}/im)\s+\"?([\w$.-]{2,60})")


# The watcher's own scheduled run and the one command that sets it up (exactly these, from its own protected folder): not signs.
SELF_RUN = re.compile(r'-file\s+\\?"?c:\\programdata\\yadoone\\vmos-sensor\.ps1\\?"?\s+-mode\s+(run|quick)["\s]*$')
SELF_TASK = re.compile(r'schtasks(\.exe)?"?\s+/create\s+/tn\s+"?yado one smartsecurity[^/]*/tr\s.*c:\\programdata\\yadoone\\vmos-sensor\.ps1')


def cmd_key(cmdline: str) -> str:
    """The same command again gives the same key (long numbers are ignored), so "this is normal for us" teaches one script, not every script of its kind."""
    return hashlib.sha1(re.sub(r"\b[0-9a-f]{12,}\b|\d{5,}", "#", re.sub(r"\s+", " ", cmdline.lower()))[:500].encode()).hexdigest()[:10]


def cmd_findings(cmdline: str, who: str, calm: bool = False, trusted_parent: bool = False) -> list[dict]:
    """who: the program whose command line this is, or "a script" for the text of a script that ran."""
    out = []
    low = cmdline.lower()[:CMD_LEN]
    prog = base(who)
    own_run = own_task = searching = None
    for rid, needles, rx, pts, guard, text, fix, tech in CMD_RE:
        if not any(n in low for n in needles) or not rx.search(low):
            continue
        if rid in ("ps-hidden", "persist-cmd"):
            if own_run is None:
                own_run, own_task = bool(SELF_RUN.search(cmdline.lower())), bool(SELF_TASK.search(cmdline.lower()))
            if (rid == "ps-hidden" and (own_run or own_task)) or (rid == "persist-cmd" and own_task):
                continue
        if rid in TEXT_RULES:
            if prog in READERS:
                continue                                    # a browser, an office program or an editor showing the word
            if searching is None:
                searching = bool(SEARCH_RE.search(low))
            if searching:
                continue                                    # somebody looking for the word (a log search), not running the tool
        if rid == "cred-words" and (any(f["rule"] == "cmd:cred-dump" for f in out) or not (prog in SCRIPT_HOSTS or who == "a script")):
            continue
        p = pts
        if rid == "cradle" and CRADLE_BAD.search(low):
            p = 78
        if calm and p < 70:
            p = max(5, p - 25)                      # an installer or IT work is going on: the lesser signs are only recorded
        out.append(F(f"cmd:{rid}", guard, p, text, fix, tech, strong=p >= 70, evidence=f"{who}: {cmdline[:CMD_LEN]}", sig_parts=(rid, prog, cmd_key(cmdline))))
    return out


# ---- one program that is running -------------------------------------------------------------------------------------------------------------------------
def proc_findings(p: dict, ctx: dict) -> list[dict]:
    out = []
    name, path, parent, cmd = base(p.get("name") or p.get("path")), str(p.get("path") or ""), base(p.get("parent")), str(p.get("cmd") or "")
    zone = where(path) if path else "unknown"
    calm = ctx.get("calm")
    boot = ctx.get("boot")
    # 1. a system program name from the wrong place: someone is wearing its name
    if name in SYSTEM_NAMES and path and not re.search(r"(?i)^[a-z]:\\windows\\(system32|syswow64)\\|^[a-z]:\\windows\\explorer\.exe$", path):
        out.append(F("masquerade", "boot_guard", 85, f"A program called {name} is running from {path}, not from Windows's own folder. Attackers copy system names to hide.", ["Isolate. The real file is only in the Windows folder."], "T1036.005",
                     strong=True, evidence=path, sig_parts=(name, path)))
    # 2. wrong parent for a core Windows program
    EXPECT = {"svchost.exe": {"services.exe", "msmpeng.exe", "mpdefendercoreservice.exe"}, "lsass.exe": {"wininit.exe"}, "services.exe": {"wininit.exe"}, "winlogon.exe": {"smss.exe", ""}, "taskhostw.exe": {"svchost.exe"}}
    if name in EXPECT and parent and parent not in EXPECT[name] and parent not in ("", "system", "unknown"):
        out.append(F("wrong-parent", "boot_guard", 72, f"{name} was started by {parent}. Windows never starts it that way.", ["Isolate and examine."], "T1036.009", strong=True, evidence=f"{parent} -> {name}", sig_parts=(name, parent)))
    # 3. Office or a browser opening a command window
    if parent in OFFICE and name in SHELLS:
        out.append(F("office-shell", "script_guard", 78, f"{parent} opened {name}. A document or e-mail attachment is running commands, which is the classic first step of an attack.", ["Isolate. Find the document or attachment that was opened."], "T1204.002",
                     strong=True, evidence=f"{parent} -> {name} {cmd[:160]}", sig_parts=(parent, name)))
    elif parent in BROWSERS and name in {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "mshta.exe", "cscript.exe"}:
        out.append(F("browser-shell", "script_guard", 55, f"{parent} started {name}, which a web page should never be able to do.", ["Check which site was open. Isolate if nothing explains it."], "T1189",
                     strong=False, evidence=f"{parent} -> {name} {cmd[:160]}", sig_parts=(parent, name)))
    # 4. running from a folder any user program can write to
    if zone == "userland" and name not in CLEAN_BOOT and not p.get("signed"):
        pts = 20 if calm else 28
        if boot:
            pts += 12
        out.append(F("userland-exec", "boot_guard" if boot else "persistence_watch", pts, f"An unsigned program ({name}) is running from {path}, a folder where downloads and temporary files go, not where installed business software lives.",
                     ["Check where it came from. Leave it if IT installed it."], "T1204.002", evidence=path, sig_parts=(name, re.sub(r'\\users\\[^\\]+', r'\\users\\*', path.lower()).rsplit('\\', 1)[0])))
    # 5. made-up names in odd places
    if path and zone != "trusted" and odd_name(name) and not p.get("signed"):
        out.append(F("random-name", "boot_guard", 22, f"A program with a random-looking name ({name}) is running.", ["Check where it came from."], "T1036", evidence=path, sig_parts=(name,)))
    # 6. unknown program at boot
    if boot and path and name not in CLEAN_BOOT and name not in NET_OK and zone != "trusted" and not p.get("signed") and not any(f["rule"] == "userland-exec" for f in out):
        out.append(F("boot-unknown", "boot_guard", 14, f"{name} started during boot but is not part of a clean Windows start and is not signed.", ["Leave it if IT installed it."], "T1547", evidence=path, sig_parts=(name,)))
    if re.match(r"(mimikatz|mimilib|mimidrv|lazagne|pwdump\d*|gsecdump|wce)(\.|$)", name):
        out.append(F("cmd:cred-dump", "script_guard", 92, f"A password-stealing tool ({name}) is running on this machine.", ["Quarantine. Treat every password this person and this machine's accounts used as stolen: change them from a clean machine."],
                     "T1003", strong=True, evidence=path or name, sig_parts=("cred-dump", name, "image")))
    out += cmd_findings(cmd, name, calm)
    return out


# ---- one connection a program has open ----------------------------------------------------------------------------------------------------------------------
# Addresses no list may ever get a machine flagged for: the big public name services every network uses. A list that names one of them is wrong.
NEVER_LIST = frozenset("1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4 9.9.9.9 149.112.112.112 208.67.222.222 208.67.220.220 94.140.14.14 94.140.15.15".split())


def ioc_finding(who: str, dst: str, port: int, why: str, prog: str | None = None, familiar: bool = False) -> dict:
    """An address on a live list.

    prog: the program that connected, when a watcher inside the machine said which one. None: seen from outside only (the firewall's view).
    How much it proves depends on who connected. A program that shows what web pages, messages and documents tell it to (a browser, a mail or chat program) fetches from any address a page
    names, so anybody could make it touch a listed address on purpose: that is a warning which counts together with other signs, never a reason to cut off by itself. The same goes for the
    firewall's view, which cannot tell the program. Another program talking to a criminal control server is as clear a sign as there is: it acts even during the learning time ("urgent"),
    and the Business Continuity Brake still counts it, because a list can be wrong.
    familiar: this business has dealt with that place for a long time, so the list is more likely wrong than the business: one look, no more."""
    c2 = str(why).startswith("abuse.ch Feodo")
    listed = "criminal control servers" if c2 else "servers handing out malware"
    ev = f"{who} -> {dst}:{port} (listed by {why})"
    if familiar:
        return F("ioc-ip", "egress_guard", 36, f"{who} talking to {dst}, which is on a live list of {listed}. This business has dealt with that place for a long time, and lists are sometimes wrong.",
                 ["Look once at what uses that address. Nothing was cut off."], "T1071", evidence=ev, sig_parts=(dst,), dst=dst)
    if not prog or prog in RENDERERS:
        seen = "seen from outside the machine" if not prog else f"through {prog}, which opens whatever a web page or a message tells it to"
        # 38 points: a warning at every sensitivity, and under the cut-off line of every one of them (Strict with Heightened Watch is 40), because anybody can cause it from outside
        return F("ioc-ip", "egress_guard", 38, f"{who} talking to {dst}, an address on a live list of {listed} ({seen}). A web page can cause this without the machine being infected, so it only counts together with another sign.",
                 ["Find out which program and which page. Quarantine if another sign appears."], "T1071", evidence=ev, sig_parts=(dst,), dst=dst)
    return F("ioc-ip", "egress_guard", 92 if c2 else 80, f"{who} talking to {dst}, an address on a live list of {listed}.",
             ["Quarantine. Treat the machine as infected."] if c2 else ["Find the program that connected. Quarantine if it is not known."], "T1071", strong=True, urgent=c2, evidence=ev, sig_parts=(dst,), dst=dst)


def herd_finding(who: str, dst: str, port: int, why: str) -> dict:
    """An address another machine was quarantined over. Worth a warning; never proof on its own, because one address is often shared by thousands of harmless sites."""
    return F("herd-ip", "egress_guard", 38, f"{who} talking to {dst}, an address {why}.", ["Look at this machine together with the one that was quarantined."], "T1071", evidence=f"{who} -> {dst}:{port}", sig_parts=("herd", dst), dst=dst)


def conn_findings(c: dict, ctx: dict) -> list[dict]:
    out = []
    dst, port = str(c.get("dst") or ""), int(c.get("port") or 0)
    proc = base(c.get("proc") or c.get("path"))
    path = str(c.get("path") or "")
    host = str(c.get("host") or "").lower().strip(".")
    if not is_public(dst):
        return out
    listed = dst not in NEVER_LIST and dst not in (ctx.get("never_ips") or ())
    if listed and ctx.get("ioc_ips") and dst in ctx["ioc_ips"]:
        fam = ctx.get("familiar")
        out.append(ioc_finding(f"{proc or 'A program'} is", dst, port, ctx["ioc_ips"][dst] if isinstance(ctx["ioc_ips"], dict) else "a live list", prog=proc, familiar=bool(fam and fam(dst))))
        return out
    if listed and ctx.get("herd_ips") and dst in ctx["herd_ips"]:
        out.append(herd_finding(f"{proc or 'A program'} is", dst, port, ctx["herd_ips"][dst]))
    known = ctx.get("seen_dest")
    seen = bool(known and known(proc, dst, port))
    if proc in NEVER_NET and not seen:
        own = proc in MS_TALKERS and port in (80, 443)
        if own and vendor_host(host):
            pass                                              # Windows's own program talking to its maker's own services
        elif own and not host:
            out.append(F("never-net-unnamed", "egress_guard", 30, f"{proc} connected to {dst} on the Internet and the watcher could not tell whose address that is. Windows's own programs do talk to Microsoft, so this is "
                         "recorded and only counts together with another sign.", ["Nothing to do unless other signs appear."], "T1055", evidence=f"{proc} -> {dst}:{port}", sig_parts=(proc, "unnamed")))
        else:
            # One of Windows's own programs at a place that is not Microsoft's: a program plugged into it can do that (a cloud-drive add-on in Explorer), so the connection alone warns.
            # What it SENDS there decides (the behaviour engine counts it, profile.py "out-of-place"), and so does any other sign. A program with no such excuse is the strong sign it always was.
            where_to = f"{host} ({dst})" if host else dst
            out.append(F("never-net", "egress_guard", 60 if own else NEVER_NET[proc], f"{proc} connected to {where_to} on the Internet, " + ("which is not one of Microsoft's own services. Something planted in it does this; so can a "
                         "program plugged into it. It is cut off if it also sends data there, or if another sign appears." if own else "where it has no business. Something has been planted in it, or is using its name to send information out."),
                         ["Check which program was installed lately. Isolate if nothing explains it." if own else "Isolate. Look for what was running just before this."], "T1055", strong=not own,
                         evidence=f"{proc} -> {host or dst}:{port}" + (f" ({dst})" if host else ""), sig_parts=(proc, ".".join(host.split(".")[-2:]) if host else ".".join(dst.split(".")[:3])), dst=dst))
    elif proc and proc not in NET_OK and proc not in NEVER_NET and where(path) == "userland" and not c.get("signed") and not seen:
        out.append(F("userland-net", "egress_guard", 38, f"An unsigned program ({proc}) from {path or 'a download folder'} connected to {dst}.", ["Check where it came from."], "T1071", evidence=f"{proc} -> {dst}:{port}", sig_parts=(proc, "net"), dst=dst))
    if port in BAD_PORTS and not seen:
        out.append(F("bad-port", "egress_guard", 48, f"{proc or 'A program'} connected to {dst} on port {port}, which is used for {BAD_PORTS[port]}.", ["Check what it is. Quarantine if it is not known."], "T1571", evidence=f"{proc} -> {dst}:{port}", sig_parts=(proc, port), dst=dst))
    elif port not in CLEAN_PORTS and proc not in NET_OK and proc and not seen and port not in BAD_PORTS:
        out.append(F("odd-port", "egress_guard", 14, f"{proc} connected out on an unusual port ({port}).", ["Leave it if it is business software you know."], "T1571", evidence=f"{proc} -> {dst}:{port}", sig_parts=(proc, port)))
    if proc in ("powershell.exe", "pwsh.exe", "cmd.exe", "certutil.exe", "bitsadmin.exe") and not seen and not vendor_host(host):
        out.append(F("shell-net", "egress_guard", 40 if proc.startswith(("power", "pwsh")) else 55, f"{proc} reached out to {host or dst}. Command tools fetching things from the Internet is how attacks download their next stage.", ["Check the command line that started it."], "T1105",
                     strong=proc not in ("powershell.exe", "pwsh.exe", "cmd.exe"), evidence=f"{proc} -> {host or dst}:{port}", sig_parts=(proc, "net"), dst=dst))
    return out


def dns_findings(names: list[str], ctx: dict) -> list[dict]:
    out = []
    iocs = ctx.get("ioc_domains") or {}
    for n in names:
        n = str(n).lower().strip(".")
        if not n or "." not in n:
            continue
        for d in (n, ".".join(n.split(".")[-2:])):
            if d in iocs and not under(d, SHARED_PLATFORMS):
                out.append(F("ioc-domain", "egress_guard", 45, f"This machine looked up {n}, a name on a live list of sites handing out malware. It may only have been a visit to a hacked web site.",
                             ["Find the program that asked for it. Run a virus scan."], "T1071.004", evidence=n, sig_parts=(d,)))
                break
        else:
            labels = n.split(".")
            sld, tld = labels[-2], labels[-1]
            if any(len(l) > 52 for l in labels):
                out.append(F("dns-tunnel", "egress_guard", 45, f"A very long made-up name ({n[:60]}...) was looked up. Data can be smuggled out inside names like this.", ["Check what is asking."], "T1048.003", evidence=n[:120], sig_parts=("tunnel", tld)))
            elif len(sld) >= 12 and entropy(sld) > 3.5 and tld in SKETCHY_TLDS and not re.search(r"[aeiou]{2}", sld):
                out.append(F("dns-dga", "egress_guard", 26, f"{n} looks like a name that a program made up by itself, on a cheap domain ending often used by criminals.", ["Check what is asking."], "T1568.002", evidence=n, sig_parts=("dga", sld)))
    return out[:10]


# ---- things that appear to start by themselves -------------------------------------------------------------------------------------------------------------
def persist_findings(items: list[dict], ctx: dict) -> list[dict]:
    out = []
    known = ctx.get("known_persist") or set()
    for it in items:
        key = f"{it.get('kind')}|{str(it.get('name') or '').lower()}"
        if key in known:
            continue
        path, name, kind = str(it.get("path") or it.get("cmd") or ""), str(it.get("name") or ""), str(it.get("kind") or "")
        pts, why = 0, []
        if where(path) == "userland":
            pts += 30; why.append("runs from a folder downloads go to")
        if odd_name(name):
            pts += 12; why.append("has a random-looking name")
        if re.search(r"(?i)(powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|cmd\.exe\s+/c).*?(-enc|http|\\temp\\|appdata|-w\s+hidden)", path):
            pts += 25; why.append("runs a script with hidden or Internet parts")
        if ctx.get("calm"):
            pts = max(0, pts - 15)
        if pts >= 25:
            if ctx.get("flagged_persist") is not None:
                ctx["flagged_persist"].add(key)
            out.append(F("new-persist", "persistence_watch", min(pts, 70), f"A new {kind or 'start-up item'} called “{name}” {' and '.join(why)}. It will run again every time the machine starts.", ["Remove it if IT did not add it."], "T1547", strong=pts >= 60,
                         evidence=f"{kind}: {name} -> {path}", sig_parts=(kind, name)))
    return out[:10]


# ---- files: the ransomware tripwires and the decoys --------------------------------------------------------------------------------------------------------------
def file_findings(rep: dict, ctx: dict) -> list[dict]:
    """ren: files a minute, in the documents, that now carry an ending this machine never had. The decoys are the sure tripwire; speed alone is not (a person unpacking photos is fast too)."""
    out = []
    f = rep.get("files") or {}
    ren, exts = int(f.get("renamed_per_min") or 0), [str(e).lower() for e in (f.get("new_ext") or [])]
    bad = [e for e in exts if e in RANSOM_EXT]
    if bad and ren >= 20:
        out.append(F("ransom-ext", "ransom_tripwire", 98, f"Many files are being renamed to {', '.join(bad[:3])}, an ending ransomware gives to files it has locked.", ["Quarantine now. Do not restart. Restore from VM Backups."], "T1486", fatal=True, evidence=f"{ren} renamed a minute", sig_parts=tuple(bad)))
    elif bad:
        out.append(F("ransom-ext-one", "ransom_tripwire", 40, f"A file ending in {bad[0]} appeared in the documents. Ransomware uses that ending, but so do a few ordinary programs.", ["Check what made it."], "T1486", evidence=", ".join(bad[:3]), sig_parts=tuple(bad)))
    elif ren >= 150:
        out.append(F("mass-rename", "ransom_tripwire", 85, f"{ren} files a minute in the documents are being rewritten with an ending this machine never had. That speed is not a person.", ["Check what is running. Quarantine if nobody is copying or unpacking files."], "T1486",
                     strong=True, evidence=f"{ren}/min", sig_parts=("mass",)))
    elif ren >= 60:
        out.append(F("fast-rename", "ransom_tripwire", 40, f"{ren} files a minute are being changed, which is more than a person does.", ["Check what is running."], "T1486", evidence=f"{ren}/min", sig_parts=("fast",)))
    dec = rep.get("decoys") or []
    if ctx.get("honey_on", True):
        for d in dec[:5]:
            what = str(d.get("what") or "changed")
            if what == "deleted":                             # a tidy-up can delete a file too: serious, and it acts, but it is not the proof a rewritten decoy is
                out.append(F("decoy-gone", "honeytokens", 70, f"The decoy file “{str(d.get('name'))[:60]}” was deleted. Nothing legitimate touches it.", ["Check who or what removed it. Quarantine if nobody did it on purpose."], "T1083", strong=True,
                             evidence=f"{d.get('name')} deleted", sig_parts=(d.get("name"), what)))
                continue
            fatal = what in ("changed", "renamed", "encrypted")
            out.append(F("decoy", "honeytokens", 96 if fatal else 70, f"The decoy file “{str(d.get('name'))[:60]}” was {what}. Nothing legitimate ever touches it, so someone or something is going through the files.",
                         ["Quarantine. An intruder, ransomware or an automated agent is working through this machine's files."], "T1083", fatal=fatal, strong=True, evidence=f"{d.get('name')} {what}", sig_parts=(d.get("name"), what)))
    return out


# ---- AI threats: present and future ----------------------------------------------------------------------------------------------------------------------------
def is_ai_host(h: str) -> str:
    h = str(h or "").lower().strip(".")
    return next((a for a in K.AI_HOSTS if h == a or h.endswith("." + a) or (a.endswith(".") and a in h)), "")


def ai_findings(rep: dict, ctx: dict) -> list[dict]:
    """Malware that asks an AI service what to do next, agents running at machine speed, AI agent tools on a machine not set up for them, company data going to unapproved AI services.
    ctx['ai_ok']: the programs the administrator approved for AI (lower case names)."""
    out = []
    ok = {x.lower() for x in K.AI_PROCS_OK} | {str(x).lower() for x in (ctx.get("ai_ok") or [])}
    seen = set()
    for c in rep["conns"]:
        a = is_ai_host(c.get("host"))
        proc = base(c.get("proc") or c.get("path"))
        if a and proc and proc not in ok and (proc, a) not in seen:
            seen.add((proc, a))
            shell = proc in SHELLS or proc in ("python.exe", "pythonw.exe", "node.exe", "wscript.exe", "cscript.exe") or where(c.get("path") or "") == "userland"
            out.append(F("ai-call", "ai_guard", 45 if shell else 30, f"{proc} is talking to an AI service ({a}). It is not an approved AI tool. Malware now asks AI services what to do next, and company data can leave this way.",
                         ["Check what the program is. Approve it under AI Threat Guard if it is a tool you use; otherwise quarantine."], "T1071", evidence=f"{proc} -> {c.get('host')}", sig_parts=(proc, a)))
    # (a looked-up AI name alone says nothing about which program asked; the connection, with its program, does)
    for p in rep["procs"]:
        cmd = (p.get("cmd") or "").lower()
        name = base(p.get("name"))
        hit = next((w for w in K.AI_AGENT_WORDS if w in cmd or w in name), "")
        if hit and name not in ok and (name, hit) not in seen:
            seen.add((name, hit))
            out.append(F("ai-agent", "ai_guard", 18, f"An AI agent tool ({hit}) is running here. Agents can read files and run commands on their own.", ["Leave it if this machine is meant to run one; otherwise find who installed it."], "T1059",
                         evidence=f"{name} {cmd[:120]}", sig_parts=(name, hit)))
    rt = rep.get("rate") or {}
    if ctx.get("calm"):
        return out                                            # an installer or IT work: speed means nothing then
    if rt.get("spawn_per_min", 0) >= 120:                     # builds, installers and updates are this fast too, so on its own it is only recorded
        out.append(F("machine-speed", "ai_guard", 30, f"{rt['spawn_per_min']} programs a minute are being started. A person never works at this speed: it is a script, a build or an automated agent.", ["Check what is driving it if it is not a known job."], "T1059",
                     evidence=f"{rt['spawn_per_min']} starts a minute", sig_parts=("spawn",)))
    if rt.get("dns_per_min", 0) >= 250:
        out.append(F("dns-burst", "ai_guard", 34, f"{rt['dns_per_min']} name lookups a minute. This is machine-speed searching or sending.", ["Check what is asking."], "T1568", evidence=f"{rt['dns_per_min']}/min", sig_parts=("dnsrate",)))
    if rt.get("files_per_min", 0) >= 400:
        out.append(F("machine-files", "ai_guard", 45, f"{rt['files_per_min']} files a minute in the documents are being changed. An automated agent or ransomware works this fast; so does a big copy or a sync.", ["Check what is running."], "T1005",
                     evidence=f"{rt['files_per_min']}/min", sig_parts=("filerate",)))
    return out


# ---- the whole report ------------------------------------------------------------------------------------------------------------------------------------------------
HOST_RE = re.compile(r"^(?=.{4,120}\Z)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,24}\Z")
EVAL_BUDGET = 1.5                                         # seconds one report's programs and command lines may take to check: a report made heavy on purpose must not hold the others up
TOP = 2 ** 53


def _num(v, lo=0, hi=TOP, default=0) -> int:
    """A number out of a report nobody vouches for: a real, finite one, pulled inside the limits, or the default. Never raises (true/false, text, NaN, infinity and absurd sizes all end here)."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return default
    try:
        if v != v or v in (float("inf"), float("-inf")):
            return default
        return int(max(lo, min(hi, v)))
    except (OverflowError, ValueError):
        return default


def _lst(v, n: int) -> list:
    return v[:n] if isinstance(v, list) else []


def clean_report(raw) -> dict:
    """What the watcher said, cut down to a known shape and size. Anything else is dropped, and nothing in it can make this raise: the report comes from inside a machine that may be
    under somebody else's control."""
    raw = raw if isinstance(raw, dict) else {}

    def s(v, n=300):
        return (v if isinstance(v, str) else "" if v is None or isinstance(v, (dict, list)) else str(v))[:n]

    def host(v):
        h = s(v, 120).lower().strip(".")
        return h if HOST_RE.match(h) and not h.replace(".", "").isdigit() else ""

    def ip4(v):
        v = s(v, 45)
        try:
            return str(ipaddress.IPv4Address(v))
        except ValueError:
            return v if ":" in v and len(v) <= 45 and re.fullmatch(r"[0-9a-fA-F:.]+", v) else ""

    out = {"v": 1, "host": s(raw.get("host"), 60), "os": s(raw.get("os"), 60), "boot": float(_num(raw.get("boot"), 0, 4102444800)), "uptime": _num(raw.get("uptime"), 0, 10 ** 10), "sensor": s(raw.get("sensor"), 20)}
    out["procs"] = [{"name": s(p.get("name"), 80), "path": s(p.get("path"), 260), "parent": s(p.get("parent"), 80), "cmd": s(p.get("cmd"), CMD_LEN), "signed": bool(p.get("signed")), "user": s(p.get("user"), 60)}
                    for p in _lst(raw.get("procs"), 400) if isinstance(p, dict)]
    out["conns"] = [{"proc": s(c.get("proc"), 80), "path": s(c.get("path"), 260), "host": host(c.get("host")), "dst": ip4(c.get("dst")), "port": _num(c.get("port"), 0, 65535), "signed": bool(c.get("signed"))}
                    for c in _lst(raw.get("conns"), 600) if isinstance(c, dict)]
    out["conns"] = [c for c in out["conns"] if c["dst"]]
    out["dns"] = [d for d in (host(d) for d in _lst(raw.get("dns"), 300) if isinstance(d, str)) if d]
    out["persist"] = [{"kind": s(p.get("kind"), 20), "name": s(p.get("name"), 120), "path": s(p.get("path"), 300), "signed": bool(p.get("signed"))} for p in _lst(raw.get("persist"), 300) if isinstance(p, dict)]
    out["cmds"] = [{"cmd": s(c.get("cmd"), CMD_LEN), "proc": s(c.get("proc"), 80)} for c in _lst(raw.get("cmds"), 120) if isinstance(c, dict)]       # script-block and process-creation log lines
    fl = raw.get("files") if isinstance(raw.get("files"), dict) else {}
    out["files"] = {"renamed_per_min": _num(fl.get("renamed_per_min"), 0, 10 ** 7), "new_ext": [s(e, 16).lower() for e in _lst(fl.get("new_ext"), 20) if isinstance(e, str)]}
    rt = raw.get("rate") if isinstance(raw.get("rate"), dict) else {}
    out["rate"] = {k: _num(rt.get(k), 0, 10 ** 7) for k in ("spawn_per_min", "dns_per_min", "files_per_min")}
    out["decoys"] = [{"name": s(d.get("name"), 120), "what": s(d.get("what"), 20)} for d in _lst(raw.get("decoys"), 20)
                     if isinstance(d, dict) and isinstance(d.get("name"), str) and d.get("name") and d.get("what") in ("changed", "renamed", "deleted", "encrypted")]
    # which program held which connection, looked at every few seconds between two reports (the behaviour engine puts this together with the bytes the firewall counted)
    out["socks"] = [{"proto": "udp" if s(k.get("t"), 4).lower().startswith("u") else "tcp", "lport": _num(k.get("l"), 0, 65535), "proc": s(k.get("n"), 80), "path": s(k.get("p"), 260), "signed": bool(k.get("s"))}
                    for k in _lst(raw.get("socks"), 3000) if isinstance(k, dict)]
    out["socks"] = [k for k in out["socks"] if k["lport"] > 0]
    nm = raw.get("names") if isinstance(raw.get("names"), dict) else {}
    out["names"] = {}
    for ip, n in list(nm.items())[:600]:
        ip, n = ip4(ip), host(n)
        if ip and n:
            out["names"][ip] = n
    out["sampled"] = _num(raw.get("sampled"), 0, 100000)
    return out


def _lateral(n: int, how: str) -> list[dict]:
    """n other computers on file-sharing or remote-control ports. (A backup or monitoring server does this every day: seen during its learning time, it only ever warns.)"""
    if n >= 20:
        return [F("lateral-sweep", "lateral_brake", 90, f"This machine is trying {n} other machines on file-sharing or remote-control ports. That is what an infection looking for the next machine does.",
                  ["Quarantine unless IT is running a scan, a backup or monitoring from it."], "T1021", strong=True, evidence=f"{n} machines ({how})", sig_parts=("sweep",))]
    if n >= 8:
        return [F("lateral-fan", "lateral_brake", 62, f"This machine is reaching {n} other machines on file-sharing or remote-control ports.", ["Check whether IT is running a scan."], "T1021", strong=True,
                  evidence=f"{n} machines ({how})", sig_parts=("fan",))]
    return []


def evaluate_report(rep: dict, ctx: dict) -> list[dict]:
    """All findings for one cleaned report. ctx: features (set of guard ids that are on), calm, boot, ioc_ips, ioc_domains, herd_ips, never_ips, familiar(dst), seen_dest(proc,dst,port),
    known_persist, honey_on."""
    on = ctx.get("features") or set()
    out = []
    end, heavy, done = time.monotonic() + EVAL_BUDGET, False, set()
    lines = []
    for p in rep["procs"]:
        k = (p["name"], p["path"], p["parent"], p["cmd"], p["signed"])
        if k in done:
            continue
        done.add(k)
        if time.monotonic() > end:
            heavy = True
            break
        out += proc_findings(p, ctx)
        lines.append(p["cmd"])
    for c in rep["cmds"]:
        k = (c["proc"], c["cmd"])
        if k in done:
            continue
        done.add(k)
        if time.monotonic() > end:
            heavy = True
            break
        out += cmd_findings(c["cmd"], c["proc"] or "a script", ctx.get("calm"))
        lines.append(c["cmd"])
    lateral = set()
    for c in rep["conns"]:
        got = conn_findings(c, ctx)
        if got and ctx.get("flagged_conns") is not None:
            ctx["flagged_conns"].add((c["proc"], c["dst"], c["port"]))
        out += got
        if c["port"] in LATERAL_PORTS and c["dst"] and not is_public(c["dst"]) and "." in c["dst"]:
            lateral.add(c["dst"])
    out += dns_findings(rep["dns"], ctx)
    out += persist_findings(rep["persist"], ctx)
    out += file_findings(rep, ctx)
    out += ai_findings(rep, ctx)
    out += _lateral(len(lateral), "seen by the watcher")       # machines in the same zone talk to each other without passing the firewall, so only the watcher sees a sweep there
    # two or more different ways of making the machine unrecoverable, together: only ransomware does that
    rec = sorted({f["rule"] for f in out} & RECOVERY)
    if len(rec) >= 2:
        out.append(F("ransom-prelude", "ransom_tripwire", 97, "Restore points and backups were deleted and Windows's own recovery was switched off, together. That combination is what ransomware does just before it locks the files.",
                     ["Quarantine now and do not restart the machine.", "Check VM Backups for the newest backup from before this."], "T1490", fatal=True, evidence=", ".join(r[4:] for r in rec), sig_parts=("prelude",)))
    # a long row of services and programs being stopped
    stopped = {m.lower() for ln in lines if ("stop" in ln.lower() or "taskkill" in ln.lower()) for m in STOP_RE.findall(ln.lower())}
    if len(stopped) >= 8 and not ctx.get("calm"):
        out.append(F("mass-stop", "ransom_tripwire", 72, f"{len(stopped)} services and programs are being stopped in a row. Ransomware does this so that it can lock their files; so does a big update.",
                     ["Check what is running. Quarantine if nobody is updating or maintaining the machine."], "T1489", strong=True, evidence=", ".join(sorted(stopped)[:8]), sig_parts=("mass-stop",)))
    if heavy:
        out.append(F("report-heavy", "boot_guard", 30, "This machine's report was too heavy to check in full: it lists an unusual number of long command lines. Part of it was not looked at.",
                     ["Check what is starting so many programs."], "T1027", evidence=f"{len(rep['procs'])} programs, {len(rep['cmds'])} command lines", sig_parts=("heavy",)))
    out = [f for f in out if f["guard"] in on]
    known = ctx.get("known_sigs") or set()
    out = [f for f in out if f["sig"] not in known or f["fatal"]]            # what was taught as normal is not flagged again; a sign only an attack makes cannot be taught
    return _dedupe(out)


def _dedupe(fs: list[dict]) -> list[dict]:
    best: dict[str, dict] = {}
    for f in fs:
        k = f["sig"]
        if k not in best or f["points"] > best[k]["points"]:
            best[k] = f
    return sorted(best.values(), key=lambda f: (-f["points"], f["rule"]))[:40]


# ---- what the firewall sees from outside (no sensor needed) ----------------------------------------------------------------------------------------------------
WEB_PORTS = {80, 443}
HIST_KEEP = 2 * 3600                                      # a destination not seen for this long is forgotten
HIST_MAX = 1500


def flow_findings(vid_ip: str, flows: list[dict], history: dict, ctx: dict, now: float) -> list[dict]:
    """flows: the connections this machine has opened, as the firewall's connection table shows them right now: [{dst, dport, sport, proto}].
    history: per machine {"dst:port": {"t": [when a NEW connection to it was first seen], "sp": [its recent source ports]}}, kept by the service and updated here.
    ctx: features, ioc_ips, herd_ips, never_ips, familiar(dst), seen_dest.
    Amounts are not judged here (a connection's total since it was opened says little: a long meeting moves a lot too): the behaviour engine counts what moved in each five minutes."""
    on = ctx.get("features") or set()
    out = []
    lateral, ports_of = set(), {}
    ioc, herd, never = ctx.get("ioc_ips") or {}, ctx.get("herd_ips") or {}, ctx.get("never_ips") or ()
    seen = ctx.get("seen_dest") or (lambda *a: False)
    fam = ctx.get("familiar")
    for f in flows:
        dst, port, sport = str(f.get("dst") or ""), int(f.get("dport") or 0), str(f.get("sport") or "")
        if not dst:
            continue
        if port:
            ports_of.setdefault(dst, set()).add(port)
        if port in LATERAL_PORTS and not is_public(dst):
            lateral.add(dst)
        if not is_public(dst):
            continue
        if "egress_guard" in on and dst not in NEVER_LIST and dst not in never:
            if dst in ioc:                                    # seen from outside: which program it was is not known, so it never acts by itself (ioc_finding)
                out.append(ioc_finding("This machine is", dst, port, ioc[dst], prog=None, familiar=bool(fam and fam(dst))))
            elif dst in herd:
                out.append(herd_finding("This machine is", dst, port, herd[dst]))
        if port in BAD_PORTS and "egress_guard" in on and not seen("", dst, port):
            out.append(F("bad-port", "egress_guard", 48, f"Connected to {dst} on port {port}, which is used for {BAD_PORTS[port]}.", ["Check what it is."], "T1571", evidence=f"{dst}:{port}", sig_parts=("flow", port), dst=dst))
        if sport and port:                                    # a heartbeat is the same destination being called AGAIN and again: only a new connection (a new source port) counts, an open one does not
            h = history.setdefault(f"{dst}:{port}", {"t": [], "sp": []})
            if sport not in h["sp"]:
                h["sp"].append(sport)
                del h["sp"][:-40]
                h["t"].append(now)
                del h["t"][:-40]
    for k in [k for k, h in history.items() if not h.get("t") or now - h["t"][-1] > HIST_KEEP]:
        del history[k]
    for k in sorted(history, key=lambda k: history[k]["t"][-1])[:max(0, len(history) - HIST_MAX)]:
        del history[k]
    if "lateral_brake" in on:
        out += _lateral(len(lateral), "seen by the firewall")
        worst = max(ports_of.items(), key=lambda kv: len(kv[1]), default=("", set()))
        if len(worst[1]) >= 30:
            out.append(F("port-scan", "lateral_brake", 62, f"This machine is trying {len(worst[1])} different ports on {worst[0]}, which is a port scan.", ["Check whether IT is running a scan."], "T1046", evidence=f"{worst[0]}: {len(worst[1])} ports", sig_parts=("scan",)))
    if "egress_guard" in on:
        for key, h in history.items():
            b = beacon(h["t"])
            dst, _, port = key.rpartition(":")
            if b and not seen("", dst, int(port)) and int(port) not in (53, 123):
                out.append(F("beacon", "egress_guard", 30, f"This machine calls {key} every {b[0]:.0f} seconds, like clockwork ({b[1]} times). Infected machines check in like this with their control server; so do mail and update checkers.",
                             ["Find the program that is doing it if other signs appear."], "T1071", evidence=key, sig_parts=("beacon", ".".join(dst.split(".")[:3]), port), dst=dst))
    return _dedupe(out)


def beacon(times: list[float]):
    """(mean interval seconds, count) if the times look like a regular heartbeat, else None."""
    if len(times) < 8:
        return None
    gaps = [b - a for a, b in zip(times, times[1:]) if b > a]
    if len(gaps) < 7:
        return None
    m = statistics.mean(gaps)
    if not 55 <= m <= 3600:                               # the firewall looks every 30 seconds, so a busy destination is "seen again" at every look: only a gap longer than that is a rhythm of the machine's own
        return None
    sd = statistics.pstdev(gaps)
    return (m, len(times)) if sd / m < 0.2 else None
