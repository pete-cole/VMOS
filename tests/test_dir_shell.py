"""Directory Services: the Terminal tab. The translator (vmos/dirshell.py), the manager's part (vmos/dirshellsvc.py) in a preview and against a stand-in for the directory
server, and the guest helper's allow-list (a copy that must match). The guest helper's own shell.run was not run against a real Samba domain: none is available here."""
import ast
import time
from pathlib import Path

import pytest

from conftest import ADM
from test_dir_advanced import _ready_preview, preview  # noqa: F401  (fixtures)
from test_directory import core, made, rig  # noqa: F401
from vmos import dirshell as T
from vmos.dirchan import ChanError
from vmos.dirmodel import DirError

pytestmark = pytest.mark.filterwarnings("ignore")
AGENT = Path(__file__).resolve().parent.parent / "tools/directory/overlay/usr/local/lib/vmos-dir/agent.py"


def sh(mode, line):
    return T.translate(mode, line)


def test_bash_runs_samba_tool_and_refuses_shell_tricks():
    r = sh("bash", "samba-tool user list")
    assert r["steps"] == [["samba-tool", "user", "list"]] and r["read_only"] is True
    assert sh("bash", "sudo samba-tool group listmembers \"Domain Admins\"")["steps"] == [["samba-tool", "group", "listmembers", "Domain Admins"]]
    for bad in ("samba-tool user list | grep a", "samba-tool user list; id", "samba-tool user list && id", "samba-tool user list > /tmp/x", "echo $(id)", "samba-tool user list `id`"):
        with pytest.raises(T.ShellError):
            sh("bash", bad)
    for bad in ("rm -rf /", "bash", "cat /etc/shadow", "samba-tool domain demote", "samba-tool domain provision", "samba-tool domain join x DC", "samba-tool domain backup restore",
                "samba-tool user list -U administrator", "samba-tool domain trust create x", "wbinfo --set-auth-user=a%b", "dig @8.8.8.8 example.com"):
        with pytest.raises(T.ShellError):
            sh("bash", bad)


def test_a_quoted_semicolon_is_just_text():
    assert sh("bash", "samba-tool group add 'a;b'")["steps"] == [["samba-tool", "group", "add", "a;b"]]


def test_read_only_is_worked_out_from_the_command():
    ro = ["samba-tool user list", "samba-tool domain info 127.0.0.1", "samba-tool domain level show", "samba-tool domain passwordsettings show", "samba-tool dbcheck --cross-ncs",
          "samba-tool ntacl sysvolcheck", "samba-tool drs showrepl", "samba-tool dns zonelist 127.0.0.1", "samba-tool domain trust list", "samba-tool fsmo show", "samba-tool time 127.0.0.1"]
    rw = ["samba-tool user create a b", "samba-tool dbcheck --fix --yes", "samba-tool domain tombstones expunge", "samba-tool ntacl sysvolreset", "samba-tool user delete a",
          "samba-tool dns add 127.0.0.1 z n A 1.1.1.1", "samba-tool domain passwordsettings set --min-pwd-length=14"]
    for c in ro:
        assert sh("bash", c)["read_only"] is True, c
    for c in rw:
        assert sh("bash", c)["read_only"] is False, c


def test_powershell_is_translated_to_samba_tool():
    cases = {
        "Get-ADUser -Filter *": [["samba-tool", "user", "list"]],
        "Get-ADUser -Identity jsmith": [["samba-tool", "user", "show", "jsmith"]],
        "Get-ADUser jsmith | Format-Table Name": [["samba-tool", "user", "show", "jsmith"]],
        "Get-ADGroupMember -Identity \"Domain Admins\"": [["samba-tool", "group", "listmembers", "Domain Admins"]],
        "Add-ADGroupMember -Identity Accounting -Members anna,'it.ben'": [["samba-tool", "group", "addmembers", "Accounting", "anna,it.ben"]],
        "Remove-ADUser -Identity jsmith -Confirm:$false": [["samba-tool", "user", "delete", "jsmith"]],
        "Disable-ADAccount -Identity jsmith": [["samba-tool", "user", "disable", "jsmith"]],
        "Get-ADComputer -Filter *": [["samba-tool", "computer", "list"]],
        "Get-ADDomain": [["samba-tool", "domain", "info", "127.0.0.1"]],
        "Get-ADDefaultDomainPasswordPolicy": [["samba-tool", "domain", "passwordsettings", "show"]],
        "Get-DnsServerZone": [["samba-tool", "dns", "zonelist", "127.0.0.1"]],
        "Get-DnsServerResourceRecord -ZoneName corp.local": [["samba-tool", "dns", "query", "127.0.0.1", "corp.local", "@", "ALL"]],
        "Add-DnsServerResourceRecordA -ZoneName corp.local -Name pc1 -IPv4Address 10.0.0.9": [["samba-tool", "dns", "add", "127.0.0.1", "corp.local", "pc1", "A", "10.0.0.9"]],
        "New-ADOrganizationalUnit -Name Sales": [["samba-tool", "ou", "create", "OU=Sales,@DOMAIN_DN@"]],
        "repadmin /showrepl": [["samba-tool", "drs", "showrepl"]],
    }
    for line, steps in cases.items():
        assert sh("powershell", line)["steps"] == steps, line


def test_new_aduser_needs_a_password_and_hides_it_when_shown():
    with pytest.raises(T.ShellError, match="password"):
        sh("powershell", "New-ADUser -Name jsmith")
    r = sh("powershell", "New-ADUser -Name \"John Smith\" -GivenName John -Surname Smith -AccountPassword (ConvertTo-SecureString \"Pa55w0rd!long\" -AsPlainText -Force)")
    assert r["steps"] == [["samba-tool", "user", "create", "john.smith", "Pa55w0rd!long", "--given-name", "John", "--surname", "Smith"]]
    assert "Pa55w0rd" not in " ".join(r["shown"]) and r["read_only"] is False
    r = sh("powershell", "Set-ADAccountPassword -Identity jsmith -Reset -NewPassword (ConvertTo-SecureString 'x y z' -AsPlainText -Force)")
    assert r["steps"] == [["samba-tool", "user", "setpassword", "jsmith", "--newpassword=x y z"]] and "x y z" not in r["shown"][0]


def test_powershell_says_plainly_what_it_cannot_do():
    for bad in ("Format-Disk", "Get-ADUser -Filter * | Remove-ADUser", "Get-Process", "Invoke-Expression 'x'", "New-ADGroup", "Add-ADGroupMember -Identity g"):
        with pytest.raises(T.ShellError):
            sh("powershell", bad)
    with pytest.raises(T.ShellError):
        sh("powershell", "samba-tool domain demote")          # an external program typed here is checked like in Bash
    assert sh("powershell", "samba-tool user list")["steps"] == [["samba-tool", "user", "list"]]


def test_dns_commands_say_they_need_the_domain_password():
    assert sh("bash", "samba-tool dns zonelist 127.0.0.1")["needs_dns_password"] is True
    assert sh("bash", "samba-tool user list")["needs_dns_password"] is False


def test_every_catalog_command_translates_in_both_windows_with_the_right_read_only_flag():
    ids = set()
    for c in T.CATALOG:
        assert c["id"] not in ids and len(c["about"]) > 30
        ids.add(c["id"])
        for m in ("bash", "powershell"):
            assert sh(m, c[m])["read_only"] is (not c["changes"]), (c["id"], m)


def test_the_guest_helper_has_the_same_allow_list():
    tree = ast.parse(AGENT.read_text())
    got = {}
    for n in tree.body:
        if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") in ("SHELL_SAMBA", "SHELL_HELPERS"):
            got[n.targets[0].id] = ast.literal_eval(n.value)
    assert got["SHELL_SAMBA"] == T.SAMBA_ALLOWED and got["SHELL_HELPERS"] == T.HELPERS


def test_the_guest_helper_refuses_what_the_host_would():
    src = AGENT.read_text()
    ns = {}
    start = src.index("SHELL_SAMBA = ")
    end = src.index("def cmd_shell_run")
    exec(src[start:end], ns)
    ok = ns["shell_allowed"]
    assert ok(["samba-tool", "user", "list"]) and not ok(["samba-tool", "domain", "demote"]) and not ok(["bash", "-c", "id"]) and not ok(["samba-tool", "user", "list", "-U", "x"])
    assert not ok(["samba-tool", "domain", "trust", "create", "x"]) and ok(["samba-tool", "domain", "trust", "list"]) and not ok([]) and not ok("samba-tool user list")


# ---- the manager ----------------------------------------------------------------------------------------------------------------------
def test_the_preview_answers_with_made_up_text_and_asks_for_the_admin_password_to_change_things(preview):
    core, d = _ready_preview(preview)
    cat = d.shell_catalog()
    assert cat["demo"] is True and cat["catalog"] and cat["help"]["bash"] and cat["needs_update"] is False
    r = d.shell_run("powershell", "Get-ADUser -Filter *")
    assert r["demo"] is True and r["ok"] and "samba-tool user list" in r["shown"] and "Administrator" in r["steps"][0]["output"]
    r = d.shell_run("bash", "samba-tool user delete anna")
    assert r["need"] == "admin" and "steps" not in r
    r = d.shell_run("bash", "samba-tool user delete anna", admin_password=ADM)
    assert r["ok"] and r["demo"]
    with pytest.raises(DirError, match="pipes"):
        d.shell_run("bash", "samba-tool user list | wc -l")
    with pytest.raises(Exception):
        d.shell_run("bash", "samba-tool user delete anna", admin_password="nope")


def test_the_real_path_sends_argument_lists_and_stops_at_the_first_error(rig):
    made(rig)
    seen = []
    orig = rig.g.handle

    def handle(cmd, args, on_event):
        if cmd == "shell.run":
            seen.append(args)
            if "fail" in args["argv"]:
                return {"exit": 1, "output": "ERROR: nope"}
            return {"exit": 0, "output": "Administrator\nanna"}
        if cmd == "hello":
            return {**orig(cmd, args, on_event), "agent": 5}
        return orig(cmd, args, on_event)
    rig.g.handle = handle
    rig.d.guest["hello"] = rig.d.call("hello")
    d = rig.d
    r = d.shell_run("bash", "samba-tool user list")
    assert r["ok"] and r["steps"][0]["output"].startswith("Administrator") and seen[-1] == {"argv": ["samba-tool", "user", "list"]}
    assert d.shell_run("bash", "samba-tool dns zonelist 127.0.0.1")["need"] == "domain"
    r = d.shell_run("bash", "samba-tool dns zonelist 127.0.0.1", domain_password="s3cret")
    assert seen[-1]["password"] == "s3cret" and seen[-1]["argv"][:3] == ["samba-tool", "dns", "zonelist"]
    r = d.shell_run("bash", "samba-tool user create fail pw", admin_password=ADM)
    assert r["ok"] is False and r["steps"][-1]["exit"] == 1


def test_an_old_directory_server_is_told_to_update(rig):
    made(rig)
    orig = rig.g.handle

    def handle(cmd, args, on_event):
        if cmd == "shell.run":
            raise ChanError("Unknown request", "failed")
        if cmd == "hello":
            return {**orig(cmd, args, on_event), "agent": 4}
        return orig(cmd, args, on_event)
    rig.g.handle = handle
    rig.d.guest["hello"] = rig.d.call("hello")
    assert rig.d.shell_catalog()["needs_update"] is True
    with pytest.raises(DirError, match="newer system disc"):
        rig.d.shell_run("bash", "samba-tool user list")
