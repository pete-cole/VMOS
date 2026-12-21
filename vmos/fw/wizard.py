"""Guided set-ups: the "Start here" wizard of Share & network.

A person picks what they are trying to do ("an app needs a database", "keep a machine off the Internet", "computers outside VMOS need to reach Active Directory"...), answers a few
plain questions, sees in words exactly what will change and what will be checked, and presses one button. Each scenario here is data (its steps and questions, shown by the page)
plus a builder: a function that turns the answers into the same zones, rules, port forwards and VPN settings the other tabs edit. Nothing here is a second firewall.

  * Everything one set-up makes carries its id ("wz<6 hex>-..."), so it can be listed, switched off, changed (the wizard is simply run again with the old answers) and removed.
  * A preview (plan) and the real change run the very same builder on the same policy, so what the person read is what happens. The real change is ONE firewall change, so it either
    all works or nothing is touched, and it is one line in the history that can be gone back to.
  * After the change the plan's checks are run through the firewall's own "test a connection", so the person sees ticks instead of having to believe it.
"""
from __future__ import annotations

import copy
import ipaddress
import re
import secrets
import time

from ..crypto import PolicyError
from . import compile as C, model as M

PREFIX = "wz"
SID_RE = M.SETUP_ID_RE
SINGLE = {"ad-outside"}
WZ_RULE = re.compile(r"^wz[0-9a-f]{6}-([drf])\d+\Z")          # d: a block the person asked for (first), r: an allow, f: the "and nothing else" fences (last)
MAX_SETUPS = 100
GROUPS = [["machines", "Give a machine or app access", "Say what a machine may reach, and nothing more."],
          ["people", "Let people or other computers in", "Publish a service, connect people from outside, join another office."],
          ["safe", "Keep things safe", "Keep groups apart, cut a machine off, block, filter and test."],
          ["ad", "Active Directory", "Computers outside Yado One that need to sign in to your directory."],
          ["other", "Something else", "A rule of your own, built step by step."],
          ["adjust", "Change something that already exists", "Add a device to the VPN, change its settings, move a machine, or change a set-up you made here."]]
WINDOWS = {"weekend": ("Weekends 02:00 to 05:00", [{"days": [5, 6], "start": "02:00", "end": "05:00"}]),
           "daily": ("Every day 03:00 to 04:00", [{"days": [0, 1, 2, 3, 4, 5, 6], "start": "03:00", "end": "04:00"}]),
           "work": ("Work hours (Monday to Friday 08:00 to 18:00)", [{"days": [0, 1, 2, 3, 4], "start": "08:00", "end": "18:00"}]),
           "weekends": ("Weekends (all day)", [{"days": [5, 6], "start": "00:00", "end": "23:59"}])}


# ---- how the questions are described to the page ------------------------------------------------------------------------------------------------------
def f(key, kind, label, help="", **kw):
    d = {"key": key, "kind": kind, "label": label, "help": help}
    d.update(kw)
    return d


def step(sid, title, text, *fields, short=""):
    out = {"id": sid, "title": title, "text": text, "fields": list(fields)}
    if short:
        out["short"] = short                                      # what the row of steps at the top says
    return out


def opt(value, label, desc=""):
    return [value, label, desc]


def s_name(default, text="Give it a name you will recognise later, for example the name of the app or the project."):
    return step("name", "Start here: give it a name", text,
                f("name", "text", "Name", "This is only for you. It shows in “My set-ups”, where you can change or remove everything this set-up makes.", default=default, max=40, required=True), short="Name")


def s_machine(key="machine", label="Which machine?", title="Which machine is it for?", text="Pick the machine this is about.", short="Machine"):
    return step(key, title, text, f(key, "machine", label, "Machines are the virtual computers Yado One runs. The list shows each one with its zone (the separate network it lives in)."), short=short)


def s_zone_mode(text="A machine shares its zone with the others in it, and they can talk to each other freely. A zone of its own keeps it apart from them."):
    return step("zonemode", "Where should it live?", text,
                f("zone_mode", "choice", "Where should it live?", "Moving a machine to a new zone changes its network address. Yado One does it for you when the machine is switched off or frozen.", default="keep",
                  options=[opt("keep", "Leave it where it is", "Only add the rules."), opt("own", "Put it in a zone of its own (recommended)", "Nothing else in Yado One can reach it unless a rule allows it.")]), short="Zone")


def _svc_field(key="service", label="What does it use?", only=None, default="all", help="The kind of traffic. “Everything” means every port and protocol."):
    return f(key, "service", label, help, only=only, default=default)


SCENARIOS = [
    # ---------------------------------------------------------------------------------------------------------------- give a machine or app access
    {"id": "web", "group": "machines", "icon": "globe", "title": "An app or machine needs the web",
     "blurb": "It must download things, call web services or check for updates. You choose web pages only, or any Internet service.",
     "steps": [s_name("App web access"), s_machine(),
               step("level", "What may it reach?", "Most apps only need web pages and web services. Choose “web only” unless you know it needs more.",
                    f("level", "choice", "What may it reach on the Internet?", "“Web only” means ports 80 and 443. Everything else on the Internet stays blocked for this machine.", default="web",
                      options=[opt("web", "Web pages and web services only (recommended)", "HTTP and HTTPS."), opt("all", "Any Internet service", "Mail, SSH, games, anything.")]),
                    f("restrict", "bool", "Block everything else it could reach (other zones and my local network)", "Recommended. Without this, other rules of yours may still let it reach other machines.", default=True)),
               s_zone_mode()]},
    {"id": "db", "group": "machines", "icon": "drive", "title": "An app needs a database",
     "blurb": "One machine (the app) must reach another (the database) on the database's port, and nothing else may.",
     "steps": [s_name("App and database"),
               s_machine("app", "The app's machine", "Which machine runs the app?", "This is the machine that will connect to the database.", short="App"),
               s_machine("db", "The database machine", "Which machine runs the database?", "This is the machine that holds the database.", short="Database"),
               step("dbtype", "Which database?", "Yado One opens only the one port it listens on.",
                    _svc_field("dbtype", "Database", only=["mysql", "postgres", "mssql"], default="mysql", help="MySQL and MariaDB use port 3306, PostgreSQL 5432, SQL Server 1433. Choose “A port number I choose” for anything else."),
                    f("private", "choice", "Keep the database private?", "Machines in the same zone can reach each other whatever the rules say. A zone of its own makes the rule below the only way in.", default="own",
                      options=[opt("own", "Put the database in a zone of its own (recommended)", "Yado One moves it there when it is asleep."), opt("keep", "Leave it where it is", "Only if the app and the database are in different zones already.")]),
                    f("web", "choice", "Should the app also reach the Internet?", "Many apps fetch updates or call web services.", default="none",
                      options=[opt("none", "No", "It can only reach the database."), opt("web", "Web pages and web services only", ""), opt("all", "Any Internet service", "")]), short="Database type")]},
    {"id": "one-host", "group": "machines", "icon": "arrow", "title": "A machine may talk to one other host only",
     "blurb": "Lock a machine down so that it can reach exactly one other machine, computer or server, and nothing else.",
     "steps": [s_name("Talks to one host"), s_machine(),
               step("target", "Which host may it reach?", "It will be able to reach this one and nothing else.",
                    f("target_kind", "choice", "Where is that host?", "", default="machine",
                      options=[opt("machine", "Another Yado One machine", ""), opt("lan", "A computer or server on my local network", "For example a file server or a printer."), opt("wan", "A server on the Internet", "")]),
                    f("target_machine", "machine", "Which machine?", "", when={"target_kind": ["machine"]}),
                    f("target", "address", "Its address", "An address like 192.168.1.20, a whole network like 192.168.1.0/24, or a web name like api.example.com.", when={"target_kind": ["lan", "wan"]}, placeholder="192.168.1.20"),
                    _svc_field("service", "Which service?")),
               s_zone_mode()]},
    {"id": "no-web", "group": "machines", "icon": "eyeoff", "title": "A machine must not use the Internet",
     "blurb": "Blocked web access: it can still work with other Yado One machines, but nothing reaches out to the Internet.",
     "steps": [s_name("No Internet"), s_machine(),
               step("level", "How strict?", "Choose how much to cut off.",
                    f("level", "choice", "What should be blocked?", "", default="wan",
                      options=[opt("wan", "The Internet only", "It can still reach my local network."), opt("all", "The Internet and my local network", "It can only work with Yado One machines.")]),
                    f("window", "choice", "Allow the Internet for updates at certain times?", "A short window lets it fetch updates while staying closed the rest of the time.", default="none",
                      options=[opt("none", "Never", ""), opt("weekend", WINDOWS["weekend"][0], "Web pages only, in that window."), opt("daily", WINDOWS["daily"][0], "Web pages only, in that window.")])),
               s_zone_mode()]},
    {"id": "files", "group": "machines", "icon": "folder", "title": "Share files or printers between machines",
     "blurb": "Let one machine or zone use Windows file sharing (SMB) on another machine.",
     "steps": [s_name("File sharing"),
               step("from", "Who will use it?", "Choose who may connect.",
                    f("from_kind", "choice", "Who may connect?", "", default="machine", options=[opt("machine", "One machine", ""), opt("zone", "Every machine in a zone", "")]),
                    f("from_machine", "machine", "Which machine?", "", when={"from_kind": ["machine"]}), f("from_zone", "zone", "Which zone?", "", when={"from_kind": ["zone"]})),
               s_machine("to_machine", "The machine that holds the files", "Which machine shares the files?", "This is the machine others will connect to."),
               step("extra", "Anything else?", "", f("ping", "bool", "Let them ping it too", "Handy for checking that it is there.", default=True))]},
    {"id": "remote", "group": "machines", "icon": "monitor", "title": "Let me manage a machine remotely",
     "blurb": "Remote Desktop, SSH, VNC or Windows remote management into a machine, from the VPN, my local network or another zone.",
     "steps": [s_name("Remote access"), s_machine(),
               step("how", "How will you connect?", "Pick the tool and where you will connect from.",
                    _svc_field("service", "Tool", only=["rdp", "ssh", "vnc", "winrm"], default="rdp", help="Remote Desktop is port 3389, SSH is 22, VNC 5900 and up, Windows remote management 5985 and 5986."),
                    f("from", "multi", "Connect from", "Choose every place you will connect from.", default=["vpn"],
                      options=[opt("vpn", "The Yado One VPN (people connected from outside)", "Safest. They need the VPN first."), opt("lan", "My local network", "Through a port on this server."),
                               opt("zone", "Another zone of machines", "")]),
                    f("from_zone", "zone", "Which zone?", "", when={"from": ["zone"]}),
                    f("lan_port", "number", "Port to use on this server", "On the local network you connect to this server's address and this port, and Yado One passes it on to the machine. Leave empty to use the tool's own port.",
                      when={"from": ["lan"]}, min=1, max=65535, optional=True),
                    f("only_from", "address", "Only from this computer or network (optional)", "Recommended for the local network: type the address of your own computer, like 192.168.1.50.", when={"from": ["lan"]}, optional=True))]},

    # ---------------------------------------------------------------------------------------------------------------- let people or computers in
    {"id": "publish", "group": "people", "icon": "upload", "title": "Publish a service to the Internet or my network",
     "blurb": "Let outside visitors reach a web site or service running on a Yado One machine.",
     "steps": [s_name("Published service"), s_machine("machine", "Which machine runs it?", "Which machine runs the service?"),
               step("what", "What should be reachable?", "Yado One passes connections that arrive at this server on to the machine.",
                    _svc_field("service", "Service", only=["http", "https", "web", "ssh", "rdp", "smtp", "ftp"], default="https", help="The kind of traffic to pass on."),
                    f("from", "choice", "Who may reach it?", "", default="wan", options=[opt("wan", "Anyone on the Internet", "Needs your router or cloud to pass the port to this server."), opt("lan", "Computers on my local network", ""), opt("any", "Both", "")]),
                    f("ext_port", "number", "Port people connect to (optional)", "Leave empty to use the service's own port.", min=1, max=65535, optional=True),
                    f("only_from", "address", "Only from this address or network (optional)", "Strongly recommended if you know who needs it.", optional=True))]},
    {"id": "vpn-people", "group": "people", "icon": "shield", "title": "Let people connect from outside (VPN)",
     "blurb": "Phones and laptops connect to Yado One with WireGuard. Turn it on, say what they may reach, and add the first device.",
     "steps": [s_name("Remote access VPN"),
               step("server", "Where do people connect?", "People connect to a name or address that works from outside: your public address, a dynamic DNS name, or your cloud hub's.",
                    f("endpoint", "text", "Public name or address", "For example vpn.example.com or 203.0.113.7. A cloud hub (Oracle Cloud) gives you one that never changes: see “Cloud hub” on the VPN tab.", required=True, placeholder="vpn.example.com"),
                    f("port", "number", "Port", "UDP port WireGuard listens on. 51820 is the usual one. Your router or cloud must pass it to this server.", default=51820, min=1, max=65535)),
               step("reach", "What may they reach?", "Choose the zones of machines people on the VPN may use, and whether all their traffic goes through Yado One.",
                    f("zones", "zones", "Zones they may reach", "People on the VPN reach only the zones ticked here.", default=[]),
                    f("route", "choice", "Their other traffic", "", default="split",
                      options=[opt("split", "Only traffic for Yado One goes through the VPN (recommended)", "Their normal Internet use is not slowed down."), opt("full", "Everything goes through Yado One", "Their Internet use leaves from here.")])),
               step("device", "Add the first device", "Yado One makes the device's file and QR code at the end. It is shown once.",
                    f("device", "text", "Device name", "For example Anna's phone.", default="My phone", max=40, required=True),
                    f("person", "person", "Whose is it?", "Optional. The device then follows that person: if they are switched off, so is the device.", optional=True))]},
    {"id": "site-vpn", "group": "people", "icon": "net", "title": "Connect another office or site",
     "blurb": "A tunnel between this Yado One and another network, so both can reach each other.",
     "steps": [s_name("Other site"),
               step("them", "The other site", "You need the details of the other end: its public address and port, its public key and the networks behind it.",
                    f("endpoint", "text", "Its public address and port", "Like office.example.com:51821.", required=True, placeholder="office.example.com:51821"),
                    f("pub", "text", "Its public key", "The long text its WireGuard shows (44 characters ending in =).", required=True),
                    f("nets", "text", "Networks behind it", "One or more, separated by commas, like 192.168.50.0/24. They must not overlap anything here.", required=True)),
               step("us", "What may they reach here?", "The tunnel is a zone of its own. Choose the zones the other site may reach.",
                    f("zones", "zones", "Zones the other site may reach", "", default=[]))]},

    # ---------------------------------------------------------------------------------------------------------------- keep things safe
    {"id": "isolate", "group": "safe", "icon": "lock", "title": "Create a protected zone",
     "blurb": "A separate network for machines that must be kept apart, for example guests, payments or a test lab.",
     "steps": [s_name("Protected zone"),
               step("inside", "Inside the zone", "How should machines in the zone treat each other?",
                    f("intra", "choice", "Machines inside the zone", "", default="allow",
                      options=[opt("allow", "May talk to each other", ""), opt("deny", "Are kept apart (strict)", "Each one is alone unless a rule says otherwise.")])),
               step("in", "Who may come in?", "Nothing can reach the zone unless you allow it here.",
                    f("who_in", "zones", "Zones that may reach it", "", default=[]), _svc_field("in_service", "What may they use?", default="all")),
               step("out", "What may it reach?", "",
                    f("out", "choice", "From inside the zone", "", default="none",
                      options=[opt("none", "Nothing outside (recommended)", ""), opt("web", "Web pages and web services only", ""), opt("all", "The whole Internet", "")]))]},
    {"id": "zones-talk", "group": "safe", "icon": "share", "title": "Let two groups of machines talk",
     "blurb": "Allow one zone to reach another, one way or both, for the services you choose.",
     "steps": [s_name("Two zones"),
               step("who", "Which zones?", "",
                    f("from_zone", "zone", "From", "The zone that starts the connections."), f("to_zone", "zone", "To", "The zone that receives them."),
                    f("to_machine", "machine", "Only this machine in it (optional)", "", optional=True)),
               step("what", "What may they use?", "", _svc_field("service", "Service"),
                    f("both", "bool", "Allow it both ways", "Also let the second zone start connections to the first.", default=False))]},
    {"id": "cut-off", "group": "safe", "icon": "alert", "title": "Cut a machine off right now",
     "blurb": "Stop one or more machines from reaching anything, at once. Release them from “My set-ups” when you are ready.",
     "steps": [s_name("Cut off"),
               step("which", "Which machines?", "They stay cut off until you release them.", f("machines", "machines", "Machines", "Tick every machine to cut off.", required=True),
                    f("reason", "text", "Why? (optional)", "A note for yourself.", max=120, optional=True))]},
    {"id": "tab-filter", "group": "safe", "icon": "eye", "title": "Block websites or kinds of content", "blurb": "Web filtering: block adult sites, ads, malware and more, for some machines or everyone.", "tab": "filter"},
    {"id": "tab-threat", "group": "safe", "icon": "shield", "title": "Block known bad addresses and countries", "blurb": "Threat blocking: lists of attackers, countries, flood limits.", "tab": "threat"},
    {"id": "tab-limits", "group": "safe", "icon": "pulse", "title": "Limit a machine's speed", "blurb": "Speed limits: stop one machine from using all the bandwidth.", "tab": "limits"},
    {"id": "tab-test", "group": "safe", "icon": "check", "title": "Test: can this reach that?", "blurb": "Ask the firewall what would happen to a connection, and which rule decides.", "tab": "test"},
    {"id": "tab-hub", "group": "people", "icon": "wifi", "title": "Reach Yado One through a cloud hub (Oracle Cloud)", "blurb": "A small free server in the cloud that gives your VPN a fixed address. It has its own guided set-up.", "tab": "vpn"},

    # ---------------------------------------------------------------------------------------------------------------- Active Directory
    {"id": "ad-outside", "group": "ad", "icon": "key", "title": "Computers outside Yado One need to reach Active Directory",
     "blurb": "Your directory lives in a Yado One zone. This opens it to computers on your local network or on the VPN, only the ones you list, and tells you what to type on each.",
     "needs": "directory",
     "steps": [s_name("Outside computers", "Give it a name you will recognise later, for example “Office computers”."),
               step("who", "Who needs to reach it?", "Choose who may sign in to the directory from outside Yado One.",
                    f("lan", "bool", "Computers on my local network", "Windows, Linux and Mac computers on the same network as this server.", default=True),
                    f("vpn", "bool", "People connected through the Yado One VPN", "Only if the VPN is switched on.", default=False),
                    f("mode", "choice", "Which computers on my local network?", "Listing them is safer: only these addresses can reach the directory, and nothing else on your network can even try.", default="listed", when={"lan": [True]},
                      options=[opt("listed", "Only the computers I list (recommended)", "You list them on the next page."), opt("any", "Any computer on my local network", "Anyone who plugs in can try to sign in.")])),
               step("computers", "List the computers", "Type each computer's name and its address on your local network. Reserve the address in your router so that it never changes.",
                    f("computers", "computers", "Computers", "One line for each computer. The name is only for you.", when={"lan": [True], "mode": ["listed"]})),
               step("health", "Keep out computers that are not healthy?", "A small check-in program on each computer tells Yado One whether it is kept up to date and protected. Yado One then cuts off, by itself, a computer that is not, and lets it back in when it is fixed.",
                    f("health", "bool", "Only enrolled, healthy computers may reach the directory", "A listed computer reaches the directory only after you have enrolled it on the Seclusion tab. A computer that has a weakness being used in attacks right now, or a virus, is cut off at once; one with a lesser problem gets a few days to fix it.",
                      default=True, when={"lan": [True], "mode": ["listed"]}))]},

    # ---------------------------------------------------------------------------------------------------------------- change something that already exists
    {"id": "vpn-add-device", "group": "adjust", "icon": "phone", "title": "Add a phone or laptop to the VPN", "blurb": "Make one more device's file and QR code for the VPN you already have.", "action": True,
     "steps": [step("device", "Which device?", "Yado One makes the device's file and QR code at the end. It is shown once.",
                    f("device", "text", "Device name", "For example Anna's phone.", default="My phone", max=40, required=True),
                    f("person", "person", "Whose is it?", "Optional. The device then follows that person: if they are switched off, so is the device.", optional=True))]},
    {"id": "vpn-settings", "group": "adjust", "icon": "wifi", "title": "Change the VPN settings", "blurb": "Switch remote access on or off, or change the address people connect to, the port, and what goes through it.", "action": True,
     "steps": [step("settings", "The VPN's settings", "Devices keep working if you only change what they do not depend on. If you change the address or the port, devices need a new file.",
                    f("enabled", "bool", "Remote access is on", "Switching it off disconnects everyone at once. Devices are kept.", ctx_default="vpn.enabled"),
                    f("endpoint", "text", "Public name or address", "What devices connect to, for example vpn.example.com.", ctx_default="vpn.endpoint", placeholder="vpn.example.com"),
                    f("port", "number", "Port (UDP)", "51820 is the usual one. Your router or cloud must pass it to this server.", ctx_default="vpn.port", min=1, max=65535),
                    f("route", "choice", "What goes through the VPN", "", default="split", options=[opt("split", "Only traffic for Yado One (recommended)", ""), opt("full", "Everything a device does", "")]))]},
    {"id": "move-machine", "group": "adjust", "icon": "share", "title": "Move a machine to another zone", "blurb": "Put a machine in a different zone. It must be asleep, because its network connection moves with it.", "action": True,
     "steps": [s_machine(), step("zone", "Which zone?", "", f("zone", "zone", "Move it to", "The machine gets a new address in that zone."))]},
    {"id": "tab-zones", "group": "adjust", "icon": "net", "title": "Edit zones and networks directly", "blurb": "The full list of zones, with every setting.", "tab": "zones"},
    {"id": "tab-rules", "group": "adjust", "icon": "list", "title": "Edit access rules directly", "blurb": "Every rule, in order, for people who know what they want.", "tab": "rules"},
    {"id": "tab-vpn-devices", "group": "adjust", "icon": "phone", "title": "See, switch off or replace VPN devices", "blurb": "Every device, who it belongs to, when it last connected, the cloud hub and site tunnels.", "tab": "vpn"},

    # ---------------------------------------------------------------------------------------------------------------- something else
    {"id": "other", "group": "other", "icon": "sliders", "title": "Something else: build my own",
     "blurb": "A rule, a port forward or Internet sharing, built step by step with the same questions.",
     "steps": [s_name("My own rule"),
               step("kind", "What kind of thing?", "",
                    f("kind", "choice", "What do you want to do?", "", default="rule",
                      options=[opt("rule", "Allow or block traffic between two places", "The most common choice."), opt("forward", "Pass an outside connection on to a machine (port forward)", ""),
                               opt("share", "Give a zone access to the Internet", "Adds the rule and address sharing together.")])),
               step("from", "From where?", "Where does the traffic start?",
                    f("src_zone", "zone", "From", "A zone of machines, the VPN, the local network or the Internet.", when={"kind": ["rule", "share"]}, any=True),
                    f("src_machine", "machine", "Only this machine (optional)", "", when={"kind": ["rule"]}, optional=True),
                    f("src_addr", "address", "Or only this address (optional)", "Like 192.168.1.50 or 192.168.1.0/24.", when={"kind": ["rule"]}, optional=True)),
               step("to", "To where?", "Where is it going?",
                    f("dst_zone", "zone", "To", "", when={"kind": ["rule"]}, any=True, host=True),
                    f("dst_machine", "machine", "Only this machine (optional)", "", when={"kind": ["rule"]}, optional=True),
                    f("dst_addr", "address", "Or only this address (optional)", "", when={"kind": ["rule"]}, optional=True),
                    f("fwd_machine", "machine", "Which machine should receive it?", "", when={"kind": ["forward"]}),
                    f("fwd_from", "choice", "Where does it come from?", "", when={"kind": ["forward"]}, default="wan", options=[opt("wan", "The Internet", ""), opt("lan", "My local network", ""), opt("any", "Both", "")])),
               step("what", "What and when?", "",
                    _svc_field("service", "Service"),
                    f("action", "choice", "What should happen?", "", when={"kind": ["rule"]}, default="allow",
                      options=[opt("allow", "Allow it", ""), opt("deny", "Block it (the sender is told)", ""), opt("discard", "Drop it silently", "The sender gets no answer.")]),
                    f("when", "choice", "When?", "", when={"kind": ["rule"]}, default="always",
                      options=[opt("always", "Always", ""), opt("work", WINDOWS["work"][0], ""), opt("weekends", WINDOWS["weekends"][0], "")]),
                    f("log", "bool", "Keep a count of how often it happens", "", when={"kind": ["rule"]}, default=False),
                    f("ext_port", "number", "Port people connect to (optional)", "", when={"kind": ["forward"]}, min=1, max=65535, optional=True))]},
]
BY_ID = {s["id"]: s for s in SCENARIOS}


def catalog() -> dict:
    return {"groups": [{"id": g[0], "title": g[1], "text": g[2]} for g in GROUPS], "scenarios": SCENARIOS, "windows": {k: v[0] for k, v in WINDOWS.items()}}


# ---- the thing that builds ---------------------------------------------------------------------------------------------------------------------------
def _text(v, what, hi=60, lo=1):
    s = re.sub(r"[\x00-\x1f\x7f]", "", str(v if v is not None else "")).strip()
    if not lo <= len(s) <= hi:
        raise PolicyError(f"{what} must be {lo} to {hi} characters." if lo else f"{what} can be at most {hi} characters.")
    return s


def _num(v, what, lo=1, hi=65535, optional=False):
    if v in (None, "", 0) and optional:
        return None
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise PolicyError(f"{what} must be a number.") from None
    if not lo <= n <= hi:
        raise PolicyError(f"{what} must be between {lo} and {hi}.")
    return n


def strip(p: dict, sid: str):
    """Everything an earlier run of this set-up made (rules, forwards, services, addresses, schedules) is taken away, so that the set-up can be made again from new answers."""
    pre = f"{PREFIX}{sid}-"
    for key in ("rules", "nat", "services", "addresses", "schedules"):
        p[key] = [x for x in p[key] if not str(x.get("id", "")).startswith(pre)]
    p["setups"] = [s for s in p.get("setups") or [] if s.get("id") != sid]


class Build:
    """One set-up being made on a copy of the policy."""

    def __init__(self, p: dict, ctx: dict, sid: str, name: str, scenario: str, reuse=()):
        self.p, self.ctx, self.sid, self.name, self.scenario = p, ctx, sid, name, scenario
        self.reuse = list(reuse)
        self.n = {"r": 0, "f": 0, "d": 0, "n": 0, "s": 0, "a": 0, "t": 0}
        self.made = {"rules": [], "nat": [], "zones": [], "services": [], "addresses": [], "schedules": []}
        self.says, self.warns, self.checks, self.moves, self.extras = [], [], [], [], []
        self.moved: dict[str, tuple[str, str]] = {}
        self._addr: dict[str, str] = {}
        self._where: dict[str, str] = {}
        self._used_ips: dict[str, set] = {}

    # -- ids and words
    def uniq(self, name: str, items: list, cap=40) -> str:
        """A name no other object of this kind has (the policy requires that): the number is added when needed."""
        taken = {str(x.get("name", "")).lower() for x in items}
        base = str(name)[:cap]
        cand, i = base, 2
        while cand.lower() in taken:
            suf = f" ({i})"
            cand, i = base[:cap - len(suf)] + suf, i + 1
        return cand

    def mid(self, k: str) -> str:
        self.n[k] += 1
        return f"{PREFIX}{self.sid}-{k}{self.n[k]}"

    def say(self, text: str):
        self.says.append(text)

    def warn(self, text: str):
        self.warns.append(text)

    def zname(self, zid: str) -> str:
        return M.zone_name(self.p, zid)

    # -- who and where
    def machine(self, vid, what="a machine") -> dict:
        m = next((m for m in self.ctx["machines"] if m["vid"] == str(vid or "")), None)
        if not m:
            raise PolicyError(f"Pick {what} from the list.")
        return m

    def zone_of(self, m: dict) -> str:
        return self.moved[m["vid"]][0] if m["vid"] in self.moved else m["zone"]

    def zone_ids(self, extra_wan=True) -> list[str]:
        z = [z["id"] for z in M.bridge_zones(self.p)]
        if self.p["vpn"]["enabled"]:
            z.append(M.VPN_ZONE)
        z += [s["id"] for s in self.p["vpn"]["sites"] if s["enabled"]]
        return z + (["wan", "lan"] if extra_wan else [])

    # -- objects
    def service(self, a: dict, key="service", default="all", only=None) -> str:
        sid = str(a.get(key) or default)
        if sid == "custom":
            proto = str(a.get(key + "_proto") or "tcp").lower()
            if proto not in ("tcp", "udp"):
                raise PolicyError("The protocol is TCP or UDP.")
            ports = M.ports_ok(a.get(key + "_ports"))
            lbl = self.uniq(f"{self.name}: {proto.upper()} {ports}", self.p["services"])
            new = {"id": self.mid("s"), "name": lbl, "type": "single", "entries": [{"proto": proto, "ports": ports}], "members": [], "system": False, "note": "Made by a set-up."}
            self.p["services"].append(new)
            self.made["services"].append(new["id"])
            return new["id"]
        if not M.by_id(self.p["services"], sid) and sid != "any":
            raise PolicyError("Pick a service from the list.")
        if only and sid not in only and sid != "all":
            raise PolicyError("That service is not one this set-up can use.")
        return "all" if sid == "any" else sid

    def custom_service(self, label: str, proto_ports: list[tuple[str, str]]) -> str:
        new = {"id": self.mid("s"), "name": self.uniq(label, self.p["services"]), "type": "single", "entries": [{"proto": pr, "ports": po} for pr, po in proto_ports], "members": [], "system": False, "note": "Made by a set-up."}
        self.p["services"].append(new)
        self.made["services"].append(new["id"])
        return new["id"]

    def address(self, text, label="") -> tuple[str, str]:
        """(address id, where it is: 'lan' or 'wan') for an IP, a network, a range or a web name."""
        t = str(text or "").strip()
        if not t:
            raise PolicyError("Type an address.")
        if t in self._addr:
            aid = self._addr[t]
            return aid, self._where[aid]
        if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", t):
            typ, val = "host", M.host_ok(t)
        elif "/" in t:
            typ, val = "network", M.network_ok(t)
        elif "-" in t and re.fullmatch(r"\d+\.\d+\.\d+\.\d+-\d+\.\d+\.\d+\.\d+", t):
            typ, val = "range", M.range_ok(t)
        else:
            typ, val = "fqdn", M.fqdn_ok(t.lower())
        new = {"id": self.mid("a"), "name": self.uniq(f"{label} ({val})" if label else val, self.p["addresses"]), "type": typ, "value": val, "members": [], "system": False, "note": "Made by a set-up."}
        self.p["addresses"].append(new)
        self.made["addresses"].append(new["id"])
        where = "wan"
        try:
            first = ipaddress.ip_network(val if typ == "network" else (val.split("-")[0] if typ == "range" else val), strict=False) if typ != "fqdn" else None
            if first is not None and any(first.subnet_of(ipaddress.ip_network(n)) for n in M.PRIVATE_NETS):
                where = "lan"
        except ValueError:
            pass
        self._where[new["id"]] = where
        self._addr[t] = new["id"]
        return new["id"], where

    def group(self, label: str, members: list[str]) -> str:
        new = {"id": self.mid("a"), "name": self.uniq(label, self.p["addresses"]), "type": "group", "value": "", "members": list(members), "system": False, "note": "Made by a set-up."}
        self.p["addresses"].append(new)
        self.made["addresses"].append(new["id"])
        return new["id"]

    def schedule(self, key: str) -> str:
        label, wins = WINDOWS[key]
        new = {"id": self.mid("t"), "name": self.uniq(f"{self.name}: {label}", self.p["schedules"]), "windows": copy.deepcopy(wins)}
        self.p["schedules"].append(new)
        self.made["schedules"].append(new["id"])
        return new["id"]

    def rule(self, name, sz, dz, src="any", dst="any", service="all", action="allow", schedule="", log=False, pin=False, kind="r"):
        """kind: "r" an allow, "f" a fence ("and nothing else": judged after every allow of every set-up) or "d" a block the person asked for (judged before the allows)."""
        r = {"id": self.mid(kind), "name": name[:80], "enabled": True, "src_zone": sz, "dst_zone": dz, "src": src, "dst": dst, "service": service, "action": action, "log": bool(log),
             "schedule": schedule, "comment": f"Made by the set-up “{self.name}”.", "origin": "manual", "pin": pin}
        self.insert(r, kind)
        self.made["rules"].append(r["id"])
        return r

    def insert(self, r: dict, kind: str):
        """Rules are judged top to bottom. Set-ups keep their rules at the top, in the order: blocks, allows, fences, so that an "app may reach the database" made later is not undone by
        the "and nothing else" fence of an earlier set-up, and so that a fence is judged before the general rules the person already had."""
        rules = self.p["rules"]
        i = 0
        while i < len(rules) and (rules[i].get("pin") or WZ_RULE.match(rules[i]["id"])):
            i += 1

        def k(x):
            m = WZ_RULE.match(x["id"])
            return m.group(1) if m else "p"
        rank = {"d": 1, "r": 2, "f": 3}

        def rk(x):
            m = WZ_RULE.match(x["id"])
            return 0 if x.get("pin") or not m else rank[m.group(1)]
        mine = 0 if r.get("pin") else rank[kind]
        idx = next((j for j in range(i) if rk(rules[j]) > mine), i)
        rules.insert(idx, r)

    def nat(self, **kw):
        n = {"id": self.mid("n"), "enabled": True, "comment": f"Made by the set-up “{self.name}”.", "origin": "manual", **kw}
        self.p["nat"].append(n)
        self.made["nat"].append(n["id"])
        return n

    def masq(self, zid: str):
        if any(n["kind"] in ("masquerade", "snat") and n["enabled"] and n.get("src_zone") == zid and n.get("src", "any") == "any" for n in self.p["nat"]):
            return
        self.nat(name=f"Share the Internet connection with {self.zname(zid)}", kind="masquerade", src_zone=zid, src="any")
        self.say(f"Share this server's Internet connection with {self.zname(zid)}, so its machines can reach the Internet.")

    def new_zone(self, name: str, intra="allow", note="") -> str:
        for zid in list(self.reuse):                      # changing a set-up that already has its zone keeps that zone (and the machines in it)
            self.reuse.remove(zid)
            z = M.by_id(self.p["zones"], zid)
            if z:
                z["intra"] = intra
                self.made["zones"].append(zid)
                self.say(f"Keep the zone “{z['name']}” (it was made by this set-up).")
                return zid
        zid = self.zone_id(name)
        subnet = self.free_subnet()
        z = {"id": zid, "name": self.uniq(_text(name, "The zone's name", 40), self.p["zones"]), "kind": "bridge", "subnet": subnet, "dhcp": True, "intra": intra, "lock": True, "host": {"dhcp": True, "dns": True, "ping": True},
             "note": (note or f"Made by the set-up “{self.name}”.")[:200]}
        self.p["zones"].append(z)
        self.made["zones"].append(zid)
        self.say(f"Make a new zone called “{z['name']}” ({subnet}), where " + ("its machines can talk to each other." if intra == "allow" else "its machines are kept apart."))
        return zid

    def zone_id(self, name: str) -> str:
        s = re.sub(r"[^a-z0-9]", "", str(name).lower())
        if not s or not s[0].isalpha():
            s = "z" + s
        base = s[:8] or "zone"
        s = s[:10]
        taken = {z["id"] for z in self.p["zones"]} | M.RESERVED | {x["id"] for x in self.p["vpn"]["sites"]}
        i = 2
        while s in taken:
            s = f"{base}{i}"[:10]
            i += 1
        return s

    def free_subnet(self) -> str:
        taken = [M.zone_net(z) for z in M.bridge_zones(self.p)] + [ipaddress.ip_network(self.p["vpn"]["subnet"]), M.PHONEVPN_SUBNET]
        for s in self.p["vpn"]["sites"]:
            taken += [ipaddress.ip_network(n) for n in s["nets"]]
        for i in range(78, 250):
            n = ipaddress.ip_network(f"10.{i}.0.0/24")
            if not any(n.overlaps(t) for t in taken):
                return str(n)
        raise PolicyError("There is no free private network left for a new zone. Remove a zone you do not use first.")

    def move(self, m: dict, zid: str):
        """The machine will be moved into a zone. For the checks it is treated as already there, at a free address."""
        z = M.by_id(self.p["zones"], zid)
        if m["zone"] == zid:
            return
        used = self._used_ips.setdefault(zid, {x["ip"] for x in self.ctx["machines"] if x["zone"] == zid})
        ip = C.free_ip(z, used) if z else None
        if ip:
            used.add(ip)
        self.moved[m["vid"]] = (zid, ip or m["ip"])
        self.moves.append({"vid": m["vid"], "name": m["name"], "zone": zid, "zone_name": z["name"] if z else zid, "awake": bool(m.get("awake"))})
        self.say(f"Move “{m['name']}” into the zone “{z['name'] if z else zid}”" + (" (it is awake now, so this waits until it is switched off or frozen)." if m.get("awake") else "."))

    def own_or_keep(self, a: dict, m: dict) -> tuple[str, bool]:
        if a.get("zone_mode") == "own":
            if m.get("fixed"):
                raise PolicyError(f"“{m['name']}” is part of Yado One (the directory server) and cannot be moved to another zone.")
            zid = self.new_zone(self.name, "allow", f"Made by the set-up “{self.name}”: “{m['name']}” lives here alone.")
            self.move(m, zid)
            return zid, True
        return m["zone"], False

    def deny_rest(self, sz: str, src: str, keep=(), why="anything else"):
        for z in self.zone_ids():
            if z == sz or z in keep or (z in ("wan", "lan") and sz in ("wan", "lan")):
                continue
            self.rule(f"Block {why}: {self.zname(sz)} to {self.zname(z)}", sz, z, src=src, action="deny", kind="f")
        self.say(f"Block everything else it could reach ({why}).")

    def ref(self, m: dict) -> str:
        return f"machine:{m['vid']}"

    def ip_of(self, m: dict) -> str:
        return self.moved[m["vid"]][1] if m["vid"] in self.moved else m["ip"]

    def check(self, text, src, dst, proto, port, expect):
        self.checks.append({"text": text, "src": src, "dst": dst, "proto": proto, "port": port, "expect": expect})

    def extra(self, kind, **data):
        self.extras.append({"kind": kind, **data})


# ---- the builders --------------------------------------------------------------------------------------------------------------------------------------
def b_web(b: Build, a: dict):
    m = b.machine(a.get("machine"))
    zid, own = b.own_or_keep(a, m)
    src = "any" if own else b.ref(m)
    level = "all" if a.get("level") == "all" else "web"
    b.rule(f"{m['name']} may use the " + ("web" if level == "web" else "Internet"), zid, "wan", src=src, service=level)
    b.say(f"Allow “{m['name']}” to use " + ("web pages and web services (ports 80 and 443)." if level == "web" else "any Internet service."))
    b.masq(zid)
    if level == "web":
        b.rule(f"Block other Internet services for {m['name']}", zid, "wan", src=src, action="deny", kind="f")
        b.say("Block every other Internet service for it.")
    if a.get("restrict", True):
        b.deny_rest(zid, src, keep={"wan"}, why="other machines and networks")
    ip = b.ip_of(m)
    b.check(f"{m['name']} can open web pages", ip, "1.1.1.1", "tcp", 443, "allow")
    if level == "web":
        b.check(f"{m['name']} cannot use SSH on the Internet", ip, "1.1.1.1", "tcp", 22, "deny")
    if a.get("restrict", True) and any(z == "lan" for z in b.zone_ids()):
        b.check(f"{m['name']} cannot reach file sharing on my local network", ip, "192.168.1.10", "tcp", 445, "deny")
    if not own:
        b.warn("Other machines in the same zone can still reach it. Choose “a zone of its own” to prevent that.")


def b_db(b: Build, a: dict):
    app, db = b.machine(a.get("app"), "the app's machine"), b.machine(a.get("db"), "the database machine")
    if app["vid"] == db["vid"]:
        raise PolicyError("The app and the database are the same machine: pick two different ones.")
    svc = b.service(a, "dbtype", "mysql", only=["mysql", "postgres", "mssql"])
    sname = (M.by_id(b.p["services"], svc) or {}).get("name", "the database")
    if a.get("private", "own") == "own" and b.zone_of(db) == b.zone_of(app) and not db.get("fixed"):
        b.move(db, b.new_zone(f"{b.name} database", "allow", f"Made by the set-up “{b.name}”: “{db['name']}” lives here, and only the app may reach it."))
    az, dz = b.zone_of(app), b.zone_of(db)
    if az == dz:
        b.say(f"“{app['name']}” and “{db['name']}” are in the same zone, so they can already reach each other. No rule is needed.")
        b.warn("Machines in the same zone are not separated by rules. To keep the database private, put it in a zone of its own with the “Create a protected zone” set-up.")
    else:
        b.rule(f"{app['name']} may use the database on {db['name']}", az, dz, src=b.ref(app), dst=b.ref(db), service=svc)
        b.say(f"Allow “{app['name']}” to reach “{db['name']}” for {sname} and nothing else.")
        b.check(f"{app['name']} can reach the database ({sname})", b.ip_of(app), b.ip_of(db), "tcp", _first_port(b.p, svc), "allow")
        b.check(f"{app['name']} cannot reach {db['name']} by remote desktop", b.ip_of(app), b.ip_of(db), "tcp", 3389, "deny")
    web = a.get("web", "none")
    if web in ("web", "all"):
        b.rule(f"{app['name']} may use the " + ("web" if web == "web" else "Internet"), az, "wan", src=b.ref(app), service="web" if web == "web" else "all")
        b.masq(az)
        b.say(f"Allow “{app['name']}” to use " + ("web pages and web services." if web == "web" else "any Internet service."))
        b.check(f"{app['name']} can open web pages", b.ip_of(app), "1.1.1.1", "tcp", 443, "allow")
    else:
        b.say(f"“{app['name']}” gets no Internet access from this set-up.")


def _first_port(p: dict, svc: str) -> int:
    for e in M.service_entries(p, svc):
        if e["proto"] == "tcp":
            return int(e["ports"].split(",")[0].split("-")[0])
    return 443


def b_onehost(b: Build, a: dict):
    m = b.machine(a.get("machine"))
    zid, own = b.own_or_keep(a, m)
    src = "any" if own else b.ref(m)
    svc = b.service(a, "service", "all")
    kind = a.get("target_kind", "machine")
    if kind == "machine":
        t = b.machine(a.get("target_machine"), "the host it may reach")
        if t["vid"] == m["vid"]:
            raise PolicyError("Pick a different machine as the host it may reach.")
        dz, dst, tname, tip = b.zone_of(t), b.ref(t), t["name"], b.ip_of(t)
        if dz == zid:
            b.say(f"“{t['name']}” is in the same zone, so they can already reach each other.")
            b.warn("Machines in the same zone are not separated by rules, so this set-up cannot stop “" + m["name"] + "” from reaching others there. Choose “a zone of its own”.")
    else:
        dst, where = b.address(a.get("target"), "Host for " + b.name)
        dz = "lan" if kind == "lan" else "wan"
        if kind == "lan" and where == "wan":
            raise PolicyError("That address is not on a private network, so it is not on your local network. Choose “a server on the Internet”.")
        tname, tip = a.get("target"), (str(a.get("target")) if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", str(a.get("target") or "")) else None)
    if dz != zid:
        b.rule(f"{m['name']} may reach {tname}", zid, dz, src=src, dst=dst, service=svc)
        b.say(f"Allow “{m['name']}” to reach {tname} ({(M.by_id(b.p['services'], svc) or {}).get('name', 'everything')}).")
        if dz == "wan":
            b.masq(zid)
    b.deny_rest(zid, src, why="every other place")
    ip = b.ip_of(m)
    if tip:
        b.check(f"{m['name']} can reach {tname}", ip, tip, "tcp", _first_port(b.p, svc) if svc != "all" else 443, "allow")
    b.check(f"{m['name']} cannot reach the Internet at large", ip, "1.1.1.1", "tcp", 443, "deny" if dz != "wan" else "allow")


def b_noweb(b: Build, a: dict):
    m = b.machine(a.get("machine"))
    zid, own = b.own_or_keep(a, m)
    src = "any" if own else b.ref(m)
    win = a.get("window", "none")
    if win in ("weekend", "daily"):
        b.rule(f"{m['name']} may fetch updates ({WINDOWS[win][0]})", zid, "wan", src=src, service="web", schedule=b.schedule(win))
        b.say(f"Let “{m['name']}” use web pages for updates, but only {WINDOWS[win][0].lower()}.")
    b.rule(f"{m['name']} may not use the Internet", zid, "wan", src=src, action="deny", kind="f")
    b.say(f"Block “{m['name']}” from the Internet.")
    if a.get("level") == "all":
        b.rule(f"{m['name']} may not use my local network", zid, "lan", src=src, action="deny", kind="f")
        b.say("Also block it from my local network.")
    ip = b.ip_of(m)
    if win == "none":
        b.check(f"{m['name']} cannot reach the Internet", ip, "1.1.1.1", "tcp", 443, "deny")
    if a.get("level") == "all":
        b.check(f"{m['name']} cannot reach my local network", ip, "192.168.1.10", "tcp", 445, "deny")
    if not own:
        b.warn("This stops the Internet only. Machines in the same zone can still reach it, and it can reach them.")


def b_files(b: Build, a: dict):
    to = b.machine(a.get("to_machine"), "the machine that holds the files")
    tz = b.zone_of(to)
    if a.get("from_kind") == "zone":
        fz = str(a.get("from_zone") or "")
        if fz not in {z["id"] for z in M.bridge_zones(b.p)}:
            raise PolicyError("Pick the zone that will connect.")
        src, who, sip = "any", f"Machines in {b.zname(fz)}", None
    else:
        fm = b.machine(a.get("from_machine"), "the machine that will connect")
        if fm["vid"] == to["vid"]:
            raise PolicyError("Pick two different machines.")
        fz, src, who, sip = b.zone_of(fm), b.ref(fm), fm["name"], b.ip_of(fm)
    if fz == tz:
        b.say(f"{who} and “{to['name']}” are in the same zone, so they can already share files. No rule is needed.")
        return
    b.rule(f"{who} may use file sharing on {to['name']}", fz, tz, src=src, dst=b.ref(to), service="smb")
    b.say(f"Allow {who} to use Windows file sharing and printers on “{to['name']}”.")
    if a.get("ping", True):
        b.rule(f"{who} may ping {to['name']}", fz, tz, src=src, dst=b.ref(to), service="ping")
        b.say("Allow ping, to check that it is there.")
    if sip:
        b.check(f"{who} can use file sharing on {to['name']}", sip, b.ip_of(to), "tcp", 445, "allow")
        b.check(f"{who} cannot reach {to['name']} by remote desktop", sip, b.ip_of(to), "tcp", 3389, "deny")


def b_remote(b: Build, a: dict):
    m = b.machine(a.get("machine"))
    zid = b.zone_of(m)
    svc = b.service(a, "service", "rdp", only=["rdp", "ssh", "vnc", "winrm"])
    sname = (M.by_id(b.p["services"], svc) or {}).get("name", "remote access")
    froms = [x for x in (a.get("from") or []) if x in ("vpn", "lan", "zone")]
    if not froms:
        raise PolicyError("Choose at least one place you will connect from.")
    if "vpn" in froms:
        if not b.p["vpn"]["enabled"]:
            raise PolicyError("The VPN is switched off. Use the “Let people connect from outside (VPN)” set-up first, or untick the VPN here.")
        b.rule(f"VPN users may use {sname} on {m['name']}", M.VPN_ZONE, zid, src="any", dst=b.ref(m), service=svc)
        b.say(f"Allow people connected through the Yado One VPN to use {sname} on “{m['name']}”.")
    if "zone" in froms:
        fz = str(a.get("from_zone") or "")
        if fz not in {z["id"] for z in M.bridge_zones(b.p)}:
            raise PolicyError("Pick the zone you will connect from.")
        if fz != zid:
            b.rule(f"{b.zname(fz)} may use {sname} on {m['name']}", fz, zid, src="any", dst=b.ref(m), service=svc)
            b.say(f"Allow machines in {b.zname(fz)} to use {sname} on “{m['name']}”.")
    if "lan" in froms:
        port = _num(a.get("lan_port"), "The port", optional=True)
        entries = M.service_entries(b.p, svc)
        use = svc
        if port:
            use = b.custom_service(f"{b.name}: port {port}", [(e["proto"], str(port)) for e in entries if e["proto"] in ("tcp", "udp")][:1] or [("tcp", str(port))])
        src = "any"
        if str(a.get("only_from") or "").strip():
            src, _ = b.address(a.get("only_from"), "Allowed to connect for " + b.name)
        tp = None
        if port and entries and entries[0]["proto"] in ("tcp", "udp") and re.fullmatch(r"\d+", entries[0]["ports"]):
            tp = int(entries[0]["ports"])
        b.nat(name=f"{sname} to {m['name']} from my local network", kind="dnat", in_zone="lan", service=use, to=b.ref(m), to_port=tp, src=src, auto_rule=True)
        b.say(f"Pass {sname} connections from my local network on to “{m['name']}” (connect to this server's address" + (f" on port {port}" if port else "") + ")."
              + (" Only that address may connect." if src != "any" else ""))
        if src == "any":
            b.warn("Any computer on your local network may try to connect. Type your own computer's address in “only from this computer” to narrow it.")


def b_publish(b: Build, a: dict):
    m = b.machine(a.get("machine"), "the machine that runs the service")
    svc = b.service(a, "service", "https", only=["http", "https", "web", "ssh", "rdp", "smtp", "ftp"])
    sv = M.by_id(b.p["services"], svc) or {}
    frm = a.get("from", "wan")
    if frm not in ("wan", "lan", "any"):
        raise PolicyError("Choose who may reach it.")
    port = _num(a.get("ext_port"), "The port", optional=True)
    use, tp = svc, None
    if port:
        ents = [e for e in M.service_entries(b.p, svc) if e["proto"] in ("tcp", "udp")]
        use = b.custom_service(f"{b.name}: port {port}", [(e["proto"], str(port)) for e in ents][:1] or [("tcp", str(port))])
        if ents and re.fullmatch(r"\d+", ents[0]["ports"]):
            tp = int(ents[0]["ports"])
    src = "any"
    if str(a.get("only_from") or "").strip():
        src, _ = b.address(a.get("only_from"), "Allowed to connect for " + b.name)
    b.nat(name=f"{sv.get('name', 'Service')} to {m['name']}", kind="dnat", in_zone=frm, service=use, to=b.ref(m), to_port=tp, src=src, auto_rule=True)
    where = {"wan": "the Internet", "lan": "my local network", "any": "the Internet and my local network"}[frm]
    b.say(f"Pass {sv.get('name', 'the service')} connections that arrive from {where} on to “{m['name']}”" + (f" (people use port {port})." if port else "."))
    if frm in ("wan", "any") and src == "any":
        b.warn("Anyone on the Internet may connect. Keep the machine's software up to date, and put it in a zone of its own if you can.")
    if frm in ("wan", "any"):
        b.warn("Your router (or your cloud's firewall) must also pass this port to this server. Yado One cannot do that part.")


def b_vpn(b: Build, a: dict):
    v = b.p["vpn"]
    endpoint = _text(a.get("endpoint"), "The public name or address", 253)
    port = _num(a.get("port"), "The port", optional=True) or 51820
    v["enabled"], v["endpoint"], v["port"] = True, endpoint, port
    v["route"] = "full" if a.get("route") == "full" else "split"
    b.say(f"Turn on remote access (VPN). People connect to {endpoint} on port {port} (UDP).")
    zones = [z for z in (a.get("zones") or []) if z in {x["id"] for x in M.bridge_zones(b.p)}]
    for z in zones:
        b.rule(f"VPN users may use {b.zname(z)}", M.VPN_ZONE, z, src="any", dst="any", service="all")
        b.say(f"Let people on the VPN reach everything in {b.zname(z)}.")
    if not zones:
        b.say("People on the VPN will not reach any machine yet. Add rules, or run this set-up again and tick a zone.")
    if v["route"] == "full":
        b.rule("VPN users may use the Internet", M.VPN_ZONE, "wan", src="any", dst="any", service="all")
        b.say("Everything a device does goes through Yado One, and leaves from here.")
    dev = _text(a.get("device"), "The device's name", 40)
    b.say(f"Make the first device, “{dev}”. Its file and QR code are shown once when you finish.")
    b.extra("vpn-device", name=dev, person=str(a.get("person") or ""), host=endpoint)
    b.warn("Your router (or your cloud's firewall) must pass the UDP port to this server. Yado One cannot do that part.")


def b_site(b: Build, a: dict):
    v = b.p["vpn"]
    data = {"name": _text(a.get("name") or b.name, "The site's name", 40), "endpoint": _text(a.get("endpoint"), "The site's address", 260), "pub": _text(a.get("pub"), "The site's public key", 60),
            "nets": [n.strip() for n in re.split(r"[,\s]+", str(a.get("nets") or "")) if n.strip()]}
    if not data["nets"]:
        raise PolicyError("Type at least one network behind the other site, like 192.168.50.0/24.")
    sid = "s" + b.sid[:5]
    used = {x["port"] for x in v["sites"]} | {v["port"]}
    port = next(n for n in range(51821, 65536) if n not in used)
    v["sites"] = [x for x in v["sites"] if x["id"] != sid]
    v["sites"].append({"id": sid, "name": data["name"], "enabled": True, "port": port, "endpoint": data["endpoint"], "pub": data["pub"], "nets": [str(ipaddress.ip_network(M.network_ok(n))) for n in data["nets"]],
                       "keepalive": 25, "note": f"Made by the set-up “{b.name}”."})
    b.made["sites"] = [sid]
    b.say(f"Make a tunnel to “{data['name']}” and reach its networks ({', '.join(data['nets'])}).")
    for z in [z for z in (a.get("zones") or []) if z in {x["id"] for x in M.bridge_zones(b.p)}]:
        b.rule(f"{data['name']} may use {b.zname(z)}", sid, z, src="any", dst="any", service="all")
        b.say(f"Let the other site reach everything in {b.zname(z)}.")
    b.extra("site-snippet", sid=sid)


def b_isolate(b: Build, a: dict):
    intra = "deny" if a.get("intra") == "deny" else "allow"
    zid = b.new_zone(b.name, intra, f"A protected zone made by the set-up “{b.name}”.")
    svc = b.service(a, "in_service", "all")
    for z in [z for z in (a.get("who_in") or []) if z in b.zone_ids(False) and z != zid]:
        b.rule(f"{b.zname(z)} may use {b.name}", z, zid, src="any", dst="any", service=svc)
        b.say(f"Let {b.zname(z)} reach the machines in it ({(M.by_id(b.p['services'], svc) or {}).get('name', 'everything')}).")
    out = a.get("out", "none")
    if out in ("web", "all"):
        b.rule(f"{b.name} may use the " + ("web" if out == "web" else "Internet"), zid, "wan", src="any", dst="any", service="web" if out == "web" else "all")
        b.masq(zid)
        b.say("Machines in it may use " + ("web pages and web services only." if out == "web" else "the whole Internet."))
    else:
        b.say("Machines in it can reach nothing outside.")
    b.say("Everything else is blocked, in both directions.")
    z = M.by_id(b.p["zones"], zid)
    ip = C.free_ip(z, {m["ip"] for m in b.ctx["machines"] if m["zone"] == zid})
    if ip:
        b.check("A machine in the zone cannot reach my local network", ip, "192.168.1.10", "tcp", 445, "deny")
        b.check("A machine in the zone " + ("can" if out != "none" else "cannot") + " reach the Internet", ip, "1.1.1.1", "tcp", 443, "allow" if out != "none" else "deny")
    b.warn("The zone is empty. Move machines into it from the Overview tab, or give a role this zone.")


def b_talk(b: Build, a: dict):
    zs = {z["id"] for z in M.bridge_zones(b.p)}
    fz, tz = str(a.get("from_zone") or ""), str(a.get("to_zone") or "")
    if fz not in zs or tz not in zs:
        raise PolicyError("Pick both zones.")
    if fz == tz:
        raise PolicyError("Pick two different zones. Machines in one zone already talk to each other (unless it keeps them apart).")
    svc = b.service(a, "service", "all")
    sname = (M.by_id(b.p["services"], svc) or {}).get("name", "everything")
    dst, tname = "any", b.zname(tz)
    if a.get("to_machine"):
        t = b.machine(a.get("to_machine"))
        if b.zone_of(t) != tz:
            raise PolicyError("That machine is not in the zone you picked.")
        dst, tname = b.ref(t), t["name"]
    b.rule(f"{b.zname(fz)} may use {tname}", fz, tz, dst=dst, service=svc)
    b.say(f"Allow {b.zname(fz)} to reach {tname} ({sname}).")
    if a.get("both"):
        b.rule(f"{b.zname(tz)} may use {b.zname(fz)}", tz, fz, service=svc)
        b.say(f"And allow {b.zname(tz)} to reach {b.zname(fz)} ({sname}).")
    fm = next((m for m in b.ctx["machines"] if m["zone"] == fz and not m.get("service")), None)
    tm = next((m for m in b.ctx["machines"] if m["zone"] == tz and not m.get("service")), None)
    if fm and tm and dst == "any" and svc != "all":
        b.check(f"A machine in {b.zname(fz)} can reach one in {b.zname(tz)}", fm["ip"], tm["ip"], "tcp", _first_port(b.p, svc), "allow")


def b_cutoff(b: Build, a: dict):
    vids = list(dict.fromkeys(str(x) for x in (a.get("machines") or [])))
    if not vids:
        raise PolicyError("Tick at least one machine.")
    why = str(a.get("reason") or "").strip()[:120]
    for vid in vids:
        m = b.machine(vid)
        z = b.zone_of(m)
        for dz in b.zone_ids():
            if dz == z or (z in ("wan", "lan") and dz in ("wan", "lan")):
                continue
            b.rule(f"CUT OFF: {m['name']} to {b.zname(dz)}", z, dz, src=b.ref(m), action="deny", pin=True)
        b.say(f"Cut “{m['name']}” off from every other zone, the local network and the Internet.")
        b.check(f"{m['name']} cannot reach the Internet", b.ip_of(m), "1.1.1.1", "tcp", 443, "deny")
    if why:
        b.say(f"Your note: {why}")
    b.warn("Machines in the same zone can still reach each other: the firewall does not sit between them. To stop that too, move the machine to a zone of its own.")


def b_other(b: Build, a: dict):
    kind = a.get("kind", "rule")
    svc = b.service(a, "service", "all")
    sname = (M.by_id(b.p["services"], svc) or {}).get("name", "everything")
    if kind == "share":
        z = str(a.get("src_zone") or "")
        if z not in {x["id"] for x in M.bridge_zones(b.p)}:
            raise PolicyError("Pick a zone of machines.")
        b.rule(f"{b.zname(z)} may use the Internet", z, "wan", service=svc)
        b.say(f"Allow {b.zname(z)} to use the Internet ({sname}).")
        b.masq(z)
    elif kind == "forward":
        m = b.machine(a.get("fwd_machine"), "the machine that should receive it")
        frm = a.get("fwd_from", "wan")
        if frm not in ("wan", "lan", "any"):
            raise PolicyError("Choose where it comes from.")
        port = _num(a.get("ext_port"), "The port", optional=True)
        use, tp = svc, None
        if port:
            ents = [e for e in M.service_entries(b.p, svc) if e["proto"] in ("tcp", "udp")]
            use = b.custom_service(f"{b.name}: port {port}", [(e["proto"], str(port)) for e in ents][:1] or [("tcp", str(port))])
            if ents and re.fullmatch(r"\d+", ents[0]["ports"]):
                tp = int(ents[0]["ports"])
        b.nat(name=f"{b.name}: {sname} to {m['name']}", kind="dnat", in_zone=frm, service=use, to=b.ref(m), to_port=tp, src="any", auto_rule=True)
        b.say(f"Pass {sname} connections on to “{m['name']}”.")
    else:
        sz, dz = str(a.get("src_zone") or ""), str(a.get("dst_zone") or "")
        if sz not in b.zone_ids() or dz not in b.zone_ids() + ["host"]:
            raise PolicyError("Pick where the traffic starts and where it goes.")
        src = dst = "any"
        if a.get("src_machine"):
            src = b.ref(b.machine(a.get("src_machine")))
        elif str(a.get("src_addr") or "").strip():
            src, _ = b.address(a.get("src_addr"), "From, for " + b.name)
        if a.get("dst_machine"):
            dst = b.ref(b.machine(a.get("dst_machine")))
        elif str(a.get("dst_addr") or "").strip():
            dst, _ = b.address(a.get("dst_addr"), "To, for " + b.name)
        act = a.get("action", "allow")
        if act not in ("allow", "deny", "discard"):
            raise PolicyError("Choose what should happen.")
        when = a.get("when", "always")
        sched = b.schedule(when) if when in ("work", "weekends") else ""
        r = b.rule(b.name, sz, dz, src=src, dst=dst, service=svc, action=act, schedule=sched, log=bool(a.get("log")), kind="r" if act == "allow" else "d")
        b.say(M.sentence(b.p, r) + "." + ("" if act == "allow" else " It is judged before the allow rules of your set-ups, so it wins over them."))


def b_ad_outside(b: Build, a: dict):
    from . import outside as O
    O.build_ad_outside(b, a)


BUILDERS = {"web": b_web, "db": b_db, "one-host": b_onehost, "no-web": b_noweb, "files": b_files, "remote": b_remote, "publish": b_publish, "vpn-people": b_vpn, "site-vpn": b_site,
            "isolate": b_isolate, "zones-talk": b_talk, "cut-off": b_cutoff, "other": b_other, "ad-outside": b_ad_outside}


# ---- running a scenario ---------------------------------------------------------------------------------------------------------------------------------
clean_answers = M.clean_setup_answers


def make(p: dict, ctx: dict, scenario: str, answers: dict, sid: str | None = None) -> Build:
    """Builds one set-up into the policy `p` (changing it). Raises PolicyError with a sentence a person can act on."""
    sc = BY_ID.get(scenario)
    if not sc or scenario not in BUILDERS:
        raise PolicyError("That set-up does not exist.")
    answers = clean_answers(answers)
    name = _text(answers.get("name"), "The name", 40)
    new = sid is None
    sid = sid or secrets.token_hex(3)
    if not SID_RE.match(sid):
        raise PolicyError("That set-up does not exist.")
    old = next((s for s in p.get("setups") or [] if s["id"] == sid), None)
    if not new and (not old or old["scenario"] != scenario):
        raise PolicyError("That set-up no longer exists.")
    if new and len(p.get("setups") or []) >= MAX_SETUPS:
        raise PolicyError("There are already as many set-ups as Yado One keeps. Remove one you no longer need.")
    if new and scenario in SINGLE and any(s["scenario"] == scenario for s in p.get("setups") or []):
        raise PolicyError("This is already set up. Open it from “My set-ups” to change it.")
    prior = list((old or {}).get("made", {}).get("zones", []))
    strip(p, sid)
    b = Build(p, ctx, sid, name, scenario, reuse=prior)
    BUILDERS[scenario](b, answers)
    b.made["zones"] += [z for z in b.reuse if M.by_id(p["zones"], z)]            # a zone this set-up made earlier stays its own, even if the new answers do not use it
    setup = {"id": sid, "scenario": scenario, "name": name, "answers": answers, "made": {**{k: [] for k in M.SETUP_KINDS}, **b.made}, "checks": b.checks[:12], "at": int(time.time()), "enabled": True}
    p.setdefault("setups", []).append(setup)
    b.setup = setup
    return b


def set_enabled(p: dict, sid: str, on: bool):
    s = next((s for s in p.get("setups") or [] if s["id"] == sid), None)
    if not s:
        raise PolicyError("That set-up no longer exists.")
    s["enabled"] = bool(on)
    ids = set(s["made"]["rules"])
    for r in p["rules"]:
        if r["id"] in ids:
            r["enabled"] = bool(on)
    ids = set(s["made"]["nat"])
    for n in p["nat"]:
        if n["id"] in ids:
            n["enabled"] = bool(on)
    for st in p["vpn"]["sites"]:
        if st["id"] in s["made"]["sites"]:
            st["enabled"] = bool(on)


def remove(p: dict, sid: str):
    s = next((s for s in p.get("setups") or [] if s["id"] == sid), None)
    if not s:
        raise PolicyError("That set-up no longer exists.")
    gone = set(s["made"]["sites"])
    strip(p, sid)
    p["vpn"]["sites"] = [x for x in p["vpn"]["sites"] if x["id"] not in gone]
