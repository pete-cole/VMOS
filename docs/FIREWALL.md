# The VMOS firewall (Share & network)

VMOS machines live in **zones**, which are separate networks, and **rules** decide who may talk to whom. Everything is on one screen,
*Share & network*, and every change needs your admin password.

This page explains how it works, how it maps to a SonicWall (the design reference), what has been checked, and what is deliberately not copied.

## The ideas in one minute

| Idea | What it is | SonicWall word |
|---|---|---|
| **Zone** | A separate network with its own address range. The VMOS server is the gateway inside each one. Machines in different zones cannot talk unless a rule says so. | Zone / VLAN interface |
| **Fixed zones** | *Internet*, *Local network* (your home or office) and *VMOS server*. They exist always. | WAN, LAN, "the box" |
| **Access rule** | Allow, Block (tells the sender) or Drop silently, from a zone to a zone, for a service, optionally for one address and on a schedule. | Access Rules |
| **Objects** | Named addresses, services (with groups) and schedules that rules point at. | Address / Service / Schedule objects |
| **Publish** | Let someone outside reach one service on one machine. The rule that lets it through is made for you. | NAT policy + access rule |
| **Role network settings** | Each role says which zone its machines live in, what they reach, and who they may talk to. VMOS turns that into locked rules. | (new: SonicWall has no roles) |
| **Test** | Asks the firewall what it would do with a connection, without sending anything. | Packet Monitor / Policy test |
| **History** | The last 30 versions; going back is itself a change. | Configuration backups |

**Order of judgement** (the first match wins; if nothing matches, the traffic is blocked):

1. Rules you made, top to bottom.
2. Rules made from roles.
3. Built-in rules (for example "Machines may use the Internet") and the rules behind your port forwards.
4. Everything else: blocked.

## Machines in the same zone can talk to each other

That is the default (*Machines in this zone may talk to each other*). Turn it off for strict separation and open single doors with rules,
for example "Accounts may use the file server". Anti-spoofing is on by default: a machine cannot use an address or hardware address that isn't its own,
and IPv6 is blocked.

## Roles create the rules

*Roles → Edit → Network*:

| Setting | Choices |
|---|---|
| Zone its machines live in | any zone |
| Internet | follow the zone, everything, **web only** (ports 80 and 443), none |
| Talking to other machines in the zone | follow the zone, **own role only**, anyone in the zone, nobody |
| Also allow reaching | any saved address and service, in the local network or another zone (for example the intranet server, SMB only) |

These become ordinary rules named "Role *name*: …", shown under *Access rules → From roles*, locked (change the role instead).
A machine belongs to its person's role; *Overview → Move* pins one machine to another zone by hand. A saved address that is a web name (for example `intranet.example.com`) is looked up again every few minutes, so rules keep working when its address changes.

## How it is enforced (so you can trust it)

* A Linux bridge per zone (`vmz-<name>`) and one tap port per machine (`vt<id>`), with a fixed hardware address and a reserved IP address handed out by DHCP.
* nftables, two tables: `bridge vmosfw` (anti-spoofing and zone-internal rules, judged before anything is routed) and `inet vmosfw` (zone-to-zone rules, the server's own
  protection, port forwards and address sharing). Applied as one atomic transaction; a bad ruleset is rejected by `nft -c` first.
* The web service has **no root**. It writes the wanted policy into a memory-only folder; a small root helper (`vmos-fw.service`) re-checks it from scratch,
  builds the ruleset and the DHCP/DNS configuration from structured data only (never from text you typed), and reports back. If the helper refuses, the change is
  reverted and you are told why. Nothing is written to disk in the clear.
* With machine networking on, a change is only saved after the helper confirms it is live.
* The simulator (the *Test* tab) and the real kernel rules are compared by the test-suite on 28 cases (roles, peers, web names, port forwards, the server's own services),
  using real packets between network namespaces.

## SonicWall features: what exists, what is coming, what cannot be copied

| SonicWall area | In VMOS |
|---|---|
| Zones and VLAN interfaces | **Done**: zones as isolated bridges, own DHCP, per-zone settings (Zones tab) |
| Access rules (zone to zone, order, enable, schedule, comment, logging) | **Done**, with a zone grid, hit counters and plain-language sentences |
| Address, service and schedule objects, groups | **Done** |
| NAT policies (masquerade, source NAT, port forward) | **Done** (Publish tab); hairpin NAT is not built |
| DHCP server | **Done** per zone, with a reserved address per machine; a reservations screen is **Round 2** |
| Anti-spoofing, IPv6 off | **Done** |
| Connection list | **Done** (*Connections*, from the kernel's table) |
| Configuration history and rollback | **Done** |
| Packet logging per rule | Switch is **done**; the logs go to the server's kernel log. A viewer on this screen is **not built yet** |
| DNS, web-address filtering by category, schedules in filtering, bandwidth limits | **Round 2** |
| Country blocking, auto-updating block lists, flood (DoS) protection | **Round 3** |
| VPN: remote access with WireGuard (QR codes) and site-to-site | **Round 4** |
| Intrusion prevention and application control (open-source engines) | **Round 5** |
| Several machines awake at once (needed for machine-to-machine traffic between *running* machines) | **Planned after the rounds**; today one machine is awake at a time, so same-zone and cross-zone rules are written and tested but only one machine runs |
| TLS/SSL inspection (DPI-SSL) | Not copied: it breaks encryption by design, against what VMOS is for |
| Capture ATP (cloud sandbox), SonicWall's signature feeds and content-filter database | Not copied: they are licensed services. Open-source replacements are planned where they exist |
| High availability pairs | Not copied: VMOS is one server |

## Things to know

* **The server's own firewall** (ufw, for example) is separate. VMOS only controls traffic *between* machines, zones, the local network and the Internet,
  plus the few things machines may ask of the server (addresses, names, ping). It does not open ports to the outside; for a published service from the Internet,
  your router must pass the port on to this server.
* **Machines frozen before the update** keep their old network card; they need one normal restart (not a resume) to get the new one.
* **Upgrading** replaces the old `vmos-net` service by `vmos-fw` and `vmos-dns`. The installer does this and removes the old rules. With **no policy saved**, VMOS behaves exactly as before:
  machines reach the Internet and nothing else.
* **If the helper is stopped**, the last applied ruleset stays in force. A change then fails after about 20 seconds with a message, and nothing is changed (`systemctl status vmos-fw`).
* **ufw and forwarding.** If Ubuntu's firewall (ufw) is on with its default of dropping forwarded traffic, it also drops your machines' network, because both filters have to
  agree. The installer prints the one-line fix when it sees this (`DEFAULT_FORWARD_POLICY="ACCEPT"` in `/etc/default/ufw`, then `sudo ufw reload`). That was not testable in the build environment.
* The Overview banner says when machine networking is off (`VMOS_NET=none`): rules are saved but not enforced.
