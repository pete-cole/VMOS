# The VMOS firewall (Share & network)

VMOS machines live in **zones**, which are separate networks, and **rules** decide who may talk to whom. Everything is on one screen,
*Share & network*, and every change needs your admin password.

A three-minute tour of the screen is behind the ✦ button at the top.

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

## Network services (Round 2)

*Share & network → Addresses & names*

* **Choose a machine's address.** The machine must be asleep; the address must be inside the machine's zone, free, and outside the last four addresses of the zone (those belong to the web filter, below).
* **Local names.** A name you choose can point at an address (`nas.home` → 192.168.1.20). Machines ask the server for it; the names of VMOS machines themselves are **not** published, so one zone cannot learn what is in another.
* **Forward a domain.** Questions about one domain (`corp.example`) go to the DNS server you name instead of the usual one.

*Share & network → Speed limits*

* A **speed class** has a download speed, an upload speed, or both. Assign it to one machine, a role, a zone or everyone; the most specific assignment wins (machine, then role, then zone, then everyone).
* Download is shaped on the machine's port (a token-bucket filter); upload is **policed**: traffic above the limit is dropped, and the sender's own slowdown does the rest. Policing allows about a second of burst, so measure after the first couple of seconds.
* If a limit cannot be applied, the change is undone, and a limited machine does not start rather than run unlimited.

## Web filtering: what it does and does not do

*Share & network → Web filtering.* A **profile** says who is filtered (machines, roles, zones or everyone; each machine is in at most one profile, at most 4 profiles), which categories are blocked, plus your own allow and block lists, optional safe search, and an optional schedule.

How it works: each profile has its own small DNS server (dnsmasq) listening on a reserved address in every zone (the last four addresses of the zone). Machines in a profile are told to use it through DHCP.
*Force* makes it mandatory: other DNS (port 53) from those machines is redirected to the profile's server and DNS-over-TLS (port 853) is dropped. A blocked name is answered with `0.0.0.0`.

The category lists are **The Block List Project** (public domain, Unlicense), downloaded by the VMOS service from GitHub on first use and refreshed after 7 days, or on *Update*. The root helper re-reads and re-checks every line of every list itself; a list can only ever add blocked names.
The lists are big (malware 72 MB, porn 26 MB, abuse 13 MB; the server holds about 105 bytes of memory per name, and a profile may hold up to 4 million names).

What it cannot do, so you are not surprised:

* **Names only.** It blocks the *name* a machine looks up. It cannot see the page address (`/path`), the content, or what an encrypted connection says.
* **Exact names.** The lists name exact sites (`ads.example.com` is blocked, `example.com` is not). Your own block list does cover subdomains; your allow list wins over a category.
* **It can be bypassed** by a program that has an address built in, an encrypted DNS service reached over HTTPS (DoH), or a VPN inside the machine. *Force* closes ordinary DNS and DoT only. Closing the rest needs deep inspection (Round 5).
* **Safe search is partial**: Google (32 country sites), Bing, DuckDuckGo, YouTube restricted mode. Other search engines are not changed.
* **No query log or counters yet.** *Check a website* tells you what a profile would do with a name.
* Not copied: SonicWall's rated, licensed content database (it is a paid service).

## Threat blocking: what it does and does not do

*Share & network → Threat blocking.* Three protections, each with its own switch, and one list of addresses that are never blocked.

* **Known attackers.** Public lists of addresses that scan, attack or run botnets, downloaded by the VMOS service and refreshed on their own (attackers every 6 hours, anonymizers every 12). *Stop machines reaching them* protects against an infected machine calling home; *Stop them reaching your published services* keeps them away from whatever you publish.
* **Countries.** Block chosen countries, or allow *only* chosen countries, in either direction. Each country's address blocks are downloaded once and refreshed weekly.
* **Flood protection.** Off, Standard, Strict or Custom limits on how many new connections a machine may start per second, how many connections it may hold open, how fast pings may arrive, and how many new connections one outside address may open towards your published services. A machine or outside address that goes over the limit is put in **quarantine** for a number of minutes (all of its traffic is dropped); *Release* in the list of quarantined addresses lets it out again straight away. Quarantine survives other firewall changes.
* **Never block.** Addresses (a saved address, a single address, a range or a network) that no list, country or flood limit may ever touch. The name servers machines are told to use are always on it, because nothing can look up an address without them.

How it is enforced: its own nftables table, `inet vmosthreat`, evaluated **before** your access rules. It is separate on purpose: changing an access rule never touches it, and a change to it never touches your rules. Replies to connections that were allowed are never judged; only the first packet of a connection is. Private, local, shared (carrier-grade NAT), link-local and multicast addresses are never judged at all.

The lists, with their licences:

| List | Source | Licence |
|---|---|---|
| Most-reported / Reported attackers | `stamparm/ipsum` (levels 5 and 3) on GitHub | Unlicense (public domain) |
| Banking-trojan servers | abuse.ch Feodo Tracker | CC0 |
| Tor exit nodes | The Tor Project's bulk exit list | published for this use |
| Countries | `ipverse/country-ip-blocks` on GitHub (address blocks registered to each country) | published for this use |

The service downloads over HTTPS only. Every line is checked as it arrives (IPv4 only, strict network notation, nothing that overlaps a private or reserved range, nothing bigger than 1/32 of the Internet) and the root helper re-checks every line again when it reads the file, so a damaged or hostile list can at worst be short or wrong; text from a list is never used as configuration. A list that fails to download keeps its previous copy. A list that downloads but has no usable addresses is treated as a failure, so a broken download never empties your protection. The whole table is limited to 600,000 address blocks; choosing too many countries is refused with a message that says so.

What it cannot do, so you are not surprised:

* **Traffic between machines and the outside world only.** It judges what VMOS forwards between machines and the Internet (and what reaches your published services). The VMOS server's own ports are not covered here (the server's own firewall, for example `ufw`, is separate), except that machines flooding the server's own addresses are rate-limited and quarantined too.
* **A country is where an address block is registered, not where a person is.** Content networks, VPN services and companies with offices in several countries can all sit behind a different country's address blocks. Use *Check an address* to see what would happen to one address and why.
* **Spoofed floods.** An attacker who forges the source address of a flood can get an innocent outside address quarantined, and can only be stopped further upstream. Use *Never block* for partners and branch offices.
* **No port-scan detection, no SYN proxy.** Flood protection limits rates and counts; it does not recognize a slow scan, and it cannot absorb a flood that fills your Internet line before it reaches the server.
* **Lists are a moving target.** An address that is new, or not yet reported, is not on any list. These lists are a good extra layer, not an intrusion prevention system (Round 5).
* The feeds from abuse.ch and the Tor Project were wired up from their published addresses and formats but could not be download-tested in the build environment (the ipsum and country lists were, live). If one of them ever fails you will see the reason next to it on the screen, and the others keep working.
* Not copied: SonicWall's licensed Botnet and Geo-IP service (a paid feed) and its Capture Threat Network; these are replaced by the open lists above.

## VPN: what it does and does not do

*Share & network → VPN.* WireGuard, in two forms. Both are ordinary **zones** to the access rules, so the same grid, sentences, test page and history apply.

* **Remote access.** The zone *VPN users*. Switch it on, say which name or address people connect to (for example `vpn.example.com`) and press *Add a device*: VMOS makes a key pair for that device, gives it an address, and shows a **QR code** (phone) and a downloadable file (laptop) **once**. Nothing else keeps the device's private key: it is not in the policy, the history, the audit log or the stored index, and the answer that carries it is marked `no-store`. *New key* replaces a lost phone's key; the old file stops working at once.
* **What a person may reach follows their role.** *Roles → Network → Remote access (VPN)* says, per role: nothing, their own machine only, or every machine in the role's zone; which service (for example only remote desktop); and how much of the Internet they get through the VPN (none, web only, everything). The firewall makes the rules for each person who has a device: *Role staff: alice reaches their own machine by VPN*. A device is switched off automatically the moment its person is disabled or removed, without the device being forgotten. A device that belongs to nobody gets nothing from roles; add an access rule if it should reach something. A rule can also name one person's devices (*A person's VPN devices* in the address list).
* **Nothing else is open.** VPN users cannot reach each other (switch *Devices may talk to each other* on to change that), cannot reach the server (except ping and the VMOS sign-in page, each with its own switch), and cannot reach machines or the Internet beyond what their role or a rule gives them. Anything not allowed is dropped like everywhere else.
* **Site tunnels.** *Add a site tunnel* joins this server to another office: give it a name, the other site's private networks and its public key; you are shown our public key and the text to give the other end (it holds no secrets). Each tunnel is a zone of its own named after the site: nothing passes until you add an access rule between that zone and another. Up to 8 tunnels, each on its own UDP port.
* **Keys.** The server's private keys (one for remote access, one per tunnel) are made on first use and stored in the encrypted index, never in the policy. They reach the root helper in the memory-only hand-over folder and go to `wg syncconf` through standard input, never on a command line or in a file. Error messages are scrubbed of anything that looks like a key. *Make a new key* rotates one; devices (or the other site) need the new public key.
* **How it is enforced.** The helper creates the interface `vmos-wg` (and `vs-<site>` per tunnel), loads the peers, sets the address and MTU (1420) and routes the other site's networks. An interface that is no longer wanted is removed, but only ours: an interface you made yourself (for example `wg0`) is never touched. The interfaces are counted as *inside* (like machine zones) by the default-deny rule and by threat blocking. People who browse through the VPN leave from the server's own address.

What it cannot do, so you are not surprised:

* **What ran on real WireGuard, and what did not.** The sandbox these rounds were built in has a kernel without WireGuard, so the tunnel itself was first run on an Ubuntu 22.04 server (10 December 2026): `tests/test_fw_vpn_wg.py` passed there. It checks that our keys are the keys `wg` makes; that the helper creates the real server interface with the right key, peer, address and port; that the file the screen gives a device loads through `wg-quick` and `wg`; that the device's handshake happens and its own machine (and nothing else) is reachable through the firewall rules; and that a device switched off stops working. Before that, and still for everything else: the compiled rules were tested with real packets (a veth interface named like ours, with the helper running its real `ip` commands), the helper's logic against a recorded `ip`/`wg`, key generation against the RFC 7748 test vector, and the screens in a browser. **Not run:** a site-to-site tunnel against a real second WireGuard, and a real phone or laptop app over the Internet. Treat those first connections as the real test. To repeat the real-WireGuard test: `sudo /opt/vmos/venv/bin/pip install pytest httpx` then `sudo /opt/vmos/venv/bin/python -m pytest tests/test_fw_vpn_wg.py -v -rs`.
* **WireGuard only.** It does not speak IPsec, so it cannot connect to a SonicWall's own site-to-site VPN, and there is no L2TP or SSL VPN client. Another WireGuard (a router, another VMOS, a Linux box) is what a site tunnel connects to.
* **No address translation between sites.** The networks at the two ends must be different; overlapping ranges are refused. Traffic from a site arrives with its own addresses.
* **No pre-shared keys.** Each device uses its own key pair; the optional extra layer is not offered.
* **You open the port.** VMOS never opens its UDP port in `ufw` or on your router. If the server is behind a router, forward the port (usually 51820) to it.
* **Names are looked up when the tunnel loads.** A site's address given as a name is resolved when its settings are loaded, not again if its address changes; save the tunnel again (or reapply) after such a change.
* **The device file bakes in the route choice.** *Only my networks* or *Everything* is written into the file when it is made. Change it, then use *New key* on a device to get a file with the new choice. *Everything* sends the Internet through the server and needs a role that gives Internet over the VPN, otherwise the phone has no Internet.
* **The tunnels start after the vault is unlocked**, because the keys live in the encrypted index. After a restart the server's VPN is down until you unlock.
* **A lost private key cannot be recovered**; make a new key for the device.

## The phone app's door (APP page)

Separate from the zones and rules above, `vmos-fw` also keeps one small table, `vmos_phone`, for the VMOS phone app. It touches only TCP traffic to and from the VMOS web port on the Tailscale interface (`tailscale0`): a connection is accepted only from the Tailscale address of a paired phone, in both directions, IPv6 on that port is closed, and with the switch on the APP page off (or no phone paired) the port is closed to everything on Tailscale. One exception, which exists only while a QR code is waiting to be scanned (15 minutes at most, closed again when the code is used or cancelled): the Tailscale addresses of the administrator's own Android phones (same Tailscale account as the server, not yet paired) may also reach that one port, so that an unpaired phone can download the app and pair; the control service still refuses everything there except the install page, the app file and the pairing call. It is built from checked data (an interface name, a port, a list of `100.64.0.0/10` addresses for paired phones and a list of the same kind for the install window), never from text. It is not part of the rule list, cannot be edited from Share & network, and is applied with every other firewall change so that none can undo it. Details are in [`DEPLOY.md`](DEPLOY.md), section 13.

## How it is enforced (so you can trust it)

* A Linux bridge per zone (`vmz-<name>`) and one tap port per machine (`vt<id>`), with a fixed hardware address and a reserved IP address handed out by DHCP.
* nftables, two tables: `bridge vmosfw` (anti-spoofing and zone-internal rules, judged before anything is routed) and `inet vmosfw` (zone-to-zone rules, the server's own
  protection, port forwards and address sharing). Applied as one atomic transaction; a bad ruleset is rejected by `nft -c` first.
* Web filtering adds one more root-side service per active profile (`vmos-dns-filter@<n>.service`), started and stopped by the helper. Threat blocking adds a third table, `inet vmosthreat`, loaded and replaced by the helper on its own. The VPN adds WireGuard interfaces (`vmos-wg`, `vs-<site>`) that the helper creates, configures and removes.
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
| DHCP server | **Done** per zone, with a reserved address per machine and the *Addresses & names* screen to choose a machine's address (the machine must be asleep) |
| DNS: local names, forwarding of chosen domains to chosen servers | **Done** (*Addresses & names*) |
| Bandwidth management | **Done** (*Speed limits*): download and upload limits for a machine, a role, a zone or everyone; see the limits below |
| Content filter (web-address filtering by category, allow and block lists, safe search, schedules) | **Done at the name level** (*Web filtering*): see "Web filtering: what it does and does not do" |
| Anti-spoofing, IPv6 off | **Done** |
| Connection list | **Done** (*Connections*, from the kernel's table) |
| Configuration history and rollback | **Done** |
| Packet logging per rule | Switch is **done**; the logs go to the server's kernel log. A viewer on this screen is **not built yet** |
| Country blocking, auto-updating block lists, flood (DoS) protection | **Done** (*Threat blocking*): see "Threat blocking: what it does and does not do" |
| VPN: remote access with WireGuard (QR codes) and site-to-site | **Done** (*VPN*), WireGuard only: see "VPN: what it does and does not do" (remote access ran on real WireGuard; site-to-site against a real peer has not) |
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
