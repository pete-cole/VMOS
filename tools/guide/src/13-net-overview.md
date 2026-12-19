title: Share & network: Overview
group: Share & network
lead: How the firewall works in one minute, and a seven-step way to try it.

![Share & network: Overview](shot:30-net-overview)

**Share & network** is the firewall. Machines live in **zones**: separate networks, each with its own address range. **Rules** say who may talk to whom. **Anything you have not allowed is blocked.** Every change needs your admin password (or an open [admin window](topic:windows)) and can be undone from [History](topic:net-history).

The tabs across the top are the sections. Each has its own page in this guide:

| Tab | What it is for | Guide page |
|---|---|---|
| Start here | Say what you are trying to do; Yado One asks, shows and checks | [Start here](topic:net-start) |
| My set-ups | Change, test, switch off or remove what Start here made | [My set-ups](topic:net-setups) |
| Outside computers | Let computers outside Yado One sign in to Active Directory | [Outside computers](topic:net-outside) |
| Seclusion | Cut off computers outside Yado One that are not kept up to date, and fix them | [Seclusion](topic:net-seclusion) |
| Overview | Zones at a glance, name servers | this page |
| Zones | Create and edit separate networks | [Zones](topic:net-zones) |
| Access rules | Allow or block traffic between zones | [Access rules](topic:net-rules) |
| Publish | Let someone outside reach one service | [Publish](topic:net-publish) |
| Objects | Named addresses, services and schedules | [Objects](topic:net-objects) |
| Addresses & names | Machine addresses, local names | [Addresses & names](topic:net-names) |
| Speed limits | Cap download and upload speed | [Speed limits](topic:net-limits) |
| Web filtering | Block categories of websites | [Web filtering](topic:net-filter) |
| Threat blocking | Known attackers, countries, floods | [Threat blocking](topic:net-threat) |
| VPN | Let people connect from outside, join offices | [VPN](topic:net-vpn) |
| Test | Ask what the firewall would do | [Test](topic:net-test) |
| Connections | What machines are talking to now | [Connections](topic:net-connections) |
| History | The last 30 versions, and a way back | [History](topic:net-history) |
| Files & windows | Send a file, open a short window | [Files & windows](topic:net-files) |

## What you see on the Overview tab

* The three fixed places that always exist: **the Internet**, **your local network** and **this computer** (the Yado One server).
* One card for each **zone**: its network, which machines are in it, whether they may talk to each other, and where they can reach. **See rules** shows the rules for that zone. **Move** pins one machine to another zone (the machine must be asleep).
* Three tiles: rules you made, port forwards and address sharing, and when the settings were last applied.
* **Name servers machines use.** Machines ask the Yado One server to look up website names, and it asks these. Type new ones separated by commas and press **Save** (admin password).

!!! note "Orange or red notes at the top"
    *Rules are saved but not enforced* means machine networking is off on this server (`VMOS_NET=none`): everything still works as a preview and **Test** shows what would happen. *The last change could not be applied* means the firewall kept its previous settings; press **Try again** or read the reason.

## The order the firewall judges traffic

The first match wins. If nothing matches, the traffic is blocked.

1. Rules you made, top to bottom.
2. Rules made from [roles](topic:roles).
3. Built-in rules (for example "Machines may use the Internet") and the rules behind your port forwards.
4. Everything else: blocked.

## Try the firewall

A safe way to see it work. About ten minutes.

1. Open **Zones** and press **New zone**. Name it *Guests* and keep the suggested network. **Untick** *Give this zone Internet access*, so there is something to allow later. Press **Create zone** (admin password).
2. Open **Overview**, find a machine card and press **Move**. Put the machine in *Guests*. The machine must be asleep.
3. Open **Test**. Under **From** choose that machine. Under **To** keep *An address I'll type* and the pre-filled web address, keep **TCP** and port **443**, then press **Try it**. It says **Blocked**: no rule allows it.
4. Open **Access rules** and press **Add rule**. From zone *Guests*, to zone *Internet*, service *Web*, **Allow**. Press **Add rule** and type the admin password.
5. Run the same test again. Now it says **Allowed**, and names the rule that allowed it.
6. Open **History**. Press **Go back to this** on the line below the one you just made (the one before your rule). The rule disappears. Nothing is lost: going back is itself a change in the list, so you can come forward again.
7. Press the **✦** button in the top bar and choose the *Share & network* tour for a three-minute walk through the screen.

!!! tip "Machines in the same zone"
    By default machines in one zone can talk to each other. Turn that off on the zone for strict separation, then open single doors with rules.
