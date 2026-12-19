title: Share & network: Start here
group: Share & network
lead: Say what you are trying to do. Yado One asks a few plain questions, shows what it will change, checks that it works, and only then changes anything.

![Start here: what are you trying to do?](shot:57-net-start)

**Start here** is the first tab of Share & network. You do not need to know what a zone, a rule or a port forward is. You pick the thing closest to what you want, answer a few questions, and Yado One builds the zones, rules, port forwards and VPN settings for you, from the same parts the other tabs use. Everything it makes can be seen on those tabs, and all of it can be undone.

## How it works

1. **Pick what you are trying to do.** The cards are in groups. The search box finds a card by a word such as *database*, *VPN* or *directory*.
2. **Give it a name.** The first step of every set-up. The name is only for you: it is how you find the set-up again under [My set-ups](topic:net-setups).
3. **Answer the questions.** One short page for each. Every question has a **?** beside it: hover over it, tap it, or tab to it to read what it means. The row of steps at the top shows where you are.
4. **Read what will happen.** Yado One works out the rules and shows them in plain sentences. **Nothing has been changed yet.** It also lists what it will check afterwards, and warns you about anything that could surprise you.
5. **Press “Make it happen”.** This asks for your admin password, because it changes the firewall. The change is made as **one** change: either all of it works or none of it is done, and it is one line in [History](topic:net-history).
6. **See the proof.** Yado One asks the firewall itself whether each connection on the list would be allowed or blocked, and shows a tick for each. This is the same question the [Test](topic:net-test) tab answers.

![Review: what will happen, and what will be checked](shot:58-net-wizard-review)

## The choices

**Give a machine or app access**

* **An app or machine needs the web**: web pages and web services only (ports 80 and 443), or any Internet service. Optionally blocks everything else it could reach, and can put the machine in a zone of its own.
* **An app needs a database**: the app may reach the database on the database's port (MySQL, PostgreSQL, SQL Server or a port you choose), and nothing else may. Yado One can put the database in a zone of its own so that the rule is the only way in.
* **A machine may talk to one other host only**: another Yado One machine, a computer on your local network, or a server on the Internet. Everything else is blocked.
* **A machine must not use the Internet**: blocks the Internet, optionally your local network too, and optionally lets it fetch updates in a short window (weekend nights, or a daily hour).
* **Share files or printers between machines**: Windows file sharing from one machine or zone to another.
* **Let me manage a machine remotely**: Remote Desktop, SSH, VNC or Windows remote management, from the VPN, from your local network (through a port on this server, and only from the computer you name if you like), or from another zone.

**Let people or other computers in**

* **Publish a service to the Internet or my network**: a port forward to a machine, optionally only from one address.
* **Let people connect from outside (VPN)**: turns on WireGuard remote access, says which zones people may reach, and makes the first device with its QR code, shown once. See [VPN](topic:net-vpn) and [the cloud hub](topic:net-cloud-hub) if you have no fixed address.
* **Connect another office or site**: a site-to-site tunnel, with the text to give to the other end.
* **Reach Yado One through a cloud hub (Oracle Cloud)**: opens the cloud hub's own guided set-up on the VPN tab.

**Keep things safe**

* **Create a protected zone**: a separate network for guests, payments or a test lab, with who may come in and what it may reach.
* **Let two groups of machines talk**: one zone to another, for the services you choose.
* **Cut a machine off right now**: pinned block rules at the very top, so nothing can undo them until you release the machine from My set-ups.
* **Block websites**, **Block known bad addresses and countries**, **Limit a machine's speed** and **Test: can this reach that?** open the matching tab.

**Active Directory**

* **Computers outside Yado One need to reach Active Directory**: see [Outside computers](topic:net-outside) and, to keep out the ones that are not kept up to date, [Seclusion](topic:net-seclusion).

**Something else**

* **Something else: build my own**: an allow or block rule between any two places (with a schedule and a counter if you want), a port forward, or Internet sharing for a zone. It asks the same plain questions and shows the same review.

**Change something that already exists**

* Add a phone or laptop to the VPN, change the VPN's settings, move a machine to another zone, or open the full Zones, Access rules or VPN tab. See [My set-ups](topic:net-setups).

## Good to know

* **Rules are judged from the top.** Set-ups keep their rules at the top in a fixed order: the blocks you asked for, then the allows, then the “and nothing else” blocks. That is why “this app may use the database” made later still works next to an earlier “this app may only use the web”.
* **A zone of its own matters.** Machines in the same zone can reach each other whatever the rules say. When a set-up is only meaningful if a machine is kept apart, it offers a zone of its own, and warns you if you decline.
* **Machines are moved only when asleep.** A machine's network connection moves with it. A sleeping machine is moved for you. An awake one is listed as “not moved yet” with what to do.
* **Some things Yado One cannot do for you.** If people must reach this server from the Internet, your router (or your cloud's firewall) must also pass the port. The review says so when it applies.
* **Changing a set-up replaces its rules.** Open it from My set-ups, and the wizard starts with your old answers.
