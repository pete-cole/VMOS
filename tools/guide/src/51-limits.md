title: Known limits
group: Testing
lead: What is not built yet or not tested on real equipment, so nothing surprises you.

## How VMOS works by design

* **Only one machine is awake at a time.** Starting another freezes the first. A person who wants a machine while another is awake waits in line.
* **Private machines cannot be opened by an administrator.** That is the point. If a person forgets their password, only the recovery code (if one was made) helps.
* **Neither password can be recovered.** Keep both safe.

## Not tested on real equipment yet

* **Windows machines** run in the lab but have not been tested on a real Windows install with the helper. Windows 11 needs a TPM and Secure Boot, which VMOS does not provide yet; Windows 10 works.
* **Live vulnerability feeds and real patching** have been tested against stand-ins. Real feeds, real updates and the helper over a real channel need your testing.
* **VPN site tunnels** have not been tried against a real second site. Remote access with the WireGuard app has been tested on a real server.

## Features that are recorded but not applied yet

* On a role, **Software they should have** and **Folders they may reach** are saved but not installed or mounted into machines yet.
* The Browser-only (kiosk) role needs its disc built on the server (`sudo ./tools/kiosk/build.sh`, 10 to 20 minutes) before it works.

## Firewall limits

* Rules cannot control traffic between the Internet and your local network (it does not pass through VMOS), or who reaches the VMOS server from outside. Use the server's own firewall (for example `ufw`) for those.
* **Web filtering** checks names only: it cannot see inside encrypted pages or stop a VPN or proxy. Up to four profiles.
* **Threat blocking** uses public lists, which are not perfect. A country means where an address block was registered. It does not stop a flood big enough to fill your Internet line.
* **Speed limits** are rough shaping, not a guarantee.
* If networking is off (`VMOS_NET=none`), rules are a preview only and nothing is enforced.

## Security limits

* VMOS **does not patch the server it runs on**. It shows the commands.
* Private machines cannot be read from the Security page. Patch their template.
* A weakness can only be matched for programs VMOS recognises. You can teach it a name under [Sources & alerts](topic:sec-sources).

## Report anything else

Use the notes in the [Test plan](topic:testing).
