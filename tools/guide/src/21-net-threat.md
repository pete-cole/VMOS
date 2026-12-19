title: Share & network: Threat blocking
group: Share & network
lead: Keep known attackers out, cut off whole countries if you need to, and stop floods and scans.

![Threat blocking](shot:41-threat)

Threat blocking judges traffic between your machines and the Internet, **before your access rules see it**, and never judges your local network. It does not cover the Yado One server's own ports (use the server's own firewall for those), and it cannot see inside encrypted traffic.

The page has four parts. Each is safe to turn on step by step.

## Known attackers

Public lists of addresses that scan, attack or run botnets, refreshed automatically every few hours. Addresses of your own network, this server and your name servers are never blocked, whatever a list says.

1. For each list, tick what it should do:
    * **Stop machines reaching them**: stops an infected machine reporting to its controller.
    * **Stop them reaching your published services**: blocks those addresses from connecting to what you [publish](topic:net-publish).
2. Save with the admin password.
3. Press **Update now** to download the lists again straight away. Each list shows how many addresses it holds and when it was updated.

## Countries

Stop traffic to or from whole countries, using the public registry lists of which networks belong to which country.

1. Choose the mode: **block the countries you pick**, or **Allow only these countries**.
2. Choose where to apply it: **Judge connections from my machines** (where a machine is going) and **Judge connections to my published services** (where a visitor comes from).
3. Tick the countries. **Show only the ones I picked** shortens the list. The page shows how many address blocks that is.
4. Press **Update country lists** the first time, and save with the admin password.

!!! warning "Allow-only is strong"
    Everything outside the chosen countries is cut off, including websites served from abroad, which is most of the Internet. Your local network and name servers are never blocked, and you can list more exceptions.

A country here means where the address block was **registered**, not where a server stands. Content networks and VPN services can sit elsewhere.

## Never block these addresses

A partner, a branch office or a service you rely on. They skip the lists and the countries, and flood protection does not quarantine them when they connect to your published services.

1. Type an address (`203.0.113.7`), a network (`203.0.113.0/24`) or a range (`203.0.113.5-203.0.113.20`), or pick a saved one.
2. Press **Add**. Save with the admin password.

## Flood protection

Stops a machine that has been taken over, or an outsider, from scanning or flooding. Whoever goes over a limit is put in **quarantine**: all their traffic is dropped for a while, and quarantine lifts by itself.

1. Press **Edit** on the flood-protection box.
2. Set the limits (the allowed range is shown under each): new connections a machine may start, connections a machine may hold open, new connections one outside address may start towards your published services, and pings from one address.
3. Set **How long an address stays cut off**. Zero only drops the excess and quarantines nobody.
4. Save with the admin password.

Anything currently in quarantine is listed. Press **Release** to let it back in.

!!! note
    This stops floods of new connections and pings. It cannot absorb a flood big enough to fill your Internet line; only your provider can.

## Check an address

Type an address and press **Check**. It says whether threat blocking would stop it, and why: which list, which country, which exception.

If something is blocked that should not be, add it under *Never block these addresses*.
