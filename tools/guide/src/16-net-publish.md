title: Share & network: Publish
group: Share & network
lead: Let someone outside reach one service on one machine, such as a web site or remote desktop.

![Publish](shot:35-publish)

Zones use private addresses, so by default nothing outside a zone can reach a machine inside it. **Publish** makes one door: a connection to the server's address and a port is passed on to one service on one machine. **The access rule for it is made for you.**

The page has two parts:

* **Published services** (port forwards): each row says, in a sentence, what is passed on to where, with a toggle, **Edit** and a bin icon.
* **Sharing the server's address** (address sharing): zones borrow the server's address on the way out. A zone with Internet access has this set up automatically.

## Publish a service

1. Press **Publish a service**.
2. Give it a **Name**, for example *Web site*.
3. Under **Machine to reach**, choose the machine the service runs on.
4. Under **Service people ask for**, choose what they connect to (web, remote desktop, file sharing, or a saved service). The port people connect to on the server's address comes from it.
5. Leave **Port on the machine** empty when the machine listens on the same port. A different machine port works only with a service that has one port.
6. Under **Reachable from**, choose **The Internet**, **The local network** or **Both**.
7. Optionally limit it with **Only from this address**, so only that address, range or network may connect.
8. Leave **Also make the access rule for it** ticked. Turn it off only if you want to write the rule yourself.
9. Press **Publish** and type the admin password.

![A new published service](shot:36-publish-new)

!!! warning "Your router must pass the port on"
    People connect to the server's own address and port. If they come from the Internet, your router has to forward that port to this server. Yado One never changes your router or the server's own firewall.

## Share the server's address

A zone with Internet access has this set up already. Use it for another zone, or to make a zone appear on the Internet as one fixed address.

1. In the *Sharing the server's address* box press **Add**. The box that opens is called *Share an address*.
2. Give it a **Name**, for example *Finance shares the server's address*.
3. Under **How**, choose **Share the server's address** (zones borrow the server's own address on the way out) or **Appear as a fixed address** (then fill in **Appear as**: one of the server's own addresses).
4. Under **Machines in**, choose the zone, and optionally **Only from this address**.
5. Press **Add** and type the admin password.

## Change or remove

* Switch a published service on or off with its toggle.
* **Edit** changes it. The **bin** icon closes the door, and its access rule goes with it.
* Removing address sharing stops machines in that zone reaching outside networks this way. You can go back from [History](topic:net-history).

Check the result with [Test](topic:net-test): it understands port forwards.
