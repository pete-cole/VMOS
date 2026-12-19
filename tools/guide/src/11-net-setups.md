title: Share & network: My set-ups
group: Share & network
lead: Everything Start here made, with a friendly way to change it, test it again, switch it off or remove it, and the ways to change a firewall or VPN that already exists.

![My set-ups](shot:60-net-setups)

## Change my firewall or VPN

The top card is for things that already exist. Each one asks the same plain questions as Start here:

* **Add a phone or laptop to the VPN**: one more device, with its file and QR code (shown once).
* **Change the VPN settings**: switch remote access on or off, change the address people connect to, the port, and whether everything goes through the VPN. If you change the address or the port, devices that are already set up need a new file; Yado One tells you so.
* **Move a machine to another zone**: the machine must be asleep.
* **Edit zones and networks directly**, **Edit access rules directly** and **See, switch off or replace VPN devices** open the full tabs for people who want every setting.

## My set-ups

Each set-up you made on [Start here](topic:net-start) is a card:

* **What it does**, in the same sentences as the review, and the zone it made, with how many machines are in it.
* **Change** opens the wizard with your old answers filled in. Yado One builds the new version and replaces the old rules. A zone the set-up made is kept (with the machines in it), not made again.
* **Test it again** asks the firewall the same questions as after the change and shows a tick or a warning for each. Use it after changing something elsewhere.
* **Switch off** and **Switch on** keep the rules but stop them from doing anything. Switching off a “cut off” set-up releases the machine.
* **Remove** takes away the set-up's rules, port forwards and addresses. **Zones it made, machines, VPN devices and the VPN's settings stay as they are.** You can go back from [History](topic:net-history).

## Good to know

* Every set-up, change, switch and removal is one line in History, with the admin password asked first.
* A rule you edit by hand on the Access rules tab is still part of its set-up. Changing the set-up from here replaces it with the wizard's version.
