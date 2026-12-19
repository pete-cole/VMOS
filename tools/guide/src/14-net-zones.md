title: Share & network: Zones
group: Share & network
lead: A zone is a separate network, like a VLAN. Create one, edit it, or remove it.

![Zones](shot:32-zones)

Each zone has its own address range, and the Yado One server is the gateway inside it. Machines in different zones cannot talk unless a rule allows it. Which zone a machine joins is decided by its person's [role](topic:roles); the **Overview** tab can pin one machine to another zone.

The table shows each zone's name, network, whether its machines may talk to each other, whether addresses are given automatically (DHCP) and how many machines are in it.

## Create a zone

1. Press **New zone**.
2. Type a **Name** (for example *Finance*). The **Short name** fills in; it cannot be changed later.
3. Check the **Network**. Yado One suggests a private range. It must be a private range from /20 to /28; Yado One takes the first address as its own. A **Note (optional)** is there for your own reminder.
4. Choose the settings:
    * **Machines in this zone may talk to each other**. Turn off for strict separation.
    * **Give this zone Internet access**. Adds one rule and address sharing. You can change both later.
    * **Give machines their addresses automatically (DHCP)**.
    * **Let machines use the server for name lookups (DNS)** and **ping the server**.
    * **Stop machines from using addresses that aren't theirs**. Leave on unless a machine must act as a router.
5. Press **Create zone** and type the admin password.

![The new-zone box](shot:31-zone-new)

## Edit or remove

* **Edit** changes the settings. Changing the network gives machines new addresses the next time they start.
* **Remove** works only when the zone has no machines, and no rule or port forward still uses it. Move the machines out first.

## Good to know

* Anti-spoofing is on by default: a machine cannot use an address or hardware address that is not its own, and IPv6 is blocked.
* Three fixed places (*Internet*, *Local network*, *Yado One server*) always exist in rules. They are not zones, so you cannot edit or remove them.
