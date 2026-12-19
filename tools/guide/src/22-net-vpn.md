title: Share & network: VPN
group: Share & network
lead: Let people reach their machine from outside with the free WireGuard app, and join this server to another office.

![VPN](shot:42-vpn-on)

There are two parts on this tab: **Remote access** (phones and laptops connecting to this server) and **Site tunnels** (joining another office or network).

!!! note "Orange or red notes at the top"
    *WireGuard is not installed on this server* means nothing can connect yet. Run `sudo apt install wireguard-tools`, then press **Save** again (the installer does this for you). *Saved but not running* means machine networking is switched off on this server, so settings work only as a preview.

## Before you start

* Open **UDP port 51820** (or the port you choose) on the server's own firewall, for example `sudo ufw allow 51820/udp`, and forward it from your router to this server. **Yado One opens nothing on the outside by itself.**
* Tunnels start only after the vault is unlocked.

## Switch on remote access

1. Tick **Let people connect from outside**.
2. Under **Name or address people connect to**, type how the server is seen from outside, for example `vpn.example.com` or its public address.
3. Check the **UDP port** (1024 to 65535) and the **Tunnel network** for devices. The server takes the first address; the network must not overlap a zone. The tunnel network is fixed while devices exist: remove them first to change it.
4. Optionally list up to three **DNS servers for devices**, comma separated.
5. Choose **what a device sends through the tunnel**: *Only my networks* (the rest of the phone's traffic goes the normal way) or *Everything* (the Internet goes through this server, and needs a role that gives Internet over the VPN).
6. Tick the options you want: **Devices may talk to each other**, **Devices may ping the server**, **Devices may open the Yado One sign-in page** (so people can open their machine over the VPN; nothing else of the server is reachable unless you add a rule).
7. Press **Save** and type the admin password.

## Add a device

One device per phone or laptop. A device is switched off automatically when its person can no longer sign in.

1. Press **Add a device**.
2. Give it a **name** (for example *Anna's phone*) and choose the **person** it belongs to. A device that belongs to nobody gets no access from roles: add a rule if it should reach something.
3. Save with the admin password.
4. Yado One shows the device's **QR code** and a file. **This is the only time the key is shown.** Yado One does not keep it, and whoever has the file or picture can connect as this device, so do not send it by e-mail or leave it on a shared screen.
5. **Phone:** open the WireGuard app, tap **+**, then **Scan from QR code**. **Laptop:** press **Download file** and choose **Import tunnel(s) from file** in the WireGuard app.

![The device list](shot:49-vpn-devices)

![Adding a device](shot:47-vpn-add-device)

![The device's file and QR code](shot:48-vpn-device-file)

What the person can reach is decided by their [role](topic:roles) (Roles, Network, Remote access): *Their own machine* or *Every machine in the zone*. You can also write rules for VPN users in [Access rules](topic:net-rules).

## Manage devices

| Button | What it does |
|---|---|
| Toggle | Switches the device on or off. Off: it cannot connect, and it stays in the list. |
| **New key** | Use for a lost or replaced phone. The old file stops working the moment you approve; the new QR code is shown once. |
| **Remove** | The device can no longer connect. Its file and QR code become useless. |
| **Make a new key** (server) | Only if you think the server key leaked. Every device file made so far stops working and each device needs **New key**. |

Each device shows when it last connected and how much data it moved.

## Join another office (site tunnel)

A tunnel joins this server to another office's WireGuard (another Yado One, a router, a Linux box). Traffic between the two sites is then judged by your [access rules](topic:net-rules) like traffic between any two zones: **nothing passes until you add a rule**. The addresses at the two sites must be different, because there is no address translation between them.

1. Press **Add a site tunnel**.
2. Name it (for example *Head office*).
3. Paste **their public key** (44 characters ending in `=`). The other site's WireGuard shows it (`wg show`, or the router's WireGuard page).
4. Fill **Networks at the other site**, one per line (for example `192.168.50.0/24`). They must not overlap your zones or each other.
5. If you connect out to them, fill **Their address** (`host:port`). Leave it empty if only they connect to you. Keep **25** as the keepalive through home routers.
6. Save with the admin password.
7. Press **Settings for the other site**. Give that text to whoever runs the other end. It holds no secret: our public key and what to route to us. **Copy text** copies it.
8. Add an access rule from the tunnel's zone to a zone of yours (and back), so traffic is allowed.

Each tunnel shows whether it is connected, when it was last seen and the data moved. It can be switched off, edited, given a **New key** or removed.

## Reach Yado One from a phone without opening your router

The **Cloud hub** card at the bottom of this tab prepares a small relay on a cloud machine for the **Yado One VPN** phone app, so a phone can reach Yado One without Tailscale and without opening your router. See [Cloud hub](topic:net-cloud-hub) and [Phone app](topic:phone-app).
