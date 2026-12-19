title: Share & network: Addresses & names
group: Share & network
lead: Choose a machine's fixed address, give names to equipment, and send company domains to the right name server.

![Addresses & names](shot:38-names)

Yado One hands every machine **one fixed address** in its zone (a DHCP reservation), so rules about a machine never go stale. Machines cannot use any other address.

## Choose a machine's address

1. Make sure the machine is **asleep** (frozen or switched off). It is given its address when it starts.
2. In the *Machine addresses* table (machine, zone, address, now, speed limit) press **Change address** on the machine's row. The **Now** column says *chosen* (you set it) or *automatic* (Yado One picked the next free address).
3. Type a free address inside the machine's zone. The last four addresses of every zone are kept for web filtering and cannot be used.
4. Save with the admin password.
5. To go back to an automatic address, press **Use an automatic address instead**, or save with the box empty.

Handy for a server that others point at.

## Names for equipment

Give a name to a printer, server or any address, and every machine can use it.

1. Press **New name** in the *Names for equipment* box.
2. Type a **Name**: one word such as `files`, or a full name such as `intranet.example.com`. Letters, digits and dashes.
3. Type the **Address it stands for**, for example `192.168.1.20`.
4. Save with the admin password.

The name now works inside every machine. Machine names themselves are **not** shared between zones on purpose: a machine can look up only the names you list here.

## Name servers for company domains

Send questions about one domain to a particular name server, for example your office's directory server for `corp.example.com`. Everything else goes to the usual name servers.

1. Press **New domain** in the *Name servers for company domains* box.
2. Type the **Domain**. It includes everything under it, such as `app.corp.example.com`.
3. Type the **Name server to ask**: its IPv4 address. It must be reachable from this computer.
4. Save with the admin password.

The usual name servers machines use are on the [Overview](topic:net-overview) tab.
