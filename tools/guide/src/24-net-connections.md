title: Share & network: Connections
group: Share & network
lead: See what your machines are talking to right now.

![Connections](shot:44-connections)

A live list read straight from the server's connection table. It refreshes every few seconds, and shows the connections that machines have open.

## Read the table

| Column | Meaning |
|---|---|
| **From** | The machine that opened the connection. |
| **To** | The address it is talking to. |
| **Kind** | TCP, UDP or ping. |
| **Port** | The service port on the far side (443 is web, 22 is remote login, 3389 is remote desktop). |
| **State** | Whether it is established, closing and so on. |

If it says *No connections from machines right now*, the awake machine is idle, or no machine is awake.

## Use it to

* **Confirm a rule works.** After you allow something, start it in the machine and see it appear here.
* **Find a surprise.** A machine talking to an address you do not know is worth a look. Check the address with [Threat blocking](topic:net-threat), and block it with an [access rule](topic:net-rules).
* **Learn what a program needs.** Run it, watch the ports, then write a rule for exactly those.

Only connections that pass through Yado One appear. Machines sealed in the vault have no connections.
