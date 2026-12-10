title: Security: Activity log
group: Security and Vulnerabilities
lead: A tamper-proof record of every unlock, machine start, approval and refusal.

![Activity log](shot:61-vuln-log)

Every unlock, machine start, approval and refusal is recorded in a chain, where each entry is tied to the one before it. If anyone alters an entry, the chain shows it.

## Read the log

1. Open **Activity log** and press **Show activity**. Reading it needs your **admin password**.
2. Entries read in plain words, newest first: *Machine "Docs" created*, *Admin approved sending a file between machines*, *Wrong admin password while …*, *Restore point made for …*, *Network window opened to …*.

## Check it has not been changed

When the log loads, the page also checks the chain and says either **Log is intact: no entry has been altered**, or **Tampering detected at entry N**.

## Who can see it

Administrators open it here. A person whose role is **Auditor** signs in at the portal and sees only this log: they cannot open any machine. See [Roles](topic:roles).
