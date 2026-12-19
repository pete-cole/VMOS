title: Share & network: Test
group: Share & network
lead: Ask the firewall what it would do with a connection, without sending anything.

![Test](shot:43-test)

Test uses your current rules, schedules and port forwards. Nothing is sent and nothing changes, so it is safe to use any time, and it is the first thing to try when something "should" work and does not.

## Ask a question

1. Open **Test**.
2. Under **From**, choose where the connection starts: one of your machines, the Yado One server (on a zone's side), or **An address I'll type**.
3. Under **To**, choose where it goes in the same way. By default it is an address you type, with an Internet web address filled in.
4. Choose the **Kind of traffic**: **TCP**, **UDP** or **Ping**.
5. Type the **Port**, or pick one from **Pick a common service…** (for example web is TCP 443). Ping has no port.
6. Press **Try it**.

## Read the answer

* **Allowed** (green) or **Blocked** (red). Blocked can be *the sender is told* (a Block rule) or silent.
* A sentence explains it, from which zone to which, and **which rule decided**, with a chip showing whether it came from your rules, from a role, was built in, or is a port forward.
* If the connection goes through a port forward or address sharing, a second line says so.
* If nothing allows it: *"No rule allows this, so it's blocked. Add one on the Access rules tab."*

Then go to [Access rules](topic:net-rules), make the change and run the same test again.
