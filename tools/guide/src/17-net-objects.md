title: Share & network: Objects
group: Share & network
lead: Name an address, a service or a time window once, then use it in any rule.

![Objects](shot:37-objects)

Objects keep rules readable. Instead of typing `192.168.1.20` in five rules, make one object called *File server* and pick it.

There are three kinds, each in its own box on the page.

## Addresses

A name for a machine, a range, a network or a web address.

1. Press **New address** in the *Addresses* box.
2. Type a **Name**, for example *Payroll system*.
3. Choose the **Kind** and give the **Value**:
    * **One address**: a single IP address.
    * **A range**: first and last address separated by a dash.
    * **A network**: an address and size, such as `192.168.1.0/24`.
    * **A web name**: for example `intranet.example.com`. Yado One looks it up again every few minutes, so rules keep working when its address changes.
    * **A group**: tick the **Members**: the addresses it stands for, including *People in the role …*.
4. Add a **Note (optional)** if you like, then save (admin password).

## Services

A service is a kind of traffic: web, file sharing, remote desktop, or ports of your own.

1. Press **New service** in the *Services* box.
2. Type a name, then choose **Ports and protocols** or **A group of services**.
3. For ports, choose the protocol (TCP, UDP, Ping, Any ICMP message or Any protocol) and type ports such as `443`, `8000-8100` or `80,443`. A group allows any of the services you tick.
4. Press **Show the N built-in services** at the bottom of the box to see the ones Yado One already knows (web, mail, file sharing, remote desktop and more). Built-in ones carry a *built in* tag and cannot be changed.

## Schedules

A time window, such as office hours. Outside it a rule that uses it does nothing.

1. Press **New schedule** in the *Schedules* box.
2. Name it (for example *Office hours*), tick the days and give the hours. **Add another window** if the hours differ on other days.
3. If "until" is earlier than "from", the window runs past midnight into the next day.

## Change or remove

**Edit** changes an object, and every rule using it follows. **Remove** asks first. If a rule still uses the object, Yado One tells you which rule and leaves the object in place.
