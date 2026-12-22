title: Roles
group: People and access
lead: A role decides what a person gets: their kind of access, their machine, their limits and what they can reach on the network.

![Roles](shot:14-roles)

Reached from the [Developers](topic:developers) page (admin password), as one of the cards on it, rather than its own place in the menu.

Built-in roles can be edited but not removed. You can add your own.

## Make or change a role

1. Press **New role**, or **Edit** on an existing one. You type the admin password to save.
2. Fill in:
    * **Role name** (lowercase letters, digits and dashes; cannot be changed later) and **Display name**.
    * **Kind of person**: **Person** (uses their own machine), **Administrator** (signs in to the console) or **Auditor** (reads the activity log, cannot open any machine).
    * **Machine to build**: **None**, **A copy of a template** (choose the template), or **Browser only (locked-down kiosk)**.
    * **Memory (GB)** and **CPUs** for the machine (0 means the template's own).
    * **Lock after idle (minutes)** and **Longest session (hours)** (0 means the system's setting).
3. Press **Save** (or **Create role**).

![Editing a role](shot:15-role-edit)

!!! note "What is applied today"
    Applied now: the kind of person, the machine built, its size, the idle lock and the longest session, and the network settings below. **Software** and **folders** are recorded on the role but not installed or mounted into machines yet.

## Browser only (kiosk)

People in a kiosk role get a full-screen browser with bookmarks and nothing else: no address bar, no tabs and no way out to the system underneath. Lock, Sign out and Shut down stay in the bar above the screen.

1. Under **Web sites people can be given**, type one per line as `Name | address`.
2. Optionally tick **Only these sites** to refuse every other address. A site often sends people through another address (office.com goes on to m365.cloud.microsoft). If someone sees "That site isn't available here", add the address they were sent to.
3. The kiosk machine needs its disc. On the server run `sudo ./tools/kiosk/build.sh` (10 to 20 minutes), or upload `VMOS-Kiosk-Browser.iso` in the image library. The role page tells you when it exists.

## The Network box

The **Network** part of a role turns into locked firewall rules (see [Access rules](topic:net-rules)): the zone the person's machine lives in, how much of the Internet it may reach (follow the zone, everything, web only, none), who it may talk to (own role only, anyone in the zone, nobody) and extra addresses and services it may reach. **Remote access (VPN)** says what a person's VPN device may reach (see [VPN](topic:net-vpn)).

## Remove a role

Press **Remove**. People still in the role must be moved first. Nothing else is touched.
