title: Share & network: Speed limits
group: Share & network
lead: Cap how fast a machine, a role, a zone or everyone can download and upload.

![Speed limits](shot:39-limits)

**Download** is what a machine receives. **Upload** is what it sends. A limit applies to everything the machine does through Yado One: the Internet, your local network and other machines. Downloads are paced smoothly. Uploads over the limit are dropped, so the speed settles around the limit after a few seconds.

## Make a limit, then give it to someone

1. In the *Speed limits* box press **New limit** and give it a name such as *Office desks*.
2. Enter a download speed, an upload speed, or both, in Mbit/s. Tick **No limit** for a direction you do not want to cap. For scale, 1 Mbit/s is about 125 kilobytes per second, and a fast home connection is around 100 Mbit/s.
3. Save with the admin password. A limit does nothing until it is given to someone.
4. In the *Who gets which limit* box press **Give a limit**. Choose **Who** (a machine, people in a role, everything in a zone, or everyone) and the **Limit**, then press **Give limit** (admin password). Each *who* can have only one limit; if it already has one, Yado One says so, so edit that one instead. A machine's own limit beats its role's, which beats its zone's, which beats the one for everyone.
5. The *What applies now* box shows the limit each machine ends up with, and its download and upload speed.

**The most specific limit wins:** a machine's own limit beats its role's, which beats its zone's, which beats the one for everyone.

!!! note "How exact is it?"
    Limits take effect when a machine starts (its network port is created then) and are updated while it runs. They are rough shaping, not a guarantee: a machine can be slower than its limit when the server or the Internet is busy. Measure after the first couple of seconds, because uploads allow about a second of burst.
    If a limit cannot be applied the change is undone, and a limited machine does not start rather than run unlimited.

## Change or remove

**Edit** a limit and everyone using it follows. **Remove** an assignment to take the limit away from that machine, role or zone. The *Used* column shows how many assignments use each limit.
