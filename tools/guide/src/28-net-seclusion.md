title: Firewall: Seclusion
group: Firewall
lead: Keep computers outside Yado One safe: a small check-in program on each one, computers that are not kept up to date or protected are cut off by themselves, and a button that fixes them.

![Seclusion: which computers are healthy, which are cut off and why](shot:61-net-seclusion)

The **Seclusion** tab is for real computers on your local network (Windows, Linux and Mac) that reach things in Yado One, above all your [directory](topic:directory). It does not look at virtual machines inside Yado One: those are on the [Security](topic:sec-machines) page.

## How it works

1. **You enrol a computer.** Choose **Enrol a computer**, give it a name and its address, and Yado One makes a **one-time code** and the two lines to type on that computer: one downloads a small program from your Yado One server (and checks that it really is your server), one runs it. The code works once, for that computer's address only, and stops working after 24 hours.
2. **The program checks in.** About every hour (every two minutes while the computer is cut off) it tells Yado One what is installed, which updates are waiting, whether the antivirus and the firewall are on, and whether a virus was found. It reads, it does not change anything, until you ask it to.
3. **Yado One decides.** The report goes to the [Security](topic:sec-vulns) page, which already keeps the lists of weaknesses that attackers are using right now. Then:

| What Yado One finds | What happens |
|---|---|
| A weakness being used in attacks right now, with an update that would fix it not installed | **Cut off at once** |
| A virus the antivirus has found and not removed | **Cut off at once** |
| Critical or important updates waiting, the antivirus off or out of date, a restart needed | **Warning**, with a deadline (7 days by default). Cut off if not fixed in time |
| Nothing wrong | **Healthy** |
| No check-in for a week | Shown as **silent**, **never** cut off (a laptop on holiday is not a danger) |

4. **A cut-off computer** cannot reach anything in Yado One: no machine, no zone, not the directory. It can still open this server's web page, and only that, so the program can report that it has been fixed. The moment it reports a healthy state it is let back in by itself.

!!! note "No password at three in the morning"
    Cutting a computer off happens by itself and does not wait for your admin password. Everything you decide (enrolling, letting one back in, changing the rules) does need it.

## Begin Remediation

Each computer that is cut off or has a warning shows **why**, and **what will fix it**. **Begin Remediation** asks the program on that computer to do exactly that, and only the fixed things on this list: install the waiting updates, switch the antivirus on, update it, scan, switch the firewall on, and, only if you tick **Restart the computer too**, restart. It cannot be asked to run anything else. The card shows each step as it is done, or says what could not be done. Most of the time the computer is let back in a few minutes later, by itself.

If you switch on **Fix a cut-off computer by itself** in the rules, the same is asked as soon as a computer is cut off (it never restarts one).

## Letting one back in, or cutting one off

* **Let back in…** (admin password) lets a computer in for 1 hour up to 7 days even though it is not fixed, for example while you wait for an update to be released. After that the check applies again.
* **Cut off…** (admin password) cuts a computer off by hand, with a reason. It stays cut off until you let it back in: fixing it is not enough.
* **Remove** stops watching the computer (and lets it in if it was cut off).

## The rules

Open **Rules for cutting off** to change them (admin password): whether Yado One cuts computers off by itself at all (off: problems are only shown), whether the antivirus and the firewall must be on, how many days a lesser problem gets, and how many days without a check-in count as silent.

## Good to know

* **Cut-off is by address.** The firewall cuts off the computer's address on your network. Give computers a fixed address in your router (a reservation), as you do for the directory, otherwise a computer can get a new address and be let in again. The check-in program reports a change of address and Yado One follows it. A check-in that reaches this server through its public address is answered like any other, but it does not move the computer's address: **What happened** on its card says where it came from. A computer could otherwise take itself off the cut-off list.
* **Not a proof of who is who.** On a local network a computer can take another's address. Seclusion keeps healthy, enrolled computers in and the rest out; it is not a guard against someone who is already on your network on purpose.
* **Linux** computers are not asked for an antivirus. They need `python3`. **Windows** needs PowerShell 5.1 (every supported Windows has it). **Mac** needs only what the system comes with.
* **Updates Yado One finds out about** come from the computer's own update system (Windows Update, apt, dnf, Software Update). A security update the computer has not heard about yet is not seen.
* **Untested here.** The rules, the one-time codes, the cut-off table and the Linux program are tested in this version, on a real Linux computer. The Windows and Mac programs are written to the commands those systems document and have not been run on a real Windows or Mac computer: try one of each before you rely on them.
