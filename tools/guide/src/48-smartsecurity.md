title: SmartSecurity
group: Security and Vulnerabilities
lead: Yado One SmartSecurity watches what every machine and every program does, not what it looks like. It learns what is normal for each one, notices when a program asks for or sends more than it needs, cuts a machine off when the signs are clear, and otherwise keeps out of the way so that work carries on.

**SmartSecurity** is on for every machine by default. It is built on **behaviour, not virus lists**, which is why it also suits malware that was written by AI and looks different every time: however new the program, it still has to *do* something, and that is what is watched.

![The SmartSecurity page with a machine that was cut off](shot:48-smartsecurity)

## The idea: what is normal, and what is not

A program can be perfectly ordinary (signed, from Microsoft, in the right folder) and still be doing something it never does. **Calculator** fetches a few kilobytes of exchange rates from Microsoft. If Calculator takes fifty megabytes, sends two megabytes anywhere, or deals with a place it has never dealt with, that is the sign, however clean the file looks.

So the **Behaviour Engine** keeps, for every machine and for every program on it, a small picture of its normal life: **the places it gets data from and sends data to**, and **the most it ever moved at a time**. Each new five minutes is judged against three things:

1. **What kind of program it is.** A small Windows tool needs kilobytes and only ever talks to its maker. An updater takes a lot in and sends almost nothing out. A browser goes everywhere.
2. **What this machine's copy of it has done before.**
3. **What the same program does on your other machines.** New for one machine but usual for everybody else is not news.

What is flagged is always a combination: **an unusual amount, to or from an unusual place, by a program with no reason for either.** A new place alone is normal life, and a lot of data alone is normal work. Press **What is normal here** on a machine to see its picture.

![What is normal for a machine](shot:48-smartsecurity-normal)

The amounts are **counted at the server's firewall, not inside the machine**, so nothing running in the machine can make them look smaller. The watcher inside the machine only says which program owns which connection.

The watcher also says **which name goes with which address**. It runs inside the machine, and a machine that has been taken over could call a thief's address "Microsoft". So a name only counts when **Yado One's own look-up of that name leads to the same place**. What cannot be confirmed is judged as the address it is, and one machine's word about a name is never used for another machine.

## What it notices

* A program **asking for or sending more than it needs** (Calculator, Notepad, Explorer and the rest of Windows itself; an updater that starts sending data out).
* A program of Windows itself **dealing with a place that is not Microsoft's**. Windows's own programs talking to Microsoft is normal and left alone.
* **A lot of data going to a place** a machine or a program never sent to. From a script tool or a program that is not what its name says, that cuts the machine off. From a browser, it is a warning: fine if the person meant to send files.
* **A slow leak**: small pieces to the same new place, adding up over hours and days. Or a little to **a different new place every few minutes**, which adds up over the day.
* **An upload dressed up as a call.** A call flows both ways, so a thief can have junk sent back to look like one. That only works as far as a call can really go: more than any call moves, or "calls" all day with a place it only just met, are asked about.
* **Megabytes of name look-ups.** Look-ups are tiny; that much is data being carried out inside them.
* **A program first seen today** that sends a lot, even to your own cloud.
* **A lot gathered from your own network and then sent out**, in that order.
* **A sender no program owns up to**, and **a watcher that goes silent** while its machine is running.
* The classic signs: a document starting PowerShell, hidden or encoded commands, code fetched and run in one line, passwords being copied out of Windows, a program wearing a system name from the wrong folder, new start-up items in odd places, a machine sweeping the others, addresses on the live lists of criminal control servers.
* **Ransomware at work**: restore points or backups deleted **and** recovery switched off together, many files rewritten with an ending ransomware uses, a decoy file changed.

It is not fooled by a **video meeting**, by the **nightly backup** to the usual place, by **Windows Update**, or by **housekeeping** that looks like an attack: deleting the oldest restore point, pruning old backups, a document or a web page that merely has the name of an attack tool in it.

In a machine's first two weeks it **asks once about each big upload place that only that machine uses** (its backup, its sync, a transfer site). Answer **This is normal for us** and that place is the machine's own from then on.

## What happens when something is wrong

**A warning** (most things): a pop-up tells the administrator which machine, **why it was flagged** in plain words with the evidence, and **what to do**. Nothing is cut off.

**A cut-off** (clear signs only): the machine is cut off **at its own network port on the server**: no Internet, no other machines, no servers, whatever address it gives itself. It keeps its screen and disk, so nothing is lost and it can be examined. This needs no password and waits for nobody. IT Security gets an e-mail when an address is set. If the firewall cannot apply a cut-off, **the top of the page says so in red** until it has, and the e-mail says so too.

A machine is cut off for **one strong sign that reaches the line by itself**, or for **two real signs of different kinds that are well over the line together**. Small oddities never push a machine over the line, one weak sign never does it, and ten of the same weak sign are still one.

Three things cut a machine off **whatever else is true**, and freeze it so the encryption stops: restore points or backups deleted together with recovery switched off, many files rewritten with a ransomware ending, and a decoy rewritten. A program of its own talking to a **criminal control server** is cut off even during its learning time. **No single command is ever proof**, because administrators and clean-up tools type the same words: one of them is a strong sign, which the learning time and the brake still weigh.

A listed address **through a browser, or seen from outside the machine only, is a warning**: any web page can make a browser touch any address, so that alone must never be able to switch a machine off.

**A one-off goes away by itself; a question waits.** An alert about something that happened once closes after six quiet hours. The same thing again comes back as the same alert and then stays until you have looked at it, and a question about an amount of data never closes unseen.

## How work is kept going

* **A learning time.** For the first 48 hours a machine is watched (and again when its watcher is installed), small oddities are counted, not shown, and the ones that come back are learned as its normal. Strong signs warn but do not cut the machine off. **What a machine was already doing when SmartSecurity arrived never cuts it off by surprise later**: it stays a warning until you decide. Install the watcher while the machine is healthy.
* **This is normal for us.** One button on any alert. The window lists **exactly what will no longer be flagged**, and what will go on being flagged whatever you choose: a sign only an attack makes, a silent watcher and a decoy can never be taught away. For data going to a new place it teaches the place and the amount, so a studio that sends big files to clients is told so once. **What is normal here** on a machine shows everything you taught, each with **Flag it again**.
* **Let it back on the network.** The same signs warn again if they come back, but they do not cut the machine off again by themselves. Anything new still does.
* **Business Continuity Brake.** Once a quarter of your machines (at least two) are cut off and waiting for your decision, the next ones wait for it too, with a serious warning, **however long that takes**. A mistake in a rule, a published list that is wrong, or a Windows update that changes every machine, can never stop the whole business. Only ransomware's own signs on a machine are not held back.
* **Maintenance window.** Start one before installing software: the guards warn but do not cut off.
* **Quiet Swap.** A cut-off machine is replaced by a clean one: the last restore point from before the first sign, or a fresh machine from the person's role for a private machine. The person is told by e-mail only. **Off**, **Ask me** (the default) or **Automatic** (at most once a day for one machine; if the trouble comes back, the next swap goes back further and waits for you).
* **Herd Immunity.** The addresses a machine was cut off over are looked for on every other machine and watched for a week. A match **only ever warns**. An address your healthy machines deal with every day, a name server or the server itself never goes on that list, so one infected machine cannot turn the others' ordinary work into warnings.
* **Sensitivity.** **Balanced** is recommended. On **Strict** one real sign is enough, without a second one; some of those single signs can be caused from outside (a web page that makes a browser try an odd port), so expect more machines to be cut off that were not infected.

## The watcher on each machine

Every machine is watched through the firewall from the first minute: where the whole machine sends data and how much. For the rest (which **program** does what, how the machine starts, command lines, decoy files), install the small **watcher** for Windows or Linux: press **Install watcher**, make a one-time code, and run the two lines it shows. It is plain text; read it first if you like.

On Windows the watcher keeps itself in `C:\ProgramData\YadoOne`, adds two scheduled tasks, switches on two Windows records (PowerShell script blocks and program command lines) and puts two hidden decoy files in each person's Documents folder. It never runs commands from the server, and it never writes through a link somebody planted in a person's folder.

**Installing it again** (after it went silent, say) starts no new learning time: whatever removed it does not get two fresh days of "only warn", and what it finds then is not taken for what was always there.

The machines must be able to reach Yado One to report: press **Let machines report in** if the page says they cannot. This opens Yado One's web address to your machines (they see its sign-in page too). The watchers report **straight to the server on your own network**; a report that arrives through the public address or a tunnel is refused.

## Horizon Brief

Every few hours Yado One reads ten public sources: CISA Known Exploited Vulnerabilities, CISA Alerts, NIST NVD, abuse.ch, MITRE ATT&CK and ATLAS, SANS Internet Storm Center, Krebs on Security, BleepingComputer, The Hacker News, and the Microsoft Security Blog and MSRC. It keeps the published addresses of criminal control servers, counts what is rising (stealers, ransomware, AI-written malware, deepfake fraud, attacks on AI tools) and tells you which of your guards cover it. It **reads and counts**; it does not use a language model.

!!! note "What was and was not tried"
    The engine and the rules were run through weeks of pretend work for an office, a developer, a designer, a backup server and a kiosk (no healthy machine was cut off; the administrator was asked a handful of times, once about each machine's big upload place), and then attacked (every attack was seen). Before release two independent reviews went through it, one looking for mistakes and one playing the attacker; what they found is fixed and kept as tests. The Linux watcher was run for real. The Windows watcher was run under PowerShell with stand-ins for the Windows commands, **not on a real Windows machine**. The quarantine was checked as firewall text, not applied on a live server, and the ten sources were read from made-up copies.

!!! warning "What it cannot see"
    * **Data leaving inside a service your business really uses**, in amounts that service normally carries (a personal account on the same cloud drive, for one). A different account that only one machine uses is asked about once it adds up.
    * **Slowly, under every threshold**: a thief content with a few hundred megabytes a day to ever-new places stays under the lines.
    * **Data moved to another computer on your own network** is not judged; the computer that then sends it out is.
    * Traffic between two machines **in the same zone** without a watcher, what is **inside an encrypted connection**, and a machine whose traffic all goes through **one tunnel**.
    * **A machine that was already taken over when its watcher was installed**: what it does in its learning time is learned as normal. Install the watcher while the machine is healthy.
    * A program with **administrator rights inside a machine** can silence its watcher (that silence is flagged, and can never be taught away) or have it say the wrong program: the amounts and the addresses are still counted at the server.
