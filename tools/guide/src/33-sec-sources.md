title: Security: Sources & alerts
group: Security and Vulnerabilities
lead: Where the information comes from, when Yado One checks, how you are told, and how to teach it a program's name.

![Sources & alerts](shot:59-vuln-sources)

## Where the information comes from

Several independent public sources are read, because none of them knows everything. **Only the names and versions of software ever leave Yado One** (to ask "is this version known to be vulnerable?"). Nothing about your files or users. Each source shows when it was last read, how many records it gave, and why it failed if it did. If the oldest source is more than a day and a half old, the first page warns you.

## Updates that are known to cause problems

Sometimes a Windows update itself is the problem. Yado One flags such an update as a **Problem KB** when one of three sites lists it, and shows what the problem is, **which site lists it (with a link)** and a **recommendation**: *Skip this update*, or, when Microsoft says a newer update fixes it, *install that one instead*.

* **Microsoft Windows release health** is Microsoft's own list of known problems. Yado One reads it for the Windows releases your machines use.
* **AskWoody** publishes a patch list every month, written by people who test the updates. Yado One reads the newest lists and quotes the sentences that name an update and say something is wrong with it, with a link to the article. Read the article before you decide: a quoted sentence is a pointer, not a verdict.
* **patchmanagement.org** is a mailing list for administrators. It has no feed that Yado One can read, so you add what you find there yourself: type the **KB number**, **what goes wrong**, and, if you like, the **link** to the post, and press **Add to the list** (it asks for your admin password). Press **Remove** next to an entry to take it off again.

The flags appear in the box before you patch, after a practice run, in a machine's list of installed software, and in the list on this tab. A site that cannot be read is shown on this page with the reason, and never stops a check.

### Reject an update, or install it anyway

For every update that is listed as having a problem you decide, and the install does what you decided:

* **In the patch box**, each flagged update that would be installed has its own choice: **Reject** (already chosen when a site recommends skipping it) or **Install anyway**. The reasons are shown above the choice, each with the site and its link, so you can read them before you decide. Yado One asks for your admin password once, as it does for every patch.
* **A rejected update is left out.** The Windows machine is told which updates to leave out before it installs anything; it still installs the other updates Windows offers. The result says *Left out, as you asked*, shows the reasons again, lists the weaknesses the update would have fixed (they stay open) and has an **Approve again** button.
* **After a practice run**, every flagged update Windows offers has a **Reject this update** button, so you can leave it out of the real update.
* **On this tab**, the list *Rejected by you* shows every rejected update with the reasons that were listed when you rejected it, and **Approve again** puts it back. Every flagged update in the full list also has a **Reject this update** button.

A rejection holds for every machine until you approve the update again, and it is written to the activity log. Only an update that one of the three sites lists can be rejected. Some things to know: an update that is already installed cannot be rejected (use **Restore points** to go back); skipping an update that other updates depend on can make those fail, and Windows then reports them as *could not install*; a Windows cumulative update is all or nothing, and next month's is a different update, so a rejection does not carry over to it; and this covers Windows updates only, not Linux packages.

## When it checks

1. Choose whether the **daily check** is on, and the **time**: pick a time when nobody is working. If switched off, it checks only when you ask.
2. Yado One reads every machine from its disk without starting it, so there is nothing to switch on for sleeping machines.
3. Between checks, the stored list is compared with every new vulnerability, so a weakness published tonight is flagged tomorrow even for machines that were off.

## What patching does by default

* **Make a restore point first**: leave it on so you can rewind a machine if an update breaks something.
* **Restart afterwards when an update needs it**: kernel and Windows updates protect a machine only after a restart.

## How you are told

Alerts always appear on the [Alerts & history](topic:sec-history) tab and as a badge on the menu. You can also be sent a message when a check finds something new.

1. Choose the **smallest severity to be told about**. Alerts about weaknesses already being exploited always go out.
2. **E-mail:** fill the server, port, user name (if the server needs one), password, the **Send to** addresses (separate several with commas) and the security setting. Press **Save and send a test e-mail**.
3. **Web hook:** for chat tools and monitoring systems that accept a simple JSON message (Slack, Teams, Discord and others do, sometimes through a small adapter). Paste its address and press **Save and send a test message**.
4. Passwords and keys are saved and never shown again: leave the box empty to keep them.

## Optional: a faster public database

The US government's database (NVD) answers anyone, but faster with a **free key from nvd.nist.gov**. Paste it in **Public database key**. It is used only to look up programs on Windows machines.

## Teaching Yado One a program's name

Programs are recognised by name. If Yado One does not recognise one you care about, tell it which **vendor** and **product** the public database uses. Find them on nvd.nist.gov, in the program's "CPE" entry, for example vendor `videolan`, product `vlc_media_player`. Type part of the name on the machine, and the vendor and product, and save.

Press **Save settings** at the bottom to keep your changes.
