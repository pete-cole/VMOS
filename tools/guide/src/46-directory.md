title: Directory (Active Directory)
group: People and access
lead: Your own Active Directory for Windows PCs, Windows servers and Linux machines, set up in a few steps, with no Windows server needed.

[[tour]]

An **Active Directory** is the sign-in system of a Windows network: one list of people and computers, one password for each person, and rules that apply on every computer. Yado One builds one for you with **Samba**, the same software that many businesses use in place of a Windows domain controller. It runs inside its own small protected machine (about 1.5 GB of memory), so it costs a fraction of a Windows server.

Open **Directory Services** in the menu. The page walks you from nothing to a working domain, then shows you how to connect your computers.

!!! note "It keeps running when Yado One locks"
    The directory is made to be **always on**. Locking Yado One, restarting Yado One, and updating Yado One do not stop it, so computers can keep signing in. Its data stays encrypted on disk, and its key is kept only in the memory of its own small service. If the **whole server** is shut down (for example the Ubuntu machine that Yado One runs in), the directory powers off cleanly and **starts again by itself when you first unlock Yado One** after the server is back. The only other way to stop it is to **switch it off** on this page, which needs your admin password.

## The seven steps

The page shows all seven steps at the top and ticks each one as you go. Every field has a small **?**: hold the mouse over it (or press Tab to it, or tap it) for a plain explanation.

1. **Check.** Yado One checks that the server has enough memory and disk, and tells you in words if something needs fixing. Without hardware acceleration (KVM) it still works, only more slowly.
2. **Name.** Choose the domain name. For **testing or a home lab** choose a name ending in **.local**, such as `lab.local`: it is fully supported. For something you will keep, use a name you own as a part of it, such as `ad.yourcompany.com`, so certificates can be issued for it. The short name and server name are filled in for you.
3. **Network.** The directory server lives in **its own protected zone** (recommended): it has no Internet access, and only the zones you tick can reach it, only on the ports sign-in needs. Yado One also answers name questions for your computers, so computers that get their settings from Yado One need no DNS changes.
4. **Security.** Every safe setting is already on (see below). Open **Advanced** only if you have a reason to change password rules, size or the update time.
5. **Password.** Choose the **Administrator** password. Let Yado One make a strong one and copy it into your password manager, or type your own. Yado One never stores it and never shows it again.
6. **Create.** Review everything in one table and press **Create my Active Directory**. You type your admin password once, because Yado One changes the firewall.
7. **Join computers.** When it says **Your Active Directory service is ready**, the page shows the exact steps for Windows, Linux and Mac, with a **Copy** button on every command.

The first time, Yado One builds the directory server's system from Ubuntu's own packages. This takes **10 to 25 minutes** and needs the Internet. You can close the page or lock the screen: it carries on by itself, and the page picks it up when you come back. If Yado One is restarted in the middle, **Try again** carries on from where it stopped.

**If step 1 says the server cannot reach the Ubuntu software archive**, it tells you why in plain words: the name could not be looked up (DNS), nothing answered (a firewall or no route), a proxy wants a sign-in, or the mirror refused the request. Yado One uses the same Ubuntu mirror and the same web proxy that the server's own package manager (apt) is set up for, and tries the standard address (archive.ubuntu.com) after that. The message includes a `curl` command you can run on the server to see exactly what it sees. Fix the connection, then press **Check again**; the answer is remembered for a minute when it works and for a few seconds when it does not.

## Users and groups

The **Users and groups** tab, next to **Directory** at the top of the page, is where people are made and given their computers. It has **Domain users and groups** (the people of your domain), **Computers of the domain** (which Yado One machine is which joined computer) and **Local accounts** (people who sign in to Yado One itself). A domain user signs in to the Yado One portal with their domain name and password, and is shown the computer you gave them. See [Users and groups](topic:people) for the whole story.

!!! note "If domain users cannot sign in to the portal yet"
    A directory server built before domain sign-in was added cannot check a password for the portal. The **Security alerts** card on this page then says **Domain users cannot sign in to the portal yet**. Press **Build a newer system disc** (10 to 25 minutes, nothing is interrupted), then **Switch to the newer system** (it restarts for a minute or two). After that, domain users can sign in at the portal. They can type their plain name (for example `Pete`), `CORP\Pete` or `pete@corp.local`. If a local Yado One account has the same plain name, that account is used, so the domain's own spelling (`CORP\Pete`) is the one to type.

## Policy: rules for every computer

The **Policy** tab (next to **Users and groups**) is **Directory Services Policy**: rules that every computer of the domain follows by itself, with nothing to set up on each computer. Behind the scenes these are real **Group Policy** objects kept in your directory, so Windows PCs and Windows servers that have joined the domain read them natively, and you can also see them in Windows' own Group Policy tools. It needs the directory to be running.

The tab has five parts, top to bottom (the bar at the top jumps to each):

1. **Directory Services Policy** is a three-step wizard for the **whole domain**. Choose a recommended policy from the drop-down (a complete baseline, strong passwords, a safer sign-in screen, Windows Firewall, malware protection, automatic updates at night, event logging, USB drives read-only or blocked, safer Remote Desktop, privacy, clock sync, Microsoft Edge, and two Linux ones). A description appears under the drop-down: what it does, **why it is recommended** and where it comes from (Microsoft's security baselines, the CIS Benchmarks, NIST and the Australian Essential Eight), **which computers it works on and which it cannot be applied to**, and a list of what exactly it changes. Step 2 lets you rename it, change any setting or take it out, and add more. Step 3 shows what will happen, including anything that needs a restart, and **Apply** asks for your admin password.
2. **Individual Machine Policy** does the same for single computers: kiosk or shared PC, public or guest PC, privileged admin workstation, hardened Windows server, a Linux server, and more. After the description comes a **drop-down of the computers of the domain**. Computers the policy cannot go to are listed greyed out with the reason, for example *Windows-only policy — it cannot be applied to a Linux computer*.
3. **Custom policy studio** is the do-it-yourself way, in place of Windows' Group Policy editor. Search the settings by word or by area, switch each one on or off (or choose its value), give the policy a **name**, and send it to the **whole domain** or to **chosen computers**. **Save for later** keeps it in your library to use again, and you can start any new policy from a saved or ready-made one. **Add a registry value** is there for the rare setting that has no card.
4. **Computers and their effective policy** lists the computers. Choose one to see what it ends up with: which policies reach it (weakest first), each setting with the policy that wins, which ones were overridden, and what **cannot be applied** to it, such as Windows-only settings on a Linux computer.
5. **Policies in force** lists every policy, strongest first. A policy higher in the list wins when two set the same thing. You can move policies up or down, switch them off and on, open the details, edit the ones made here, and delete them. The two built-in Windows policies are shown but not changed. Policies made with other tools are shown and can be switched off or deleted, but not edited here.

The password and lock-out rules are the domain's own (the same as on the **Directory** tab): they apply to every account and cannot be limited to some computers.

!!! note "What to expect on the computers"
    A Windows computer reads new policies when it starts, when someone signs in, and about every 90 minutes; `gpupdate /force` does it at once. A few settings need a restart (the page says which). Some Windows settings are not "policy" settings and **stay on a computer after the policy is removed**: to undo them, set the opposite choice instead of deleting the policy. Settings that follow the person (the *Per person* label) apply to the whole domain only.

!!! note "Linux computers"
    Windows-only settings are never sent to a Linux computer, and the page says so. A few Linux policies (the login warning, the welcome message, which domain group may use `sudo`) are read by Samba's policy client (`samba-gpupdate`); a computer joined with SSSD and realmd does not read them. Yado One cannot check from here which kind a Linux computer is.

### Every Windows policy, with Microsoft's own explanations

The studio starts with about 60 **recommended settings**. Windows has roughly 3,500 more (Microsoft Defender, Remote Desktop, Windows Update, Edge, Office, printers, the Start menu and a great deal else), and the **All Windows policies** switch in the studio lets you search and set every one of them, with the same words Microsoft uses in its Group Policy editor.

**Load the templates once.** Windows describes these settings in *Administrative Template* files (ADMX for the settings, ADML for the words). Yado One does not ship them, because they belong to Microsoft; you load your own:

1. On a Windows 10, Windows 11 or Windows Server computer, open `C:\Windows\PolicyDefinitions`. Use the newest Windows you have, because it knows the newest settings.
2. Zip everything in that folder (the `.admx` files and the language folder such as `en-US`), or right-click the folder itself and choose **Compress to ZIP file**.
3. In the studio choose **All Windows policies**, then **Import policy templates**, pick the zip and enter your admin password.

Microsoft Office, Edge, Chrome and other makers publish more ADMX files. **Add more templates** loads those the same way and keeps what is already there. **Remove** forgets the templates; policies you already made keep working and stay readable.

**Using them.** Type a word, a setting's name or even a registry value, or open a category on the left. **Computer settings** and **Person settings** are kept apart, the way Windows does. Open a setting to read what Microsoft says about it, then choose **Enabled**, **Disabled** or **Not configured** (the last one writes nothing) and fill in its values: numbers, text, tick boxes, choices and lists. Numbers are checked against the range Microsoft allows. Settings added from here appear in **Your policy** next to the recommended ones, and one policy can hold both. Review, Apply, Save for later and Edit work as before, and the computer list shows them under *What it gets* with the category they belong to.

Two things to know. Settings that follow the **person** apply to the whole domain only, so they cannot be limited to chosen computers (the page tells you). And all of them are **Windows-only**: a Linux computer is told it cannot take them.

!!! note "What was and was not tested"
    Yado One reads all 3,568 settings of a current Windows 11 template set, writes them the way Windows' Group Policy editor does, and checks the files with Samba's own policy reader. It has **not** been tested on a real Windows computer. A few details of how Windows treats some *Disabled* choices follow Microsoft's documentation; try a new policy on one test computer first (`gpupdate /force`, then `gpresult /r`) before sending it to the whole domain.

!!! note "A newer system disc is needed once"
    A directory server built before policies were added cannot manage them. The tab then says so and still lets you look around. Open the **Directory** tab, press **Build a newer system disc** (10 to 25 minutes, nothing is interrupted), then **Switch to the newer system**.

## Terminal: Bash and PowerShell for the directory

The **Terminal** tab is a command window for your directory, with two title tabs: **Bash** (white text on black) and **PowerShell** (white text on the classic PowerShell blue). Type a command and press Enter. Above each answer Yado One shows the exact `samba-tool` line that was run, so you can see how a PowerShell command was understood.

* **Bash** takes `samba-tool` commands, one per line (no pipes, `;`, `&&` or redirects), and a few read-only helpers: `wbinfo`, `host`, `dig` and `klist`.
* **PowerShell** takes the common Active Directory and DNS commands, such as `Get-ADUser -Filter *`, `New-ADUser`, `Add-ADGroupMember`, `Get-ADDomain` and `Get-DnsServerZone`, and turns them into what Samba AD understands. If a command cannot be translated it says so. A `samba-tool` line typed in PowerShell runs as it is. Type `help` in either window for the list.
* **Maintenance and clean-up list.** Choose a command from the list above the window: a plain description appears below it, saying what it does and whether it changes anything. Press **Send** (it lights up once something is chosen) to run it in the window that is open.
* **Safety.** Commands that only look run straight away. Commands that change the directory ask for your admin password first. DNS commands ask once for the domain Administrator's password, which is used for that command only. Joining, demoting, restoring and similar big jobs are not available here; they are done from the Directory page.

The directory server needs a newer system disc once before the Terminal works. If it does, the tab says so and tells you which two buttons to press on the Directory page.

## Connecting a computer

**Windows PC or Windows Server.** The computer must be in a zone you allowed and get its settings from Yado One. Open PowerShell as Administrator and run the two commands the page shows: the first checks that the computer can find the domain, the second joins it (`Add-Computer`) and restarts. Sign in afterwards with `SHORTNAME\username`. Windows Server works in exactly the same way. To use the Windows administration tools (Active Directory Users and Computers, Group Policy) install **RSAT** on a joined Windows PC.

**Linux.** The page gives you a script to save as `join-domain.sh` and run with `bash`. It works on Ubuntu, Debian, Fedora and RHEL and compatible systems. For a **.local** domain it already includes the one extra setting Linux needs.

**Mac.** The Mac must be in a zone you allowed and get its settings from Yado One. Open Terminal and run the commands the page shows: the first checks that the Mac can find the domain, and the second joins it with `dsconfigad`. For a **.local** domain the page adds one more setting (a small file in `/etc/resolver`), because a Mac also uses `.local` names for Bonjour. At the login window choose **Other…** and type `SHORTNAME\\username`. If you prefer clicking, the same thing is under System Settings → Users & Groups → Network Account Server. Apple calls its built-in Active Directory support “legacy”, but it still works in current macOS. These steps have **not been tried on a real Mac yet**: if one does not match what you see, tell us what it says.

**Computers outside Yado One.** A Windows, Linux or Mac computer that is on your local network (or the VPN) rather than inside a Yado One zone can join too. Open **Firewall** and choose **Computers outside Yado One need to reach Active Directory** on [Start here](topic:net-start): it lets in only the computers you list, then the [Outside computers](topic:net-outside) tab shows the route, the name setting and the join steps to type on each.

**Other devices.** NAS boxes, printers and VPN appliances can join, or look people up, with the values the page lists. Use the secure LDAP address (port 636): plain LDAP is refused on purpose.

Each computer appears under **Computers that have joined** within a minute.

## What is protected, and how

- **Modern encryption only.** Kerberos with AES; file sharing needs SMB 3 with signing; LDAP needs encryption. NTLMv1, SMB 1 and weak ciphers are off.
- **Locked in a zone.** The directory server cannot start a connection to anything, and nothing outside the zones you chose can reach it.
- **Only the Administrator can add computers.** By default any user may add ten computers to a domain; here the limit is zero.
- **Accounts lock after repeated wrong passwords** (10 tries, 30 minutes by default).
- **Encrypted disk and restore points.** The data is encrypted by Yado One. A restore point is saved every day and before every update.
- **Tamper alarm.** Yado One refuses to start a system disc that has been changed since it was built, and the running directory server is checked for anything that was not there when it started.
- **A self-test every 6 hours** really signs in, asks for a Kerberos ticket, tries to read the directory without logging in (which must fail), and checks the encryption, the firewall, the time service and the password rules.
- **Audit-log watching.** Every sign-in and change is read for signs of an attack, such as a new member of **Domain Admins** that was not added from this page, or a change to the directory's own settings from the network.

## Staying ahead of new flaws

Software that handles sign-in is attacked all the time, and new flaws are now found, and used, within days. Yado One therefore does not wait for you to remember:

- Every few hours (6 by default) it compares the programs inside the directory server with **Ubuntu's security lists**.
- If a flaw has **no fix yet**, a **Security alerts** card says so, in plain words, with the reference number. Until the fix exists Yado One keeps the directory reachable only from the zones you chose and watches for the attack's signature. If the server is reachable from computers you do not trust, press **Pause access** until the fix arrives.
- When Ubuntu publishes the fix, Yado One builds a new system, saves a restore point, switches to it at your **update time** (urgent Samba security fixes do not wait for it), tests the result and **goes back by itself** if the test fails.
- You can always press **Build a new system disc** and **Switch to the newer system** yourself.

## Running it day to day

Everything is done on the **Directory** page, and every change asks for your admin password and is written to the audit log.

- **Add a person:** under Users and groups type the sign-in name and a first password (and their first and last name if you like), then press **Add user**. They can sign in on any joined computer at once.
- **A person forgot their password:** Users and groups → the **Password** button on their row.
- **Someone leaves:** **Disable** them (they cannot sign in, and everything of theirs is kept). **Delete** only when you are sure.
- **Groups:** make a group, then add or remove members. The usual Windows tools (Active Directory Users and Computers, Group Policy) work on the same directory from a joined Windows PC with RSAT.
- **A computer is retired:** Computers that have joined → **Remove**, so its name can be used again.
- **Look at it now and then:** the top of the page tells you in words whether everything is fine; the **Self-test** card shows the last test and lets you run one.

## It keeps running: locks, restarts, shutdowns

- **Yado One locks or restarts:** nothing changes for the directory. It keeps its own key in memory, separate from Yado One's vault, so a lock cannot interrupt a sign-in. Alerts and audit entries made while Yado One is locked are kept, encrypted, and written to the audit log at the next unlock.
- **Yado One is updated:** the update does not restart the directory.
- **The whole server is shut down or restarted** (for example the Ubuntu machine on your laptop): the directory is told to shut down and has time to finish writing, then powers off. Its data is on disk, encrypted. When the server is back, Yado One starts and the directory comes back by itself **as soon as you first unlock Yado One**. Until that first unlock nothing can sign in, because the key that opens the directory's disk is itself protected by your Yado One password. If the power is cut without warning, the directory's database is built to recover by itself, and the self-test checks it when it comes back.
- **Without hardware acceleration** (KVM, for instance a Hyper-V machine that does not pass it through) the directory server needs a few minutes to start after each unlock. Turning on nested virtualization for the Yado One machine in Hyper-V (`Set-VMProcessor -VMName <name> -ExposeVirtualizationExtensions $true`, with the machine shut down) makes it much quicker.
- **Switch it off:** only with your admin password. You can keep the data (switch it on again later) or delete it.

## After it is running

The page becomes a dashboard:

- **Status** and **Security alerts**, with **Pause access** (nobody can sign in until you allow it again).
- **Connect a computer**: the join steps stay here.
- **Computers that have joined**, with **Remove** for a computer that has been retired.
- **Self-test**: run it whenever you like.
- **Updates**: what is waiting, the automatic-update switch and the build and switch buttons.
- **Users and groups**: add, disable, delete, set a password, and manage group members. The Windows tools work on the same directory.
- **Restore points**: put the directory back to an earlier moment.
- **Administrator and hardening**: reset the Administrator password, **renew the ticket-signing key** once a year (or at once after a suspected break-in), and accept the members of the powerful groups as correct after you change them with the Windows tools on purpose.
- **Switch off or remove**: switch it off and keep the data, or delete everything (you type the domain name to confirm).

!!! warning "Backups and restore points"
    The weekly backup of your Yado One settings does **not** include the directory's data. Its protection is its **restore points** (daily, before every update, and whenever you press **Save one now**).

!!! tip "Limits to know about"
    One directory server per Yado One (so no second server to take over if it is off), computers outside Yado One (for instance other machines on your office network or in Hyper-V) cannot reach it yet because it lives in a Yado One zone, and the domain runs at the Windows Server 2016 level, which is the highest Samba supports. Windows 10 and 11 and current Windows Server versions are expected to join without trouble; the steps were written from Microsoft's and Samba's documentation and checked against a real Samba directory, but not yet tried on every Windows version, so tell us if one of yours does not join.
