title: Security: Vulnerabilities
group: Security and Vulnerabilities
lead: See which weaknesses affect your machines, patch them with one click, and get proof the patch worked.

![Vulnerabilities](shot:50-vuln-overview)

Yado One keeps a list of what is installed on every machine and checks it each day against public vulnerability databases. When something is wrong it tells you which machines are affected, patches them with one click, and then proves the patch worked.

## Before you start

1. **Nothing has to be installed in your machines.** Yado One reads the list of software straight from each machine's disk, whether the machine is on, frozen or off, and never starts it to do so. This works for Linux machines that keep their packages in the apt database (Ubuntu, Debian, Mint, Kali) and for Windows, on ordinary ext4, NTFS or FAT disks. A disk Yado One cannot open from outside (encrypted, logical volumes, XFS or Btrfs) is listed as unreadable, with the reason.
2. The list is **as last written to the disk**. A machine that is running may not yet have written its latest changes, and a Windows machine cannot say that it is waiting for a restart. Shutting a machine down gives the most accurate reading.
3. Private machines belong to one person and cannot be read from here. Patch a machine made from their template instead, copy it into a new template, then give people new copies (see [Templates](topic:templates)).

## The first page

The big line at the top is the answer: *Nothing known is wrong with the N machines Yado One has read*, or *N weaknesses need action now* (red, being exploited or critical), or amber for weaknesses that should be patched. Below it: when the last check was and when the next one is.

* **Check now** reads the machines and compares them with the latest lists. It takes a minute and **changes nothing**.
    * **The details of newly found weaknesses are read in the background.** A new kernel brings thousands of them, and reading them takes minutes. The check does not wait: the page says *Still reading the details of N advisories in the background* while it goes on, fills in as they arrive, and you can read, check or patch machines meanwhile.
    * **A disk that has not been written to is not read again.** Yado One remembers how each machine's disk looked when it was last read; if nothing has been written to it since, the old reading is still true, so the step says so and moves on. Nothing is skipped that could have changed: a machine that ran, was patched or was rolled back is read again, and so is every machine after Yado One itself has been updated with a new way of reading disks. The **Read again** button on a machine's card always reads its disk.
    * **The lists are downloaded while the disks are read**, so the two no longer wait for each other. As soon as the disks are read, Yado One matches them with what it has already received and shows that on the page, while the last downloads go on. The progress card shows each running step with what it is doing. The final answer replaces it when everything has finished.
    * **The downloads reuse their connections** and ask for more advisories at once, which matters most for the Ubuntu and Debian data, where there can be hundreds of advisories to read.
* **Patch everything (N)** fixes every weakness that has an update Yado One can install.
* Notes appear for anything not covered: machines that need a restart, machines that could not be read or whose reading is older than a day and a half, private machines, or sources that have not been reachable for two days.

The **Security and Vulnerabilities** item in the menu shows a number: red for weaknesses being exploited, amber for what can be patched or needs a restart.

## The pop-up on Home

When the daily check finds a weakness that attackers are using, or that is rated **critical or high**, and it is still open, a box opens on the **Home** page, on the computer and in the phone app alike. It says **Vulnerabilities found on** the machines affected, with how many of each kind each one has.

![The pop-up on Home](shot:83-vuln-popup)

* **Review the patches** takes you to this page and opens the patch list that Yado One has already worked out for those machines (see below). Nothing is installed from the pop-up. You read the list and approve it with your admin password.
* **Later** closes it. It will not come back for a day, unless a newer weakness is found, which brings it back at once. A day later it reminds you again if the weaknesses are still open.
* The server Yado One runs on is listed too when it is affected. Yado One cannot patch it itself, so for that row the button just opens this page, which shows the commands to run.
* Weaknesses with a lower rating are left to the number on the menu, so the pop-up stays rare enough to be worth reading.

Each computer and each phone keeps its own memory of what it was told, so a pop-up you closed on the phone can still appear at the computer. It appears only on Home, never on top of a machine's screen.

## Look at one weakness

Each row is one weakness (a CVE number), with how severe it is, whether it is **being exploited** now, the chance of attack in the next month, and which machines have it.

1. Use the search box (CVE number, name or software) and the filters to narrow the list. The 150 most urgent are shown.
2. Press a row to open the details: what it is, when it was published, the affected software and version, and the fixed version.

![Details of a weakness](shot:51-vuln-details)

## Patch with one click

1. Press **Patch everything**, or **Patch** on one weakness or machine.
2. A box lists, per machine, how many updates will be installed and which weaknesses they fix. It also says what cannot be done automatically: fixes to install by hand, and weaknesses that have no fix yet.
3. Choose:
    * **Make a restore point first**: if anything goes wrong you can rewind the machine from [Restore points](topic:restore-points). Leave it ticked.
    * **Restart afterwards when an update needs it**: kernel and Windows updates protect the machine only once it has restarted. Each machine is read again after its restart.
4. **Linux machines are updated from outside, on their disk, while switched off.** Yado One runs the machine's own package manager on the machine's own disk, using the server's Internet connection. A machine that is open is asked to shut down (the way its power button does), updated and started again; a frozen machine is switched off and stays off. Save your work in an open machine first. Machines that are already off are updated without being started at all, and the machine you have open is not disturbed.
    **Windows machines install their own updates** (Windows Update), so Yado One asks Windows to do it, without anything installed in the machine. While the machine is switched off, Yado One puts a one-time job on its disk and starts it. Windows runs the job once: it installs what Windows Update offers, restarts if it has to, and switches the machine off. Yado One then removes the job, reads the disk and proves the fix (if Yado One itself is restarted in the middle, it removes the leftover job as soon as the machine is off). The machine is **switched on while Windows installs** (Windows can only install updates from the inside); the job is written while it is off, because that is when Yado One can write to its disk. It usually takes **30 to 90 minutes**, nobody can use the machine meanwhile, and it **cannot be cancelled once Windows has started**. An open Windows machine is shut down first and started again afterwards; save your work first.
    **How long it takes depends on the server.** Windows installs at the speed of the server that runs it. On the **Home** page, the **Speed** tile says *Fast mode* when the server gives its machines hardware virtualization and *Slow mode* when it does not; in Slow mode Windows updates can take several hours. Yado One shows how much has been written to the machine's disk so far, so you can see that it is working. After it is done, the result window says where the time went (looking for updates, downloading, installing, restarting).
    **Yado One never cuts an update off.** While Windows keeps writing to its disk, Yado One keeps waiting (up to six hours). If it is still busy after that, Yado One stops waiting but leaves the machine running, and says so. When Windows later switches the machine off by itself, Yado One removes the job from its disk and **reads the machine again on its own**, so the page shows the true state without another check.
    Tick **Practice run first** to try it without installing anything: Windows tells Yado One what it would install, and the machine is switched off again. Do this once on each kind of Windows machine you have.
    **Before you approve, look for red boxes marked *Problem KB*.** They mean a site lists that update as having a problem, with what is wrong, where it is listed and a recommendation (usually to skip it). Each one has a **Reject** / **Install anyway** choice under it; a rejected update is left out of the install. Details are on [Sources & alerts](topic:sec-sources).
5. Type the **admin password** to approve and press the patch button. Every change is written to the activity log.

![The patch box](shot:52-patch-dialog)

6. Follow the progress. You can leave the page; patching carries on.

![Patching in progress](shot:53-patch-running)

7. At the end every machine is **read again**, and only what that second reading confirms is shown as fixed. You see old and new versions for each program, whether a restore point was made, and what is left for you.

![The proof](shot:54-patch-results)

![The page afterwards](shot:55-vuln-after)

!!! tip "If a weakness stays"
    *Updated, still below the fix* means the update came but the machine still runs the old code: usually it needs a restart. Press **Restart** (from the note, or in [Machines](topic:machines)).

!!! warning "If Windows cannot look up the update servers (error 0x8024402C)"
    Windows could not find the update servers by name, so **nothing was installed** and the restore point was not used. The machine gets its name server from Yado One, which passes questions on to the servers listed under **Name servers machines use** on the [Overview](topic:net-overview) tab. If your network blocks them (the built-in ones are 9.9.9.9 and 149.112.112.112), nothing in any machine can look up a name.

    * Before a Windows machine is shut down, Yado One now asks those servers one real question from the server and stops with the machine untouched if none answers.
    * Fix: on the **Overview** tab, put in servers your network allows (your router's address, or `8.8.8.8, 1.1.1.1`), press **Save**, and patch again. To test by hand on the server: `nslookup download.windowsupdate.com 9.9.9.9`.
    * If that works but Windows still fails, look inside the machine for a leftover proxy: `netsh winhttp show proxy`, and `netsh winhttp reset proxy` to clear it.
    * Other common Windows Update errors (could not connect, no answer in time, wrong clock, the Windows Update service switched off) are explained in plain words in the same place.

## Set a weakness aside

Use this when you have decided the risk is acceptable, for example because the machine cannot be reached from outside.

1. Open the weakness and press **Set aside**.
2. Choose which machines and for how long, and write the **Reason** (kept in the record).
3. The weakness stays on record, is not counted or patched meanwhile, and comes back by itself when the time is up. **Stop setting it aside** brings it back at once.
