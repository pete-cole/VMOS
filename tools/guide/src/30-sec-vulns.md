title: Security: Vulnerabilities
group: Security and Vulnerabilities
lead: See which weaknesses affect your machines, patch them with one click, and get proof the patch worked.

![Vulnerabilities](shot:50-vuln-overview)

VMOS keeps a list of what is installed on every machine and checks it each day against public vulnerability databases. When something is wrong it tells you which machines are affected, patches them with one click, and then proves the patch worked.

## Before you start

1. **Nothing has to be installed in your machines.** VMOS reads the list of software straight from each machine's disk, whether the machine is on, frozen or off, and never starts it to do so. This works for Linux machines that keep their packages in the apt database (Ubuntu, Debian, Mint, Kali) and for Windows, on ordinary ext4, NTFS or FAT disks. A disk VMOS cannot open from outside (encrypted, logical volumes, XFS or Btrfs) can be read through the optional helper instead (see [Screen](topic:screen)).
2. The list is **as last written to the disk**. A machine that is running may not yet have written its latest changes, and a Windows machine cannot say that it is waiting for a restart. Shutting a machine down gives the most accurate reading.
3. Private machines belong to one person and cannot be read from here. Patch their **template** instead, then give people new copies (see [Templates](topic:templates)).

## The first page

The big line at the top is the answer: *Nothing known is wrong with the N machines VMOS has read*, or *N weaknesses need action now* (red, being exploited or critical), or amber for weaknesses that should be patched. Below it: when the last check was and when the next one is.

* **Check now** reads the machines and compares them with the latest lists. It takes a minute and **changes nothing**.
* **Patch everything (N)** fixes every weakness that has an update VMOS can install.
* Notes appear for anything not covered: machines that need a restart, machines that could not be read or whose reading is older than a day and a half, private machines, or sources that have not been reachable for two days.

The **Security and Vulnerabilities** item in the menu shows a number: red for weaknesses being exploited, amber for what can be patched or needs a restart.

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
4. **Linux machines are updated from outside, on their disk, while switched off.** VMOS runs the machine's own package manager on the machine's own disk, using the server's Internet connection. A machine that is open is asked to shut down (the way its power button does), updated and started again; a frozen machine is switched off and stays off. Save your work in an open machine first. Machines that are already off are updated without being started at all, and the machine you have open is not disturbed.
    **Windows machines install their own updates** (Windows Update), so VMOS asks Windows to do it, without anything installed in the machine. While the machine is switched off, VMOS puts a one-time job on its disk and starts it. Windows runs the job once: it installs what Windows Update offers, restarts if it has to, and switches the machine off. VMOS then removes the job, reads the disk and proves the fix (if VMOS itself is restarted in the middle, it removes the leftover job as soon as the machine is off). It usually takes **30 to 90 minutes**, nobody can use the machine meanwhile, and it **cannot be cancelled once Windows has started**. An open Windows machine is shut down first and started again afterwards; save your work first.
    Tick **Practice run first** to try it without installing anything: Windows tells VMOS what it would install, and the machine is switched off again. Do this once on each kind of Windows machine you have.
5. Type the **admin password** to approve and press the patch button. Every change is written to the activity log.

![The patch box](shot:52-patch-dialog)

6. Follow the progress. You can leave the page; patching carries on.

![Patching in progress](shot:53-patch-running)

7. At the end every machine is **read again**, and only what that second reading confirms is shown as fixed. You see old and new versions for each program, whether a restore point was made, and what is left for you.

![The proof](shot:54-patch-results)

![The page afterwards](shot:55-vuln-after)

!!! tip "If a weakness stays"
    *Updated, still below the fix* means the update came but the machine still runs the old code: usually it needs a restart. Press **Restart** (from the note, or in [Machines](topic:machines)).

## Set a weakness aside

Use this when you have decided the risk is acceptable, for example because the machine cannot be reached from outside.

1. Open the weakness and press **Set aside**.
2. Choose which machines and for how long, and write the **Reason** (kept in the record).
3. The weakness stays on record, is not counted or patched meanwhile, and comes back by itself when the time is up. **Stop setting it aside** brings it back at once.
