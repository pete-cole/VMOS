title: Performance
group: System and help
lead: How hard the server is working right now: which processor cores are busy, how much memory is in use and which program holds it, and how full the disk is and what is filling it.

![Performance](shot:19-performance)

## The processor

Open **Performance**. The **Processor** card shows one square for every logical core of the server. A square that is **yellow** is working, a **dark** one is waiting, and the number inside it is how busy that core is, in percent. A square glows more the harder its core works.

Under the squares you see how many cores the server has, how busy they are together, and the *load average* (how many programs were waiting for a core over the last 1, 5 and 15 minutes; a number above the core count means the server is overloaded). When a machine is awake the card also says how many cores it may use.

## The memory

The **Memory** card has three numbers and a graph.

* **Total memory** is all the memory the server has.
* **In use** is memory that programs hold and the server cannot simply take back.
* **Available** is what is left for a new program, including memory that holds only saved copies of files, which is given back the moment it is needed.

The graph is black with yellow grid lines. The thick line with the glow is memory **in use**, the dashed line is **available**, and the bright line along the top is the **total**. Choose **1 minute**, **5 minutes** or **20 minutes** to change how far back it goes. Move the pointer over it to read the exact numbers for any moment. Yado One keeps taking readings while nobody has the page open, so the graph already has a past when you arrive.

## What is using the memory

The list under the graph shows who holds the memory that is in use, biggest first, with the share of the server's total each one has.

| Line | What it is |
|---|---|
| **The awake machine** (named, and marked *awake*) | The machine you are running. It also says how much memory the machine was given. With several awake, each is named. |
| **Yado One** | Yado One itself, including the search index it keeps in memory. |
| **Yado One helpers** | Programs Yado One started for a job, such as installing updates into a switched-off machine or writing files into one. They appear only while the job runs. |
| **Other programs** | Everything else on the server (the desktop, a browser, and so on), one line per program, and the small ones added together. |
| **System and drivers** | Memory that belongs to the operating system of the server and no program in particular. |
| **Available** | What is free, and what the server will hand back when needed. |

## The storage

Under the memory list, the **Storage** card is about the disk that holds your vault: your machines, their restore points, the weekly backups and the image library.

![Storage](shot:19b-storage)

At the top are three numbers and a bar: **Total storage** (the size of the disk), **In use**, and **Available**. When less than a tenth of the disk is left (or less than 10 GB, whichever is more) the bar turns orange and a note appears above it; when almost nothing is left (less than 2 percent, or less than 2 GB, whichever is more) it turns red. A disk that is completely full is the most common reason a server stops working in odd ways: machines cannot save, the vault cannot write, and pages say *Internal Server Error*. Act on the orange note before it turns red.

Below the bar, **What is using the storage** lists what takes up the room, biggest first, with the share of the whole disk each one has.

| Line | What it is |
|---|---|
| **Machine disks** | What each machine has written to its disk. A machine's disk is a *sparse* file: it only grows as the machine writes, so a machine made with a 200 GB disk may use far less. |
| **Restore points** | The saved states you can go back to. They are pruned automatically; the list of machines below shows which machine holds how many. |
| **Install discs kept inside machines** | Each machine keeps a sealed copy of the disc it was installed from. Once the system is installed you can eject it from the machine's page, which gives the room back. |
| **Frozen memory** | Memory saved when a machine was frozen. It is used up when the machine resumes. |
| **Weekly backups** | The backup sets: one a week, each holding only what changed since the one before. Yado One keeps the last two weeks and merges older sets into the oldest one it keeps, so you do not clear them from this page. Copy them to another disk for safety. |
| **Image library** | Installer discs and disk images you downloaded or uploaded. |
| **Unfinished downloads** | Pieces of downloads that did not finish. |
| **Vulnerability database, web-filter lists, the Developers copy of the code, the tool for opening switched-off machines** | Things Yado One downloaded or made itself. They are small, and they are made again when needed. |
| **Vault records** | Settings, people, the activity log. Never removed. |
| **Everything else on this disk** | Ubuntu itself, programs, the desktop, logs and anything else on the same disk. Yado One cannot clear these safely from here. If this line is large, run `sudo apt-get clean` and `sudo journalctl --vacuum-size=200M` on the server to free some of it. |

A line marked **another disk** is stored on a different disk from the vault, so it is not counted against the bar. Most lines have an **Open** link to the page where you deal with them: **Machines**, **Restore points** or **Security and Vulnerabilities**.

**Machines, biggest first** opens a list of every machine with how much it holds (disk, restore points, install disc, frozen memory), how many days it has been unchanged, and whether it can be erased from here.

## Cleaning up the storage

Press **Clean up system storage** (the button under the list). Yado One shows what it found, with the size of each item, and you tick what should go. Nothing is removed until you press the button in the window and approve with the admin password.

![Clean up system storage](shot:19c-clean-storage)

The items come in three kinds:

* **Safe to clear** is ticked for you: pieces of downloads that never finished, and temporary files left when Yado One was stopped in the middle of saving.
* **Have a look first** is never ticked until you choose it: folders in the vault that belong to no machine in the list (left behind by an interrupted delete), and the biggest files in the image library. A library file can be downloaded again, but you may have uploaded it yourself.
* **Erases a machine for good** lists machines nobody has changed for 45 days or more. Choosing one asks a second question before the password, because the machine's disk, restore points and saved memory cannot be brought back. A template, a machine that belongs to a person, the machine that is awake, and a machine Yado One is working on are never offered here.

The window adds up **You will free about** as you tick. When it is done, a message says how much was freed; anything that could not be cleared is named with the reason, and the rest still goes ahead. The numbers are measured again right away.

!!! note "What the button never touches"
    Weekly backups, the vault's records (your people, settings and the activity log), the vulnerability database, the web-filter lists and the Developers copy of the code are never cleared from here, and neither is anything outside the vault. If the disk is full and the list has nothing left to offer, the remedies are to copy the weekly backups to another disk (Yado One already merges away anything older than two weeks), to remove machines you no longer need from **Machines**, or to give the server a bigger disk (the next section).

## Giving the server a bigger disk

When the list has nothing left to offer, the lasting fix is a bigger disk. If the server is a virtual machine in Hyper-V, this is how it was done on a server that had filled its 100 GB disk completely:

1. Shut the server down. In an administrator PowerShell on the Windows host, turn off automatic checkpoints, which quietly pile up changes next to the disk: `Set-VM -Name "Ubuntu" -AutomaticCheckpointsEnabled $false` (use your machine's name). Delete any checkpoint that is listed in Hyper-V Manager, and wait for it to merge.
2. Find the disk file with `Get-VMHardDiskDrive -VMName "Ubuntu" | Format-List Path`. It must end in `.vhdx`; if it ends in `.avhdx` a checkpoint is still there.
3. Enlarge it: `Resize-VHD -Path "<the path from step 2>" -SizeBytes 512GB`. Type the real path between the quotes.
4. Start the server. Run `lsblk` to see the disk and its partitions, then grow the partition that holds `/` and its file system. On an Ubuntu server whose root is the first partition of `sda`: `sudo growpart /dev/sda 1` followed by `sudo resize2fs /dev/sda1`. If the disk is so full that `growpart` complains it cannot make a temporary file, run it as `sudo TMPDIR=/dev/shm growpart /dev/sda 1`.
5. Open **Performance** again and press **Measure again**: **Total storage** shows the new size.

!!! warning "Check the device names first"
    `/dev/sda` and `/dev/sda1` are the usual names, not a promise. Read the `lsblk` output before you run `growpart` or `resize2fs`, and use the names it shows for the partition mounted on `/`. A Yado One server on a different hypervisor or on real hardware needs that hypervisor's own way to enlarge the disk before step 4.

!!! tip "The server keeps running out of memory"
    Look at the awake machine and at **Yado One**. If the two add up to nearly the total, give the server more memory (in Hyper-V Manager, or in the settings of whatever runs it), or give the machine less in its settings. When the server runs out of memory it ends the biggest program, which is usually the awake machine. Yado One notices, says so in its log and tells you why an update stopped.

!!! note "Who can see this page"
    Anyone signed in to the console, which means administrators. People who sign in at the portal see only their own machine.
