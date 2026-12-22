title: Machines
group: Everyday
lead: Create a machine, start it, freeze it, change it, recover it or delete it.

![Machines](shot:02-machines)

Each card is one machine. A green dot means it is **awake**. A snowflake or "Frozen" means it is **suspended** (saved exactly as it was, and it carries on from that moment). "Sealed" or "Off" means it is switched off and stored encrypted.

!!! note "Several at once"
    Several machines can be awake together. Before each one is turned on Yado One checks the server: the memory the awake machines will use, a share kept for the server itself, the virtual processors given out (at most two for every real core), and whether the server is already struggling. If there is no room the machine is **not** started, nothing else is touched, and the message says what to turn off. The panel at the top of this page shows how much of the server the awake machines take and how big a machine would still fit.

    The first machine is always started. Each awake machine has its own **Suspend** and **Shut down** buttons, and **Open screen** brings its screen to the front (with several awake, the screen page has a list to choose from).

    **Lab switch.** *Several machines at once* has an on/off switch (it asks for the admin password). Off gives the older behaviour: one machine awake at a time, and starting another freezes the awake one first. The switch cannot be turned off while more than one machine is awake.

## Create a machine

1. Press **New machine**.
2. Choose what to do:
    * **Download an operating system**: pick Ubuntu, Debian, Fedora, Rocky, Windows and more from a live list. Yado One downloads and checks it for you.
    * **Install a new operating system**: you have an installer (`.iso`). Drop the file in, or choose one from the image library.
    * **Bring an existing machine**: you have a disk file from VMware, VirtualBox or Hyper-V (`.vmdk`, `.qcow2`, `.vhd`, `.vhdx`, `.vdi`, `.img`).
    * **A blank machine**: advanced.
3. Say what kind of system it will run. **Linux, BSD and most modern systems** is fastest. Choose **Windows, or something older / not sure** for Windows or anything that fails to start the first way.
4. Pick a size and a name.

   | Size | CPUs | Memory | Disk |
   |---|---|---|---|
   | Light | 1 | 2 GB | 20 GB |
   | Standard | 2 | 4 GB | 60 GB |
   | Heavy | 4 | 8 GB | 120 GB |

   Disk space is only used as the machine fills it.
5. **Does this machine need internet access?** Leave **Yes** for most machines: it goes in the Machines zone, which may use the internet. Choose **No, keep it offline** for a machine that must stay isolated: it is made with no network at all (it cannot reach the internet, this server or other machines). You can change it later in the machine's **Settings**, or give it a zone with limited access under **Share & network**.
6. Under **Who is it for?** choose **Shared** (opened from this console) or a person. A person's machine is **private**: it has its own key that only their password opens. If you tick **Also make a one-time recovery code**, it is shown once; keep it offline.
7. Press **Continue** through the pages, then **Create machine** (or **Download and install** when Yado One is fetching the system for you). For an installer, the machine starts and the installer appears on the [Screen](topic:screen).

![Choosing an installer](shot:03-new-1)

![Choosing the kind of system](shot:03-new-iso)

![Size and name](shot:03-new-2)

![Who the machine is for](shot:03-new-3)

!!! tip "Windows"
    **A Windows disc is recognised, and the machine is built for it.** Whatever you choose on the screen, a Windows installer disc (Windows 10, Windows 11 or Windows Server) gets the machine Windows needs: the **Windows** device set, **UEFI** firmware (Windows 11 only supports UEFI), at least **4 GB** of memory, **2 processors** and a **64 GB** disk, and the setup disc that skips the TPM and Secure Boot checks. Yado One tells you what it changed. A Windows machine also gets an ordinary, fixed processor type and the timer settings Windows asks a hypervisor for, rather than whatever processor the server happens to have: this is what prevents the blue screen `SYSTEM_THREAD_EXCEPTION_NOT_HANDLED (0x7E)` that Windows 11 can show on some servers. It needs **hardware virtualization** (KVM): if the server has none, for example a Hyper-V server without nested virtualization, Yado One says so when the machine starts, because Windows 11 in software emulation is very slow and may crash. The same notice appears when the server has KVM but Yado One cannot open it (the *System* page says so and shows the command that fixes it; updating Yado One fixes it for good), because that also leaves Windows in software emulation. A machine made by an older version of Yado One keeps its old settings: delete it and create it again from the same disc.

    On the size page, for Windows 11, there is a ticked-by-default option to skip the Windows 11 checks (leave it on unless you have a reason). Yado One never installs anything in the machine: it reads and edits the machine's disk from outside, and the box only attaches a small setup disc that Windows Setup reads.

!!! tip "Windows drivers, screen size and speed"
    **Every Windows machine also gets the Windows drivers disc**, an extra CD drive named *virtio-win* that Red Hat publishes for exactly this. The server downloads it once (about 0.7 GB, shared by every Windows machine, from `fedorapeople.org`; if the first address does not answer it tries the next, and the machine's **Settings** show the reasons if none does, together with the folder where you can put a copy of `virtio-win.iso` yourself) and a new Windows machine waits for it before it starts, so the installer never runs without it. While Windows sets up, the small setup disc copies the drivers into Windows, before anyone signs in. Windows checks the Microsoft signature of every driver itself, and the script reaches for nothing on a network. A line in the log, `C:\Windows\Temp\vmos-drivers.log` inside Windows, says what was added. The same script also installs the small **screen size service** that comes with the display driver, which is what lets Windows follow the size of the Yado One window and fill the screen when you go full screen.

    **The screen size.** A new Windows machine starts with the standard display, which Windows cannot resize (it stays at 1024 x 768). When Windows has finished installing and starts from its own disk, press **Improved display…** on the machine's card (or set **Display** to **Improved** in its **Settings**). The next time the machine starts, **Settings, System, Display** in Windows lets you pick a bigger size. If the screen stays black after switching, set **Display** back to **Standard**. It is a separate step, on purpose: it only works once the drivers are inside Windows, and a black screen on a machine you have just built is worse than a small one.

    **Network and disk** need no extra driver: Windows already has drivers for the machine's Intel network card and SATA disk, which is why they are kept. **Speed** comes mostly from hardware virtualization (KVM) being on, which the System page checks. **A Windows that is already installed** (made before this) can have the drivers too: in **Settings**, tick **Windows drivers disc**, set **Display** to **Improved**, save, and start the machine. Then press **Install display driver…** on its card and **Send the helper into Windows**: a small drive named *VMOS_DROP* appears in File Explorer. Double-click **Install display driver** on it, answer Yes, wait for the window to say it has finished, and restart Windows. From then on the screen follows the size of the Yado One window (and the full screen), and **Settings, System, Display** can change it as well. If it does not, `C:\Windows\Temp\vmos-drivers.log` inside Windows says why.

!!! tip "Faster disk from the start (virtio-blk)"
    A Windows machine's disk is on the ordinary, compatible controller by default, which Windows already has a driver for. Setting **Disk** to **Faster (virtio-blk)** in the machine's **Settings** *before its first start* means Windows Setup cannot see any disk to install onto at all until it is given that storage driver by hand -- the small setup disc that copies in every other driver automatically does not get the chance to run until Windows is already on the disk.

    1. In the new machine's **Settings**, before starting it for the first time: tick **Drivers Disk (an extra CD drive, installs itself)**, set **Disk** to **Faster (virtio-blk)**, and save.
    2. Start the machine. Windows Setup runs as usual until **Where do you want to install Windows?** shows no disk at all.
    3. Press **Load driver**, then **Browse**.
    4. Open the **VMOS_DRIVERS** drive, then **viostor**, then the folder for the Windows version being installed (**w11** for Windows 11, **w10** for Windows 10, and so on), then **amd64**.
    5. Press **OK**. Setup lists **Red Hat VirtIO SCSI controller** (the driver's own name, even though the folder is called *viostor*) -- select it and press **Next**.
    6. The machine's disk now appears. Continue the installation as usual.

    From here on nothing else needs to be done by hand: once Windows is installed, the same drivers disc's setup script still copies in the network, display and every other driver on its own, before anyone signs in.

## When the installer finishes

1. Let the installer finish and restart the machine from inside.
2. On the machine card, press **Installation finished…** (it shows while the install disc is still attached) and confirm **Yes, installation is finished**. Yado One removes the install disc. If the machine is still running, this happens when it powers off.

## Start, freeze and switch off

1. **Start** (or **Resume** for a frozen machine) wakes it and opens its screen.
2. **Suspend** freezes it. Its memory is encrypted into the vault.
3. **Shut down** presses the power button. If the machine does not respond within 45 seconds, use **Force off** on the [Screen](topic:screen) page, which is like pulling the plug: anything unsaved inside is lost.

![A frozen machine](shot:07-machines-frozen)

## The ⋮ menu

![The machine menu](shot:04-machine-menu)

| Choice | What it does |
|---|---|
| **Settings** | Name, memory, CPUs and hardware type. Only the name can be changed while the machine is awake or frozen. |
| **Restore points** | Opens [Restore points](topic:restore-points) for this machine. |
| **File transfer** | Browse the machine's disk and send files into a folder you choose: [File transfer](topic:file-transfer). Not shown for a private machine. |
| **Assign to a person…** | Hands a machine you have set up to a person, so it becomes their private machine: see *Assigning a machine to a person* below. Not shown for a private machine or a template. |
| **Recover with a code…** | For a private machine whose person forgot their password: gives access to someone you choose, with the recovery code. Needs the admin password. |
| **Delete…** | Erases the machine, its restore points and its saved memory. Cannot be undone. |

![Machine settings](shot:25-machine-settings)

## Assigning a machine to a person

Set a machine up first, as you like: install the system, add software, put files in with [File transfer](topic:file-transfer). When it is ready, open its **⋮ menu → Assign to a person…**, choose the person and press **Assign**. Yado One asks for the admin password, then seals the machine's disk, restore points and anything saved for it under a new key that only that person holds. A large disk takes a few minutes: keep the window open, and the machine cannot be started meanwhile. It is copied beside the old one and swapped in at the end, so a power cut never leaves it half done.

* **The machine must be switched off completely.** A frozen machine keeps its memory, which you could still read, so start it and shut it down first.
* **One person can have several machines.** Each has its own key. They choose between them in the portal, and a person has one of their machines awake at a time.
* **Tick *Also make a one-time recovery code*** if you want a way in when they forget their password. It is shown once, when the sealing finishes.
* **It cannot be undone from here.** From then on you cannot open, watch, search, copy files to or from, or back up that machine, and you cannot give it to someone else without the person's recovery code. Take any backup you want first.
* A machine made from a template can be assigned like any other (**Templates → Make a machine**). A template itself cannot: it is shared on purpose.

## The image library

Press **Image library** to see installers and disks you have added. You can drop in a file, remove one, or copy a large file straight into the folder shown on the server (for example with `scp`). The **Yado One Kiosk Browser** disc appears here once built (see [Roles](topic:roles)).

![The image library](shot:24-image-library)

## If something goes wrong

* **A machine will not start.** Check [System](topic:system): it must say the server is ready, and *No KVM* means machines run very slowly.
* **Not enough memory.** The new-machine page warns when the server has little memory free. Pick a smaller size.
* **The screen is black.** Press **Reconnect** on the [Screen](topic:screen). If that fails, start the machine again from here.
