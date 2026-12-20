title: Storage
group: Everyday
lead: Add drives, join them into a pool (with RAID if you want protection), make encrypted volumes for your machines, share folders over the network, and connect a NAS or cloud storage. Every step says in plain words what it does and shows the exact commands first.

**Storage** is in the left menu. Looking at the page needs only the signed-in console. **Every change asks for the admin password** (or an open admin window, see [Developers](topic:developers)), and is written to the log. The Public Preview cannot reach this page.

The pictures on this page come from the Hot Staging Zone, where the drives are made up, so you can try every step without touching a real drive. On your real server the page shows your real drives.

!!! note "What is not built yet"
    Changing a pool later (adding a drive, replacing a failed one, growing it) and making a volume bigger or smaller are **planned but not available yet**. Choose your pool layout and volume sizes with that in mind. See [Limits](topic:limits) for what has and has not been tried on real equipment.

## The page at a glance

![The Storage page, Start here tab](shot:48-storage-start)

The top buttons are **Search for new drives** and the **Add storage** drop-down. Under them are six tabs, each with its count:

| Tab | What it is for |
|---|---|
| **Start here** | Totals, and cards that ask *what do you want to do?* and take you to the right wizard |
| **Drives** | Every drive the server can see, with its state and health |
| **Pools** | Drives joined together (with or without RAID), and the server's own drive |
| **Volumes** | Encrypted disks that machines can use |
| **Shares** | Folders other computers can open (SMB or NFS) |
| **Network and cloud** | A NAS or file server, and cloud storage |

If you are not sure where to begin, use **Start here**. Its cards are: **I added new drives**, **Keep my data safe if a drive fails**, **Use drives that already have my data**, **A machine needs more space**, **Share a folder with other computers**, **Use a NAS or file server** and **Use cloud storage**. Each one opens the right wizard.

![The Add storage menu](shot:48-storage-menu)

The **Add storage** drop-down has the same five jobs: **Drives or a RAID pool**, **A volume for a machine**, **A shared folder**, **A NAS or file server** and **Cloud storage**.

## Finding and checking drives

1. Plug the new drive into the server.
2. Open **Storage** and press **Search for new drives**. Yado One looks again at what is connected, and a new drive appears on the **Drives** tab.
3. Read the state on each drive. It is one of **Free** (blank and ready), **In a pool**, **Part of a RAID**, **In use**, or **Holds data** (older files or partitions are on it, listed in plain words). The server's own system drive is marked **System** and can never be erased here.
4. Press **Check drive health** to read each drive's own SMART report. Drives that report trouble are marked.

![The Drives tab](shot:48-storage-drives)

!!! warning "Using a drive erases it"
    Making a pool from a drive erases everything on it. A drive that **Holds data** is highlighted so you can see what you would lose. Nothing is erased until the last step, and only after you tick that you understand.

## Make a pool (the Add storage wizard)

A **pool** is one or more drives made into a single place to keep things. Open **Add storage** → **Drives or a RAID pool** (or the **Pools** tab). The wizard has five steps, ticked off at the top as you go.

1. **Drives.** Tick the free drives to use. Drives that cannot be used are listed underneath with the reason.
2. **Layout.** Choose what matters most to you (**Keep my data safe**, **A good mix of both**, **As much space as possible**, **As fast as possible**) and Yado One marks the layout it suggests. Every layout card shows how much usable space you get, how many drives may fail, and plain warnings (for example that drives of different sizes waste space).
3. **Name.** Give the pool a name (only for you) and pick the format: **ext4 (recommended)**, or **XFS** for very large files. XFS cannot be made smaller later.
4. **Review.** A table of the drives that will be erased, a numbered list of **What will happen**, and **Show the exact commands** if you want to read them. Tick **I understand that the data on these drives is erased and cannot be brought back.** and press **Create the pool**. Yado One asks for the admin password.
5. **Making it.** Progress is shown. A mirror or RAID may keep building in the background for hours; it is safe to use while it does.

![Choosing how the drives are joined](shot:48-storage-wiz-layout)

![Check it, then create it](shot:48-storage-wiz-review)

### The layouts

| Layout | Drives needed | How many drives may fail |
|---|---|---|
| **Single drive** | 1 | None |
| **Span (JBOD)** | 2 to 24 | None. Drives are joined end to end for the most space; if one fails you lose part of the data |
| **Stripe (RAID 0)** | 2 to 24 | None. Fastest, but if any one drive fails everything is lost |
| **Mirror (RAID 1)** | 2 to 8 | All but one. Every drive holds a full copy |
| **RAID 5** | 3 to 24 | One |
| **RAID 6** | 4 to 24 | Two |
| **Mirrored stripes (RAID 10)** | 4 to 24 | One in each mirrored pair. Fast, and half the space |

With **one drive there is no protection**: if it fails, what is on it is gone. The wizard says so, and suggests adding a second drive and choosing a mirror if the data matters.

!!! tip "RAID is not a backup"
    A mirror or RAID keeps the pool working when a drive fails. It does not help if you delete something by mistake, or if a machine is infected. Keep copies somewhere else too (the [Restore points](topic:restore-points) page is for rewinding a machine).

## Use what is already there

If the server already has an ext4, XFS or Btrfs filesystem, or a Linux RAID array, that is not in use, you can take it over **as it is, with nothing erased**. On the **Pools** tab press **Use what is already there**, choose what to use, give it a name and confirm.

## The pools page and removing a pool

![The Pools tab](shot:48-storage-pools)

**This server's main drive** is always listed. Machines' disks and any volumes made here live on the server's own drive, so they have **no extra protection**. Each pool card shows its health, how full it is and its volumes, with these buttons:

* **New volume** makes a volume on that pool.
* **Details** shows what the pool is made of, and the commands to look at it yourself.
* **Remove…** takes the pool apart. You choose to **keep the data** or to **erase** it (then you type the pool's name to confirm). **A pool that still has volumes on it cannot be removed.** Delete or move the volumes first.

If a pool's folder is missing, the card says **Not available** with the reason, and machines that use its volumes will not start until it is back.

## Volumes: extra disks for machines

A **volume** is an extra **encrypted** disk, kept inside a pool. A machine sees it as a new drive. Volumes are thin: the size you choose is what the machine sees, but only what the machine really writes takes space.

![Making a volume](shot:48-storage-volume-new)

1. Open the **Volumes** tab and press **New volume** (or use **New volume** on a pool).
2. **Name** it (only for you), choose **Which pool**, and set the **Size** in GB (the buttons give 10, 50, 100 and 500).
3. If you like, tick the machines to **give it to now**, and choose **Read and write** or **Read only** for each. You can do this later.
4. Press **Create the volume** and confirm with the admin password.

**Choose the size with care.** Making a volume bigger or smaller later is planned but not available yet. The sizes of all volumes on a pool may not add up to more than the pool holds.

### Rules for giving volumes to machines

* A volume can be attached to a machine **only while that machine is completely switched off**. Switch the machine off first.
* One machine may **read and write** a volume, or **any number** of machines may **read only** it. Not both at once.
* A machine can have at most **6 volumes**.
* A person's own machine, and a template copy, cannot be given volumes.
* To take a volume away, press the **×** on the machine's chip on the volume card. **The data stays on the volume.**

### Using a volume inside the machine

Giving a volume to a machine only makes the disk appear. The first time, you also format it inside the machine.

![How to use it inside a machine](shot:48-storage-volume-inside)

Press **How to use it inside a machine** on the volume card. It shows the exact commands for **Linux**, **Windows**, **macOS** and **FreeBSD**, with a **Copy** button on each. Every volume has a serial number of the form `YADO-…`, shown at the top: that is how the commands find the right disk inside the machine. The steps are always the same: find the disk, prepare it **(first time only, this erases the empty disk)**, mount it, and make it mount at every start.

### Renaming and deleting a volume

**Rename** changes the name only. **Delete…** removes the volume and **all its data**; you type the volume's name to confirm. A volume that is attached to a machine must be taken away from it first.

## Shared folders (SMB and NFS)

A **share** is a folder on this server that other computers can open over the network. The folder can live on a pool, on the server's own drive (**This server's main drive (no extra protection)**) or on a NAS or cloud connection.

![Making a share](shot:48-storage-share-new)

1. Open the **Shares** tab and press **New share**.
2. **Name of the share.** Letters, numbers, dots, dashes and underscores; no spaces; up to 32 characters.
3. **Where** and **Folder.** Choose the pool (or the main drive, or a connection) and a folder name. The folder is made if it is not there.
4. **How can it be opened?** **Windows file sharing (SMB)** works for Windows, macOS, Linux and phones. **NFS** is for Linux and Unix servers (it is not offered on a NAS or cloud connection).
5. **Who can open it?** **Only people I choose**, **Anyone on the network can look, nobody can change**, or **Anyone on the network can look and change**.
6. For **only people I choose**, tick each person and set **Read and write** or **Read only**. **Add a person** makes a name and a password that are **only for sharing**: they cannot sign in to Yado One or the server.
7. For NFS, list the **Computers that may use NFS**, one address or network per line. The whole Internet (`0.0.0.0/0`) is not accepted.
8. **Let these machines reach it** tick the machines that should be able to use the share. Yado One adds the firewall rule for you.
9. Press **Make the share**. Under **More options** are **Read only for everyone**, **Hide it when people browse the server**, a **Comment**, and **Let sharing change what is already in the folder** (needed when the folder already has files in it).

### Opening a share from another computer

![Opening a share from another computer](shot:48-storage-share-open)

On the share's card press **How to open it on a computer**. It shows the address as that computer sees it and the exact steps for **Linux**, **Windows**, **macOS** and **FreeBSD**, with the passwords left as `<placeholders>`. In Windows File Explorer, for example, you type `\\server\share` in the address bar.

Other buttons on the **Shares** tab: **Sharing users** (the people made for sharing; passwords are set once and never kept), and **Apply sharing again**, which rewrites the sharing settings from what you have set up. It is safe to press at any time. **Stop sharing…** stops a share and **keeps the files**.

If the server's sharing programs (Samba, NFS) are not installed, a note with a button offers to install them.

## A NAS or file server

Connect a NAS (Synology, QNAP, TrueNAS, a Windows PC or server, or a Linux server with Samba) so its storage can be shared again, given to machines, or used for volumes.

![Connecting a NAS](shot:48-storage-nas)

1. On the **Network and cloud** tab press **Connect a NAS or file server**, or **Find NAS devices on my network**. The search tries the private networks this server is on and lists what answers as **SMB**, **NFS** or **iSCSI**, with a **Connect with…** button on each. Nothing is sent to the Internet and nothing is changed.
2. Choose how the NAS shares its storage:
    * **Windows file sharing (SMB)**, the usual choice.
    * **NFS**, for Linux and Unix servers.
    * **iSCSI**, a whole disk over the network. It appears under **Drives**, and you use it like any other drive.
3. Open **First, what to switch on at the NAS** for the steps on your kind of NAS.
4. Fill in the **Name**, the **Address of the NAS**, the **Share name on the NAS** (or **Folder on the NAS (export)** for NFS, with **Look up what the NAS offers**), and the user and password. For iSCSI, give the **Target name (IQN)** and, if used, the CHAP user and password (at least 12 characters).
5. Press **Check that this server can reach it** first. **Find it for me** fills the address in from the name.
6. Press **Connect it**.

The logins you type are **kept, encrypted, inside Yado One's protected store**, so a connection can be made again after a restart. They are never shown again on any page.

## Cloud storage (the cloud wizard)

Press **Connect cloud storage** (or **Add storage** → **Cloud storage**). The wizard has **fifty services** in six groups, with a search box and a filter for each group:

| Group | Examples of what is in it |
|---|---|
| **Big cloud platforms** (8) | Amazon S3, Microsoft Azure Blob Storage, Google Cloud Storage, Oracle, IBM, Alibaba, Tencent, Huawei |
| **Cloud file systems (NFS and SMB)** (3) | Azure Files, Amazon EFS, Google Filestore |
| **S3-compatible storage services** (11) | Cloudflare R2, DigitalOcean Spaces, Hetzner Object Storage and others |
| **Backup and archive storage** (8) | Backblaze B2, Wasabi, Hetzner Storage Box and others |
| **A server you run yourself** (8) | SFTP, WebDAV, MinIO, Ceph and other protocols |
| **Personal and team file sync** (12) | Google Drive, OneDrive, Dropbox, Box and others |

Each service card says how it is mounted (**Mounted as a folder**, **Network drive**) and whether you must **Sign in on your own computer first**. Choosing a service opens **three parts**, shown as tabs:

![A cloud service: what to do in the cloud, in Yado One, and how to use it](shot:48-storage-cloud-2)

1. **In** *the service*. What to do on the cloud's own site first (make a bucket, make a user with limited rights, make the keys), with the exact commands and links, the **endpoint**, and **what it costs**. Give Yado One a key that can reach **only what it needs**, so a leak could not touch anything else.
2. **In Yado One.** **Name for this connection** and the fields for that service, each with a note on where to find the value. Choose the **local copy on this server** (see below). Press **Test it first** to check the keys and the address before anything is saved, then **Connect**. The keys travel over the secure connection, are kept encrypted, and are never shown again.
3. **Use it.** Share it from this server, give it to a machine, keep machines' volumes on it (only where the connection can hold volumes), or open it directly inside a machine.

!!! note "Services that sign in through a web page"
    Google Drive, OneDrive, Dropbox and similar services cannot be signed in to from the server. For these, run `rclone config` on **your own computer**, sign in there, and **paste the block** that `rclone config show` prints into Yado One. Only the settings that are needed are kept.

**The local copy on this server** (cloud connections only) has three settings: **Keep files being written until they are uploaded (recommended)**, **Keep every file that is read or written (fastest, uses room)** and **Keep nothing (slowest, no room used)**. **Room it may use (GB)** limits how much the server's drive is used. You can also switch the connection to **Read only**, and **Change keys or folder…** later.

![The cloud wizard](shot:48-storage-cloud)

### What you can do with a connection

On the **Network and cloud** tab each connection (NAS or cloud) has a card with:

* **Share it from this server.** Makes a folder on it into a share (see above).
* **Give it to a machine.** Makes a **separate sign-in for that one machine**. A **password is shown once: write it down now.** It cannot be shown again.
* **How to use it.** The steps for opening it inside a machine.
* **Reconnect**, **Settings**, and **Disconnect…**. Disconnecting does not delete what is stored in the cloud or on the NAS.
* **Keep machines' volumes here** and **Stop keeping volumes here.** Only on connections that can hold volumes: an SMB or NFS network drive (a NAS, or Azure Files, Amazon EFS or Google Filestore). Cloud object storage (such as S3, Backblaze or Google Drive) cannot hold volumes.

## If something does not work

* **"The storage helper is not installed yet."** The page shows this at the top when the server has not been given its storage helper. Run the installer once on the server, then reload the page:

        cd ~/VMOS && git pull && sudo ./deploy/install.sh --lan

* **A programs-needed note.** The server's own sharing programs (Samba, NFS) are installed from the page when you first need them. The programs that connect to a NAS or the cloud are installed by the installer.
* **A pool or share shows "Not available".** The card says why. The usual reasons are a missing folder, a drive that is unplugged, or a NAS that is switched off or unreachable.
* **A volume will not attach.** The machine must be **completely switched off**, and no other machine may already have it for writing.
* **A NAS or cloud service cannot be reached.** Press **Check that this server can reach it** or **Test it first**. Port 445 (Windows file sharing) is often blocked by Internet providers towards Azure Files and Hetzner. The server's own firewall is not changed by Yado One, so a filtered LAN may need ports 445 and 2049 opened by hand.
* **The Hot Staging Zone** (the preview from the [Developers](topic:developers) page) shows made-up drives and does not change anything on the server.

!!! warning "Not tried on real equipment yet"
    Pools, RAID, sharing, NAS and cloud connections were built and tested here against a made-up server and stand-ins for the real tools. They have **not** yet been run against real RAID arrays, real Samba or NFS clients, a real NAS or real cloud accounts. Try each step first with a drive or folder that holds nothing important, and report what you find. The full list is on the [Limits](topic:limits) page.
