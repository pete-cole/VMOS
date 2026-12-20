title: Known limits
group: Testing
lead: What is not built yet or not tested on real equipment, so nothing surprises you.

## How Yado One works by design

* **Several machines can be awake at once, but only as many as the server can carry.** Yado One counts memory (with a share kept for the server) and processors (two virtual for each real core at most) and refuses to start a machine that would not fit; nothing is ever frozen behind anyone's back to make room. A person who wants a machine when there is no room waits in line. With the lab switch off, one machine is awake at a time and starting another freezes the first.
* **Private machines cannot be opened by an administrator.** That is the point. If a person forgets their password, only the recovery code (if one was made) helps.
* **Neither password can be recovered.** Keep both safe.

## Not tested on real equipment yet

* **Windows machines** have not been tested on a real Windows install. Yado One reads a Windows disk from outside (its registry and files, checked here against a real registry file and a real NTFS volume), but a full Windows install has not been run through it. Yado One has Windows install its own updates with a one-time job written onto the switched-off disk; that job has been tested with a pretend Windows, not with a real one, so use the practice run first. Windows 11 needs a TPM and Secure Boot, which Yado One does not provide yet; Windows 10 works.
* **Live vulnerability feeds and real patching** have been tested against stand-ins. Real feeds and a real update run on a real Linux machine (the machine's own package manager, run on its disk from outside, with the server's Internet connection) need your testing. Updating from outside, and writing edited files into a switched-off machine, were tested here with real libguestfs on real ext4 and NTFS disks, using a stand-in package manager because there is no Internet in the lab.
* **Reading and changing a machine from outside only works on disks Yado One and libguestfs can open**: ext4, NTFS, FAT (and, for changes, other common Linux file systems). Encrypted disks, logical volumes, XFS and Btrfs cannot be read by Yado One itself. A Windows machine that was not shut down completely (Fast Startup) cannot be written to from outside; restart it once from the Start menu, then switch it off.
* **Sending files into a machine** (drag onto the screen, or Ctrl+V) is for a machine that is awake, up to 512 MB (set `VMOS_MAX_DROP_MB` to change that) and 200 files at a time, and does not work from the phone app. The CD drive route was tested by plugging a disc into a real running Linux machine under QEMU and reading the files from inside it; it has not been tried in Windows.
* **File transfer** (Machines → ⋮ → File transfer) browses the machine's disk from outside, so it shows what is saved on the disk, not what a running machine holds in memory. Uploads are written while the machine is completely off: for a running or frozen machine they wait and go in when it is switched off. Up to 200 files and 512 MB (`VMOS_MAX_UPLOAD_MB`) at a time, never into a private machine. Tested on a real ext4 disk with real libguestfs; not tested on a real Windows (NTFS) install, and a Windows machine that used Fast Startup has to be restarted once before it can be written to.
* **The Yado One VPN phone app** was tested here in pieces: its WireGuard engine against the real `wireguard-go` program, its update check against a real HTTPS server, its pages in a real browser, and Yado One's firewall text with the real `nft` checker. It has **not** been run on a real Android phone, and the whole path from a real phone through the cloud hub to Yado One has not been tried: that is your testing, and why the Tailscale app stays available. The same goes for installing an update on a real phone.
* **VPN site tunnels** have not been tried against a real second site. Remote access with the WireGuard app has been tested on a real server.
* **Storage** (pools, RAID, volumes, shared folders, a NAS and cloud storage) was built and tested against a made-up server and stand-ins for the real tools. It has **not** been run against real `mdadm`, `sgdisk`, `mkfs` and mounts, real Samba, NFS, `cifs`, iSCSI or `rclone`, or a real guest machine using a volume (only the QEMU command line was checked). The new pool's and the NAS's folders must also reach the Yado One service across its protected file-system view, which has not been checked on a real server. Ubuntu's own `rclone` may be too old for some cloud services (Azure Files uses SMB for that reason). Port 445 is often blocked by Internet providers towards Azure Files and Hetzner. Yado One does not manage the server's own firewall (ufw), so a filtered network may need ports 445 and 2049 opened by hand. Searching the LAN for a NAS probes the private networks the server is on, up to 1024 addresses. The CHAP password of an iSCSI connection is briefly visible in the program's arguments (to the administrator account only).
* **Storage changes that are not built yet:** adding, replacing, growing or removing the drives of an existing RAID pool, growing a pool, and making a volume bigger or smaller. A volume's size is fixed when it is made.

## Features that are recorded but not applied yet

* On a role, **Software they should have** and **Folders they may reach** are saved but not installed or mounted into machines yet.
* The Browser-only (kiosk) role needs its disc built on the server (`sudo ./tools/kiosk/build.sh`, 10 to 20 minutes) before it works.

## Firewall limits

* Rules cannot control traffic between the Internet and your local network (it does not pass through Yado One), or who reaches the Yado One server from outside. Use the server's own firewall (for example `ufw`) for those.
* **Web filtering** checks names only: it cannot see inside encrypted pages or stop a VPN or proxy. Up to four profiles.
* **Threat blocking** uses public lists, which are not perfect. A country means where an address block was registered. It does not stop a flood big enough to fill your Internet line.
* **Speed limits** are rough shaping, not a guarantee.
* If networking is off (`VMOS_NET=none`), rules are a preview only and nothing is enforced.

## Security limits

* Yado One **does not patch the server it runs on**. It shows the commands.
* Private machines cannot be read from the Security page. Patch their template.
* A weakness can only be matched for programs Yado One recognises. You can teach it a name under [Sources & alerts](topic:sec-sources).

## Report anything else

Use the notes in the [Test plan](topic:testing).
