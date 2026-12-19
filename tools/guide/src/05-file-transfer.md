title: File transfer
group: Everyday
lead: Browse a machine's disk folder by folder, send files from your computer into a folder you choose, and download a file. Nothing is installed in the machine.

Yado One reads a machine's disk from outside, the same way [Find files](topic:find-files) does. That is why nothing has to be installed inside the machine, on yours or on a customer's.

## Open it

1. Open **Machines**.
2. On the machine's card, press **⋮** and choose **File transfer**.
3. Choose the machine at the top if you want a different one. A **private** machine (one that belongs to a person) is not listed: only its owner can open it.

The page shows the folders of the machine's disk. Press a folder to go into it. The path across the top takes you back, and **Up** goes up one folder. A machine with more than one disk or partition has a button for each.

!!! note "You see what is saved on the disk"
    If the machine is awake or frozen, the page shows what is saved on its disk, which can be a little behind what is on its screen (a file that was only just created may not be there yet).

## Send files into a folder

1. Go to the folder you want the files to land in.
2. Press **Upload here…** and choose files, or drop files from your computer on the folder panel. Folders are left out: send a folder as a zip file.
3. Type the admin password when asked. The files are sent, sealed in the vault, and written to the machine.

If a file with the same name is already in the folder, Yado One adds a number (`report (2).pdf`) so nothing is overwritten. Tick **Replace files that already have the same name** to replace it instead.

### When the files arrive

| The machine is | What happens |
|---|---|
| **Off** | The files are written straight into its disk, which takes up to half a minute. They are there when the machine starts. |
| **Awake or frozen** | The files are kept safely and written into its disk when the machine is switched off completely. A line under the folder says how many are waiting, and **See what is waiting** opens the list under [Find files](topic:find-files). |

!!! tip "Into a machine that is awake right now"
    Drag the files onto the machine's screen on the [Screen](topic:screen) page, or copy them and press Ctrl+V there. They appear inside the machine as a CD drive.

## Download a file

Press **Download** at the end of a file's row. The download is recorded in the activity log.

## Good to know

* **Size.** A single upload can be up to 512 MB in total, and 200 files. The limit is set with `VMOS_MAX_UPLOAD_MB` on the server. Files are held in the server's memory while they are sent, so a small server may refuse a large upload.
* **Which disks.** Linux disks (ext2, ext3, ext4) and Windows disks (NTFS) can be browsed and written to, as can FAT disks. If a disk is encrypted inside the machine (for example with BitLocker), Yado One cannot read it.
* **Windows.** A Windows machine's own folders such as `Windows` can be browsed, but put your files somewhere that belongs to a person, such as `Users`. Files written while Windows is off are there the next time it starts. If Windows was not shut down completely (Fast Startup keeps part of it asleep), the write is refused and the reason is shown under [Find files](topic:find-files): restart it once from the Start menu, switch it off, and send again.
* **Everything is recorded.** Each upload and download is in the activity log with who did it, the folder, and a checksum of each file.
* **If the disk tool is missing.** The page says uploads are paused and why. Browsing and downloading still work.

!!! note "Not tested on a real Windows disk"
    Reading and writing were tested on real Linux disks. NTFS is handled by the same tools, but try a small file first on a Windows machine.
