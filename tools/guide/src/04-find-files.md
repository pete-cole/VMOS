title: Find files
group: Everyday
lead: Search inside every machine at once, even the ones that are switched off, and edit or send a file.

![Search results](shot:09-find-results)

VMOS looks inside each machine's disk without starting it. It reads Linux (ext2/3/4), Windows (NTFS) and FAT disks. Text, PDF and Office files are searched by what is written inside them, not only by name.

!!! note "A Windows disk's own folders are left out"
    On a Windows system disk the folders `Windows`, `Program Files`, `Program Files (x86)` and `ProgramData` (and the recycle bin and recovery folders) are not listed. They hold hundreds of thousands of files nobody searches for, and the search index lives in memory. Your own files, such as those in `Users`, are listed as before. Only the first part of a very long text file is searched.

## Search

1. Open **Find files**.
2. Type part of a file name, or a word you remember from inside a document.
3. Results list the machine, the path, the size and the version. Press one to preview it.

!!! note "A file saved a moment ago may not show yet"
    A machine is indexed again when it is suspended or shut down. Suspend it (it resumes instantly) and the new file becomes searchable.

## Preview and edit

![Preview](shot:10-find-preview)

1. Press a result. Text files show their contents. Binary files show a preview only.
2. To change a text file, edit it and press **Save edit…**. This needs your admin password.
3. If the machine is **off**, the edit is written straight into its disk (this takes up to half a minute) and is there when the machine starts. Nothing has to be installed in the machine. If it is **awake or frozen**, the edit waits under **Edits and transfers** and is written in when the machine is completely switched off, or press **Retry now** after shutting it down. (If you put the optional helper in an awake machine, the change is written in at once.)

!!! tip "Conflicts are safe"
    If someone changed the same file inside the machine meanwhile, nothing is overwritten. Your version is saved next to it with `.vmos-conflict` in the name.

## Send a file to another machine

1. Open a result and press **Send to another machine…**.
2. Choose the destination machine.
3. Press **Approve and send** and type the admin password. The file lands in the destination's inbox and the activity log records it.

See also [Files & windows](topic:net-files) for sending a file and opening a short network window.
