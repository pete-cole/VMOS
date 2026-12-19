title: System
group: System and help
lead: Is this server ready to run your machines? Run the self-test and copy diagnostics.

![System](shot:17-system)

## Check the server

Open **System**. Each line is one thing Yado One needs, with a green tick, an amber warning or a red cross. A warning or cross tells you what to do and often gives a command to copy and run on the server. After fixing something, press **Check again**.

| Line | What it means |
|---|---|
| **Fast virtualization (KVM)** | If amber, machines run very slowly. Turn on Intel VT-x or AMD-V in the BIOS. If this server is itself a virtual machine (Hyper-V on Windows), turn on nested virtualization: in PowerShell on Windows run `Set-VMProcessor -VMName <name> -ExposeVirtualizationExtensions $true` (the server's VM must be off), then start it. |
| **QEMU (runs your machines)** | Red means nothing can run until it is installed. |
| **Disk converter (qemu-img)** | Needed to import `.vmdk`, `.qcow2`, `.vhd`, `.vhdx` and `.vdi` disks. |
| **UEFI firmware (OVMF)** | Some installer discs only start with it. |
| **Memory-only workspace** | Decrypted working files live in memory, never on disk. Red means they could touch a disk. |
| **Memory available** | Plan for the memory of **one** machine at a time plus about 1 GB for Yado One. |
| **Storage space** | A typical machine needs 20 to 60 GB, plus room for restore points and backups. |
| **Vault folder is writable** | Red means Yado One cannot save anything. The page shows the command to fix it. |
| **Image library folder** | Where installers and disks go. |
| **Browser screen support** | The web server can carry a machine's screen to your browser. |

## Run the self-test

1. Make sure nothing is awake (suspend the machine first: the test needs the memory to itself).
2. Press **Run the self-test**.
3. Yado One boots a tiny machine from your own encrypted vault and proves each step: encrypted disk, boot, display, freeze, resume. It takes about 10 seconds and leaves nothing behind.
4. **Everything works** means the server is fine. If a step fails, the page names it.

## About

Shows the Yado One version. **Replay the tour** starts the welcome tour again. **Copy diagnostics** copies a report to send when you ask for help. It contains **no passwords or file names**.
