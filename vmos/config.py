import os
from dataclasses import dataclass
from pathlib import Path


def _p(name, default):
    return Path(os.environ.get(name, default))


@dataclass
class Config:
    vault_dir: Path = _p("VMOS_VAULT", "/var/lib/vmos/vault")
    run_dir: Path = _p("VMOS_RUN", "/run/vmos")          # unix sockets (NBD, QMP)
    ram_dir: Path = _p("VMOS_RAM", "/dev/shm/vmos")      # SPFA-RAM staging: must be tmpfs
    backup_dir: Path = _p("VMOS_BACKUP", "/var/lib/vmos/backups")
    kdf_t: int = int(os.environ.get("VMOS_KDF_T", 3))
    kdf_m: int = int(os.environ.get("VMOS_KDF_M", 262144))   # KiB (256 MiB)
    kdf_p: int = int(os.environ.get("VMOS_KDF_P", 4))
    cache_dir: Path = _p("VMOS_CACHE", "/var/lib/vmos/cache")       # the OS catalog cache (public information, not secret)
    catalog_extra: Path = _p("VMOS_CATALOG_EXTRA", "/etc/vmos/catalog-extra.json")   # optional: your own extra download links
    images_dir: Path = _p("VMOS_IMAGES", "/var/lib/vmos/images")   # the "library": ISOs and disk images you upload or copy in
    images_incoming_dir: Path = _p("VMOS_IMAGES_INCOMING", "/var/lib/vmos-images/incoming")   # drop box outside the vmos user's own locked-down folder: anyone who
    # can scp into this server can leave a large file here (named <name>.part until the copy is done) and imageshelper.py moves it into images_dir, owned correctly
    setup_code: str = os.environ.get("VMOS_SETUP_CODE", "")        # one-time code required to create the vault from the browser
    max_upload_gb: int = int(os.environ.get("VMOS_MAX_UPLOAD_GB", 64))
    max_drop_mb: int = int(os.environ.get("VMOS_MAX_DROP_MB", 512))        # files sent into a running machine from the browser (kept in RAM until the machine stops), per drop
    max_upload_mb: int = int(os.environ.get("VMOS_MAX_UPLOAD_MB", 512))     # File transfer: the most one upload into a machine may hold (it is kept in memory until written)
    max_downloads: int = int(os.environ.get("VMOS_MAX_DOWNLOADS", 2))     # OS downloads that run at once; more wait in a queue
    max_visitor_downloads: int = int(os.environ.get("VMOS_MAX_VISITOR_DOWNLOADS", 8))     # the same for Public Preview visitors, who have slots of their own: neither side waits for the other
    dl_mbit: float = float(os.environ.get("VMOS_DL_MBIT", 0))             # optional cap on ALL downloads together, megabits/s (0 = no cap, share what the line gives)
    qemu_bin: str = os.environ.get("VMOS_QEMU", "qemu-system-x86_64")
    qemu_img: str = os.environ.get("VMOS_QEMU_IMG", "qemu-img")
    qemu_sandbox: bool = os.environ.get("VMOS_QEMU_SANDBOX", "0") == "1"
    vnc_h264: bool = os.environ.get("VMOS_VNC_H264", "0") == "1"           # screen stream: use the Open H.264 VNC encoding when the qemu build supports it (off by default; also driven by the 'video:h264' setting). Harmless on a stock qemu: it is only added when the binary advertises it.
    vnc_h264_encoders: str = os.environ.get("VMOS_VNC_H264_ENCODERS", "")  # optional colon-separated list of allowed gstreamer H.264 encoders (blank = let qemu pick; e.g. "vah264enc" for VA-API, "x264enc" for software)
    net_mode: str = os.environ.get("VMOS_NET", "tap")        # tap | none
    tap_if: str = os.environ.get("VMOS_TAP", "vmtap0")
    vm_subnet: str = os.environ.get("VMOS_SUBNET", "10.77.0.0/24")
    egress_if: str = os.environ.get("VMOS_EGRESS_IF", "")    # blank = auto (default route)
    vpn_if: str = os.environ.get("VMOS_VPN_IF", "")          # e.g. wg0 -> kill-switch: VM traffic may only leave via it
    fw_in: Path = _p("VMOS_FW_DIR", "/run/vmos-fw/in")       # where the control service leaves the firewall's wishes for the root helper (memory only: never on disk)
    fw_run: Path = _p("VMOS_FW_RUN", "/run/vmos-fw")         # where the helper reports back
    dns: str = os.environ.get("VMOS_DNS", "9.9.9.9")         # name servers handed to a fresh install (the firewall's Zones page changes them afterwards)
    fw_wait_s: int = int(os.environ.get("VMOS_FW_WAIT_S", 20))
    filter_dir_env: str = os.environ.get("VMOS_FILTER_DIR", "")            # where the downloaded web-filter lists are kept (blank = next to the cache)
    autosave_s: int = int(os.environ.get("VMOS_AUTOSAVE_S", 300))
    slow_request_s: float = float(os.environ.get("VMOS_SLOW_S", 3))             # a page that takes this long to start answering is noted in the activity log
    vuln_auto: bool = os.environ.get("VMOS_VULN_AUTO", "1") != "0"                  # the daily vulnerability check and reading the awake machine now and then
    maint: bool = os.environ.get("VMOS_MAINT", "1") != "0"                          # change a switched-off machine from the host (updates, files) with libguestfs
    guestfs_dir: Path = _p("VMOS_GUESTFS", "/var/lib/vmos/guestfs-appliance")           # the small Linux libguestfs starts to open a switched-off machine's disk; made once by the installer
    staging: bool = os.environ.get("VMOS_STAGING", "0") == "1"                        # this is the Hot Staging Zone: a preview copy that never touches the live firewall, network, phone app or GitHub
    dev_dir: Path = _p("VMOS_DEV", "/var/lib/vmos/dev")                              # the Developers page: its copy of the GitHub repository (no secrets) lives here
    devops_dir: Path = _p("VMOS_DEVOPS", "/var/lib/vmos-devops")                     # what the root helper leaves for the app to read, and where the app leaves its requests (see deploy/devops.py)
    live_app: Path = _p("VMOS_LIVE_APP", "/opt/vmos")                                # where the live program is installed
    staging_app: Path = _p("VMOS_STAGING_APP", "/opt/vmos-staging")                  # where the Hot Staging Zone's program is installed
    staging_port: int = int(os.environ.get("VMOS_STAGING_PORT", 8444))
    tls_dir: Path = _p("VMOS_TLS_DIR", "/etc/vmos/tls")                              # the HTTPS certificate (the Developers page saves it with the configuration)
    dir_dir: Path = _p("VMOS_DIRECTORY", "/var/lib/vmos/directory")                  # the directory service (Samba Active Directory): the boot discs the root helper builds live in images/ here
    dir_app: Path = _p("VMOS_DIR_APP", "/opt/vmos/dirimage")                          # the root-owned copy of tools/directory that the helper builds the disc from
    dir_mem: int = int(os.environ.get("VMOS_DIR_MEM", 1536))                         # MiB of memory the directory server gets
    dir_disk_gb: int = int(os.environ.get("VMOS_DIR_DISK_GB", 8))                    # size of its data disk (a sparse file: it only uses what the directory holds)
    dir_runner: str = os.environ.get("VMOS_DIR_RUNNER", "service")                  # "service": the directory server runs in its own always-on service (vmos-directory) and keeps going when VMOS locks or restarts; "local": inside this program (tests only)
    dir_run_env: str = os.environ.get("VMOS_DIR_RUN", "")                           # where the service keeps its sockets (default /run/vmos-dir)
    db_dir: Path = _p("VMOS_DATABASE", "/var/lib/vmos/database")                       # the database service (PostgreSQL, MariaDB, Redis in one always-on virtual machine): its boot discs live in images/ here
    db_app: Path = _p("VMOS_DB_APP", "/opt/vmos/dbimage")                              # the root-owned copy of tools/database that the helper builds the disc from
    db_mem: int = int(os.environ.get("VMOS_DB_MEM", 2048))                           # MiB of memory the database server gets
    db_disk_gb: int = int(os.environ.get("VMOS_DB_DISK_GB", 20))                     # size of its data disk (a sparse file: it only uses what the databases hold)
    db_runner: str = os.environ.get("VMOS_DB_RUNNER", "service")                    # "service": runs in its own always-on service (vmos-database) and keeps going when VMOS locks or restarts
    db_run_env: str = os.environ.get("VMOS_DB_RUN", "")                             # where the service keeps its sockets (default /run/vmos-db)
    desktop_dir: Path = _p("VMOS_DESKTOP", "/var/lib/vmos/desktop")                  # the Yado One apps for Windows and Ubuntu this server made (installers, signed update notices) and Electron's zips they are made from
    max_snapshots: int = 4
    port_window_s: int = 10
    backup_interval_days: int = int(os.environ.get("VMOS_BACKUP_DAYS", 7))
    backup_keep_days: int = int(os.environ.get("VMOS_BACKUP_KEEP_DAYS", 14))          # backup sets older than this are merged into the oldest one kept
    backup_retry_s: int = int(os.environ.get("VMOS_BACKUP_RETRY_S", 6 * 3600))          # after a backup that did not finish (or was skipped for lack of room), the next try waits this long
    session_idle_s: int = int(os.environ.get("VMOS_SESSION_IDLE_S", 900))
    portal_idle_s: int = int(os.environ.get("VMOS_PORTAL_IDLE_S", 600))        # no input for this long: a user's session locks and their machine freezes
    portal_default_open: bool = os.environ.get("VMOS_PORTAL_DEFAULT_OPEN", "0") == "1"       # the portal sign-in page when the Developers page has never been used to switch it: off (the Public Preview page is the front door)
    portal_max_s: int = int(os.environ.get("VMOS_PORTAL_MAX_S", 43200))        # a user's session ends after this long, whatever they are doing
    host: str = os.environ.get("VMOS_HOST", "127.0.0.1")
    port: int = int(os.environ.get("VMOS_PORT", 8443))

    @property
    def dir_run_dir(self) -> Path:
        if self.dir_run_env:
            return Path(self.dir_run_env)
        return Path("/run/vmos-dir") if self.dir_runner == "service" else Path(self.run_dir)

    @property
    def db_run_dir(self) -> Path:
        if self.db_run_env:
            return Path(self.db_run_env)
        return Path("/run/vmos-db") if self.db_runner == "service" else Path(self.run_dir) / "db"

    @property
    def filter_dir(self) -> Path:
        return Path(self.filter_dir_env) if self.filter_dir_env else Path(self.cache_dir).parent / "filter"

    @property
    def vuln_dir(self) -> Path:
        return Path(self.cache_dir) / "vuln"                             # the public advisory database (CVE records); nothing about any machine is kept here

    @property
    def threat_dir(self) -> Path:
        return self.filter_dir / "threat"                                # the lists of known-bad addresses and of countries live beside the web-filter lists
