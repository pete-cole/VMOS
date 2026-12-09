"""The small "VMOS helper" disc attached to a new Windows machine (volume label VMOS_SETUP).

It holds a Windows Setup answer file (`autounattend.xml`, which Setup finds on any attached disc) that can
  * switch off Windows 11's TPM / Secure Boot / RAM / CPU checks (the same four registry values people set by hand with Shift+F10), and
  * run `windows-first-logon.ps1` at the first sign-in, which installs Python, the virtio serial driver and the VMOS helper,
plus the files that script needs. Everything else in Setup stays interactive.
"""
import io
import re
import pycdlib

CHECKS = ("BypassTPMCheck", "BypassSecureBootCheck", "BypassRAMCheck", "BypassCPUCheck")
NS = ('xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"')
COMP = 'processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"'
LOGON = ('powershell -NoProfile -ExecutionPolicy Bypass -Command "&amp; ((Get-Volume | Where-Object FileSystemLabel -eq \'VMOS_SETUP\').DriveLetter + \':\\setup\\windows-first-logon.ps1\')"')


def answer_file(bypass: bool = True, first_logon: bool = False) -> bytes:
    sections = []
    if bypass:
        cmds = "".join(f'        <RunSynchronousCommand wcm:action="add">\n          <Order>{i}</Order>\n'
                       f'          <Path>reg add HKLM\\SYSTEM\\Setup\\LabConfig /v {n} /t REG_DWORD /d 1 /f</Path>\n        </RunSynchronousCommand>\n'
                       for i, n in enumerate(CHECKS, 1))
        sections.append(f'  <settings pass="windowsPE">\n    <component name="Microsoft-Windows-Setup" {COMP} {NS}>\n      <RunSynchronous>\n{cmds}      </RunSynchronous>\n    </component>\n  </settings>\n')
    if first_logon:
        sections.append(f'  <settings pass="oobeSystem">\n    <component name="Microsoft-Windows-Shell-Setup" {COMP} {NS}>\n      <FirstLogonCommands>\n'
                        f'        <SynchronousCommand wcm:action="add">\n          <Order>1</Order>\n          <CommandLine>{LOGON}</CommandLine>\n'
                        f'          <Description>VMOS helper setup</Description>\n        </SynchronousCommand>\n      </FirstLogonCommands>\n    </component>\n  </settings>\n')
    return ('<?xml version="1.0" encoding="utf-8"?>\n<unattend xmlns="urn:schemas-microsoft-com:unattend">\n' + "".join(sections) + '</unattend>\n').encode("utf-8")


def _iso_name(part: str, is_file: bool) -> str:
    """ISO 9660 level-3 name; the real (long, mixed-case) name lives in the Joliet tree that Windows reads."""
    base, dot, ext = part.rpartition(".") if is_file and "." in part else (part, "", "")
    clean = lambda t: re.sub(r"[^A-Z0-9_]", "_", t.upper())
    return clean(base)[:24] + (("." + clean(ext)[:3]) if dot else "")


def build_iso(bypass: bool = True, first_logon: bool = False, files: dict | None = None) -> bytes:
    """files: {"/setup/windows-first-logon.ps1": (file_object, length), ...} (Joliet paths)."""
    xml = answer_file(bypass, first_logon)
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, vol_ident="VMOS_SETUP")
    iso.add_fp(io.BytesIO(xml), len(xml), "/AUTOUNAT.XML;1", joliet_path="/autounattend.xml")
    made = set()
    for jp, (fp, n) in sorted((files or {}).items()):
        parts = jp.strip("/").split("/")
        for i in range(1, len(parts)):
            d = "/" + "/".join(parts[:i])
            if d not in made:
                iso.add_directory("/" + "/".join(_iso_name(x, False) for x in parts[:i]), joliet_path=d)
                made.add(d)
        iso.add_fp(fp, n, "/" + "/".join([_iso_name(x, False) for x in parts[:-1]] + [_iso_name(parts[-1], True)]) + ";1", joliet_path=jp)
    out = io.BytesIO()
    iso.write_fp(out)
    iso.close()
    return out.getvalue()
