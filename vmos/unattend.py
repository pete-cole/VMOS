"""The small setup disc attached to a new Windows 11 machine (volume label VMOS_SETUP).

It holds a Windows Setup answer file (`autounattend.xml`, which Setup finds on any attached disc) that switches off Windows 11's TPM / Secure Boot / RAM / CPU checks
(the same four registry values people set by hand with Shift+F10). Everything else in Setup stays interactive, and nothing is left installed in the machine.
"""
import io

import pycdlib

CHECKS = ("BypassTPMCheck", "BypassSecureBootCheck", "BypassRAMCheck", "BypassCPUCheck")
NS = ('xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"')
COMP = 'processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"'


def answer_file() -> bytes:
    cmds = "".join(f'        <RunSynchronousCommand wcm:action="add">\n          <Order>{i}</Order>\n'
                   f'          <Path>reg add HKLM\\SYSTEM\\Setup\\LabConfig /v {n} /t REG_DWORD /d 1 /f</Path>\n        </RunSynchronousCommand>\n'
                   for i, n in enumerate(CHECKS, 1))
    section = f'  <settings pass="windowsPE">\n    <component name="Microsoft-Windows-Setup" {COMP} {NS}>\n      <RunSynchronous>\n{cmds}      </RunSynchronous>\n    </component>\n  </settings>\n'
    return ('<?xml version="1.0" encoding="utf-8"?>\n<unattend xmlns="urn:schemas-microsoft-com:unattend">\n' + section + '</unattend>\n').encode("utf-8")


def build_iso() -> bytes:
    xml = answer_file()
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, vol_ident="VMOS_SETUP")
    iso.add_fp(io.BytesIO(xml), len(xml), "/AUTOUNAT.XML;1", joliet_path="/autounattend.xml")
    out = io.BytesIO()
    iso.write_fp(out)
    iso.close()
    return out.getvalue()
