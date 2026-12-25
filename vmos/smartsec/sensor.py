"""The watcher programs that run inside a machine (see sensors/): filled in with the server's address, the certificate pin and a one-time code, like the health check's agent."""
from __future__ import annotations

from pathlib import Path

from ..agent import CODE_RE, PS_PIN, URL_RE

VERSION = 1
HERE = Path(__file__).resolve().parent / "sensors"
FILES = {"windows": ("windows.ps1.tpl", "vmos-sensor.ps1"), "linux": ("linux.py.tpl", "vmos-sensor.py")}
KINDS = tuple(FILES)


def render(kind: str, url: str, code: str, pin: dict | None) -> str:
    if kind not in FILES:
        raise ValueError("Unknown kind of machine.")
    if not URL_RE.match(url or "") or not CODE_RE.match(code or ""):
        raise ValueError("The address or the code is not valid.")
    pin = pin or {}
    text = (HERE / FILES[kind][0]).read_text()
    for k, v in (("@@VERSION@@", str(VERSION)), ("@@URL@@", url), ("@@CODE@@", code), ("@@PIN_SHA256@@", pin.get("sha256", ""))):
        text = text.replace(k, v)
    return text


def commands(kind: str, url: str, code: str, pin: dict | None) -> dict:
    """What to type inside the machine: fetch the watcher (checked against the server's certificate) and run it. {file, steps: [{title, text, code}]}"""
    pin = pin or {}
    fname = FILES[kind][1]
    u = f"{url}/smart/sensor/{kind}/{code}"
    if kind == "windows":
        fp = pin.get("sha256", "")
        get = (PS_PIN + f"[VP]::On('{fp}'); " if fp else "") + "[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; " + f"Invoke-WebRequest -UseBasicParsing '{u}' -OutFile \"$env:TEMP\\{fname}\""
        run = f"powershell -NoProfile -ExecutionPolicy Bypass -File \"$env:TEMP\\{fname}\""
        where = "In the machine, open PowerShell as Administrator (right-click Start, then Terminal (Admin))."
    else:
        pinned = f" -k --pinnedpubkey '{pin['spki']}'" if pin.get("spki") else ""
        get = f"curl -fsS{pinned} -o /tmp/{fname} '{u}'"
        run = f"sudo python3 /tmp/{fname}"
        where = "In the machine, open a terminal."
    return {"file": fname, "steps": [
        {"title": "Open a window", "text": where, "code": ""},
        {"title": "Download the watcher", "text": "It is fetched from your Yado One server and checked against the server's certificate. It is plain text: open it to read what it does before you run it.", "code": get},
        {"title": "Run it", "text": "It enrols this machine with the one-time code (it works once and expires after a day), then reports at start-up and every five minutes. Install it while the machine is healthy: "
                                    "what it sees in its first two days is taken as the machine's normal.", "code": run}]}
