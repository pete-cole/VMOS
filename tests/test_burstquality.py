"""The burst-quality logic (vmos/static/js/burstquality.js) touches nothing but a WebSocket-like object, so it
is checked directly with node rather than a real browser: see tests/js/burstquality.test.mjs."""
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_burst_quality_logic():
    r = subprocess.run(["node", str(ROOT / "tests" / "js" / "burstquality.test.mjs")], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stdout + r.stderr
