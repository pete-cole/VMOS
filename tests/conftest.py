import os, sys
os.environ.update(VMOS_KDF_T="1", VMOS_KDF_M="1024", VMOS_KDF_P="1", VMOS_VULN_AUTO="0", VMOS_MAINT="0", VMOS_PORTAL_DEFAULT_OPEN="1")        # no test may start the daily check, which would reach for the Internet
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import pytest
from vmos.config import Config

VOL, ADM = "Volume-Pass-2026!x", "Admin-Pass-2026!y"


@pytest.fixture(autouse=True)
def no_driver_download(monkeypatch):
    """No test may fetch the Windows drivers disc from the internet; the tests that look at the download itself replace the connection."""
    from vmos import drivers
    monkeypatch.setattr(drivers.Drivers, "start", lambda self: dict(self.job))


@pytest.fixture
def cfg(tmp_path):
    return Config(vault_dir=tmp_path / "vault", run_dir=tmp_path / "run", ram_dir=tmp_path / "ram",
                  backup_dir=tmp_path / "bk", images_dir=tmp_path / "images", images_incoming_dir=tmp_path / "images-incoming",
                  cache_dir=tmp_path / "cache", catalog_extra=tmp_path / "none.json", net_mode="none", kdf_t=1, kdf_m=1024, kdf_p=1, vuln_auto=False)


@pytest.fixture
def vault(cfg):
    from vmos.vault import Vault
    v = Vault(cfg); v.init(VOL, ADM); return v


@pytest.fixture
def store(vault, cfg, tmp_path):
    from vmos.blockstore import DiskStore
    d = tmp_path / "vm"
    return DiskStore.create(d, "vm1", 64 * 4096, vault.subkey("disk:vm1", 64), vault.subkey("mac:vm1"),
                            vault.subkey("meta:vm1"), vault.admin_pub)


@pytest.fixture
def lab(cfg, tmp_path):
    """The vulnerability laboratory: a real vault and service, pretend machines (their package lists and registries are made up, the readers are real) and a pretend Internet (see vulnkit.py)."""
    import vulnkit
    L = vulnkit.Lab(cfg, tmp_path)
    yield L
    try:
        L.core.lock()
    except Exception:
        pass
