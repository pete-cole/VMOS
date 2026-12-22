"""The image-import helper (deploy/imageshelper.py): what it moves from the drop folder into the library, what it leaves alone, and why."""
import importlib.util
import os
import pwd
from pathlib import Path

import pytest


SPEC = importlib.util.spec_from_file_location("imageshelper", Path(__file__).resolve().parent.parent / "deploy" / "imageshelper.py")
H = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(H)


@pytest.fixture
def box(tmp_path, monkeypatch):
    monkeypatch.setattr(H, "INCOMING", tmp_path / "incoming")
    monkeypatch.setattr(H, "IMAGES", tmp_path / "images")
    monkeypatch.setattr(H, "OWNER", pwd.getpwuid(os.getuid()).pw_name)         # a real account, so chown succeeds without being root
    monkeypatch.setattr(H, "CAP_GB", 64)
    H.INCOMING.mkdir(parents=True)
    return tmp_path


def drop(box_, name, data=b"x" * 1000):
    (box_ / "incoming" / name).write_bytes(data)


def test_a_ready_file_moves_into_the_library_owned_correctly(box):
    drop(box, "ubuntu-24.04.iso")
    assert H.import_one(box / "incoming" / "ubuntu-24.04.iso") is True
    dest = box / "images" / "ubuntu-24.04.iso"
    assert dest.read_bytes() == b"x" * 1000
    assert not (box / "incoming" / "ubuntu-24.04.iso").exists()               # moved, not copied
    assert pwd.getpwuid(dest.stat().st_uid).pw_name == H.OWNER


def test_main_run_skips_part_files_and_imports_the_rest(box):
    drop(box, "still-copying.iso.part")
    drop(box, "done.iso")
    assert H.main_run() == 0
    assert (box / "incoming" / "still-copying.iso.part").exists()             # untouched: still "in progress" by the naming convention
    assert (box / "images" / "done.iso").exists()
    assert not (box / "images" / "still-copying.iso.part").exists()


def test_a_dotfile_is_left_alone(box):
    drop(box, ".hidden.iso")
    assert H.main_run() == 0
    assert (box / "incoming" / ".hidden.iso").exists()
    assert not (box / "images").is_dir()                                      # never even touched


@pytest.mark.parametrize("name", ["evil.sh", "no-extension", "x" * 200 + ".iso"])
def test_a_bad_name_or_extension_is_rejected_and_left_in_place(box, name):
    drop(box, name)
    assert H.import_one(box / "incoming" / name) is False
    assert (box / "incoming" / name).exists()
    assert "skipped" in (box / "incoming" / "log.txt").read_text()


def test_an_empty_file_is_rejected(box):
    drop(box, "empty.iso", data=b"")
    assert H.import_one(box / "incoming" / "empty.iso") is False
    assert (box / "incoming" / "empty.iso").exists()


def test_an_oversized_file_is_rejected(box, monkeypatch):
    monkeypatch.setattr(H, "CAP_GB", 0)                                       # anything at all is "too big" with a 0 GB cap
    drop(box, "big.iso")
    assert H.import_one(box / "incoming" / "big.iso") is False


def test_a_name_collision_with_an_existing_library_file_is_left_alone(box):
    (box / "images").mkdir()
    (box / "images" / "same.iso").write_bytes(b"original")
    drop(box, "same.iso", data=b"different")
    assert H.import_one(box / "incoming" / "same.iso") is False
    assert (box / "images" / "same.iso").read_bytes() == b"original"          # never overwritten
    assert (box / "incoming" / "same.iso").exists()                          # and the dropped copy is left for the admin to sort out


def test_a_cross_filesystem_move_falls_back_to_copy_and_unlink(box, monkeypatch):
    monkeypatch.setattr(H, "_same_device", lambda a, b: False)                # simulate incoming/ and images_dir being on different filesystems
    drop(box, "remote-fs.iso")
    assert H.import_one(box / "incoming" / "remote-fs.iso") is True
    assert (box / "images" / "remote-fs.iso").read_bytes() == b"x" * 1000
    assert not (box / "incoming" / "remote-fs.iso").exists()                  # the source was removed once the copy landed
    assert not list((box / "images").glob(".*"))                             # no leftover .importing temp file
