"""The database server's build script (tools/database/build.sh). It needs root, debootstrap and the Internet, so it cannot be run here: the parts that decide things are cut out of it
by their markers and run on their own."""
import os
import re
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "tools" / "database" / "build.sh"


def block(name):
    m = re.search(rf"^# --- {name} ---\n(.*?)^# --- end {name} ---\n", SCRIPT.read_text(), re.S | re.M)
    assert m, f"build.sh has no '{name}' block"
    return m.group(1)


def bash(script, **env):
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env={"PATH": os.environ["PATH"], **env}, timeout=30)


def test_the_script_is_valid_bash():
    assert subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True).returncode == 0


# ---- PostgreSQL is looked for inside the image, not on the machine that builds it -------------------------------------------------------
def image(tmp_path, ver="99", link="/usr/lib/postgresql/99", programs=("postgres", "initdb")):
    root = tmp_path / "root"
    (root / f"usr/lib/postgresql/{ver}/bin").mkdir(parents=True)
    for n in programs:
        f = root / f"usr/lib/postgresql/{ver}/bin/{n}"
        f.write_text("#!/bin/sh\n")
        f.chmod(0o755)
    (root / "usr/lib/vmos-db").mkdir(parents=True)
    (root / "usr/lib/vmos-db/pg").symlink_to(link)                                  # an absolute link, as the script makes it: it is only right inside the image
    return root


def pg_ok(root):
    return subprocess.run(["bash", "-c", block("image checks") + '\npg_ok "$1"', "x", str(root)], capture_output=True).returncode


def test_the_old_check_failed_on_a_good_image_because_it_went_through_the_link_on_the_build_machine(tmp_path):
    root = image(tmp_path)
    assert not Path("/usr/lib/postgresql/99").exists()                              # a version the build machine does not have
    old = bash(f'ROOT={root}; [ -x "$ROOT/usr/lib/vmos-db/pg/bin/postgres" ] && [ -x "$ROOT/usr/lib/vmos-db/pg/bin/initdb" ]')
    assert old.returncode != 0                                                       # what the script used to do: "PostgreSQL's programs are missing", with PostgreSQL right there


def test_the_new_check_looks_at_the_real_folder_in_the_image(tmp_path):
    assert pg_ok(image(tmp_path)) == 0


def test_the_new_check_still_catches_a_real_problem(tmp_path):
    assert pg_ok(image(tmp_path / "a", programs=("postgres",))) != 0                 # no initdb
    assert pg_ok(image(tmp_path / "b", programs=())) != 0                            # no programs at all
    assert pg_ok(image(tmp_path / "c", link="/usr/lib/postgresql/98")) != 0          # the link points at a version that is not there
    empty = tmp_path / "d" / "root"
    empty.mkdir(parents=True)
    assert pg_ok(empty) != 0                                                         # no PostgreSQL in the image


def test_the_newest_installed_version_is_the_one_checked(tmp_path):
    root = image(tmp_path, ver="99", link="/usr/lib/postgresql/99")
    (root / "usr/lib/postgresql/100/bin").mkdir(parents=True)
    assert pg_ok(root) != 0                                                          # 100 is newer but has no programs and the link says 99: the image is not consistent


# ---- a build that is cut short is noticed -----------------------------------------------------------------------------------------------------
def run_exit(tmp_path, tail):
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    script = f'''set -euo pipefail
WORK={work}; ROOT=$WORK/root; ORDERLY=0
unmount_all() {{ :; }}
die() {{ printf 'ERROR: %s\\n' "$*" >&2; ORDERLY=1; exit 1; }}
{block("exit handling")}
: > "$MARK"
{tail}
'''
    r = bash(script)
    return r, (work / ".building").exists()


def test_the_marker_is_taken_away_when_the_build_ends_in_an_orderly_way(tmp_path):
    r, left = run_exit(tmp_path, "exit 0")
    assert r.returncode == 0 and not left
    r, left = run_exit(tmp_path, 'die "a check said no"')
    assert r.returncode == 1 and not left and "a check said no" in r.stderr         # a check of the script itself: the base system is as it was


def test_the_marker_stays_when_the_build_is_cut_short(tmp_path):
    r, left = run_exit(tmp_path, "false")                                            # a program failed under set -e: nobody knows how far it got
    assert r.returncode == 1 and left
    r, left = run_exit(tmp_path, "kill -TERM $$; sleep 5")                           # told to stop (shutting down)
    assert r.returncode == 143 and left
    r, left = run_exit(tmp_path, "kill -KILL $$")                                    # killed outright, or the power went: no handler can run at all
    assert r.returncode == -9 and left


def start(tmp_path, marker=False, fresh="", stage=True):
    work = tmp_path / "w"
    work.mkdir(parents=True, exist_ok=True)
    if stage:
        (work / ".stage-base-noble").touch()
    if marker:
        (work / ".building").touch()
    r = bash(f'WORK={work}; MARK=$WORK/.building; say() {{ echo "$*"; }}\n{block("fresh start")}', **({"VMOS_DB_FRESH": fresh} if fresh else {}))
    return r, (work / ".stage-base-noble").exists(), (work / ".building").exists()


def test_after_a_cut_short_build_the_base_system_is_made_again(tmp_path):
    r, stage, mark = start(tmp_path, marker=True)
    assert not stage and not mark and "cut short" in r.stdout


def test_a_clean_base_system_is_kept_for_the_next_build(tmp_path):
    r, stage, mark = start(tmp_path)
    assert stage and not mark and r.stdout == ""


def test_a_fresh_build_can_be_asked_for(tmp_path):
    r, stage, mark = start(tmp_path, fresh="1")
    assert not stage and "as asked" in r.stdout
    r, stage, _ = start(tmp_path / "x", fresh="0")
    assert stage


@pytest.mark.parametrize("what", ["dpkg --configure -a", "dpkg --audit", "-f install"])
def test_the_packages_are_checked_before_the_image_is_made(what):
    assert what in SCRIPT.read_text()
