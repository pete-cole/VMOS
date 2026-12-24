"""A machine's mCore floor turned into a real cgroup v2 share: the arithmetic (weight_for, quota_us, effective_mcpus), the file-writing
(apply/release/reserve_host) against a stand-in directory tree in place of /sys/fs/cgroup, and the heavy-load hysteresis (ReservePolicy).
Nothing here touches a real kernel cgroup hierarchy -- see the module's own docstring for what that leaves untested."""
from vmos import cpuquota as cq

OWN = "/system.slice/vmos.service"


def _seed(root):
    """A stand-in /sys/fs/cgroup with this service's own cgroup already there, the way systemd would have made it."""
    base = root / OWN.lstrip("/")
    base.mkdir(parents=True)
    (base / "cgroup.subtree_control").write_text("")
    return base


def test_weight_for_is_25_per_mcore_clamped_to_the_cgroup_range():
    assert [cq.weight_for(m) for m in (1, 2, 4, 8, 0.5)] == [25, 50, 100, 200, 12]
    assert cq.weight_for(0) == 1            # cgroup v2 allows nothing below 1
    assert cq.weight_for(1000) == 10000     # nor above 10000


def test_quota_us_is_a_share_of_the_period_proportional_to_mcores():
    assert [cq.quota_us(m) for m in (4, 2, 1, 14)] == [100000, 50000, 25000, 350000]
    assert cq.quota_us(4, period_us=50000) == 50000       # a full core's worth is always the whole period, whatever the period is


def test_effective_mcpus_is_the_floor_if_set_else_the_full_amount_cpus_implies():
    assert cq.effective_mcpus({"cpus": 4, "mcpus": 0}) == 8          # nobody dialled it down: the full amount, unchanged from before mCores existed
    assert cq.effective_mcpus({"cpus": 4}) == 8                      # a row from before the mcpus column existed at all
    assert cq.effective_mcpus({"cpus": 4, "mcpus": 3}) == 3          # an explicit, smaller floor is honoured
    assert cq.effective_mcpus({"cpus": 4, "mcpus": None}) == 8       # the index can hand back None for an unset column


def test_apply_gives_the_machine_its_own_cgroup_with_a_weight_and_its_pid(tmp_path):
    _seed(tmp_path)
    note = cq.apply("abc123", 4, 12345, root=tmp_path, own=OWN)
    assert note is None
    d = tmp_path / OWN.lstrip("/") / cq.VMS_SLICE / "abc123"
    assert (d / "cpu.weight").read_text() == "100"          # 4 mCores = one real core's worth = cgroup v2's own default weight
    assert (d / "cgroup.procs").read_text() == "12345"
    # a real kernel cgroup.subtree_control reads back "cpu" once "+cpu" has been written to it; this stand-in is a plain file, which (unlike
    # the kernel's) just echoes back the literal bytes it was last written -- enough to show _enable_cpu made the write at all. (A real cgroup
    # also grows its own cgroup.subtree_control the moment a child directory is made; this plain-filesystem stand-in does not, which is why
    # only the one we seeded -- this service's own -- can be checked this way.)
    assert (tmp_path / OWN.lstrip("/") / "cgroup.subtree_control").read_text() == "+cpu"
    assert d.is_dir() and not (d / "cpu.max").exists()      # never a hard ceiling on a machine's own cgroup


def test_apply_is_a_quiet_note_not_an_exception_when_there_is_no_cgroup(tmp_path):
    note = cq.apply("abc123", 4, 12345, root=tmp_path, own=OWN)       # nothing seeded: this service's own cgroup does not exist here
    assert isinstance(note, str) and note


def test_release_forgets_an_empty_machine_cgroup_and_is_quiet_about_a_busy_or_missing_one(tmp_path):
    _seed(tmp_path)
    cq.apply("abc123", 4, 12345, root=tmp_path, own=OWN)
    d = tmp_path / OWN.lstrip("/") / cq.VMS_SLICE / "abc123"
    (d / "cgroup.procs").unlink()                    # an empty cgroup v2 directory really can be rmdir'd; our stand-in needs it genuinely empty
    (d / "cpu.weight").unlink()
    cq.release("abc123", root=tmp_path, own=OWN)
    assert not d.exists()
    cq.release("abc123", root=tmp_path, own=OWN)      # already gone: no error
    cq.release("never-made", root=tmp_path, own=OWN)  # never existed: no error


def test_reserve_host_caps_and_lifts_the_shared_parent_never_a_machines_own_cgroup(tmp_path):
    _seed(tmp_path)
    parent = tmp_path / OWN.lstrip("/") / cq.VMS_SLICE
    note = cq.reserve_host(True, 16, root=tmp_path, own=OWN)
    assert note is None
    assert (parent / "cpu.max").read_text() == "1550000 100000"       # (16 cores * 4 mCores/core - 2 reserved) / 4 * 100000 = 1,550,000
    note = cq.reserve_host(False, 16, root=tmp_path, own=OWN)
    assert note is None
    assert (parent / "cpu.max").read_text() == "max 100000"


def test_reserve_host_is_a_quiet_note_without_a_cgroup(tmp_path):
    assert isinstance(cq.reserve_host(True, 16, root=tmp_path, own=OWN), str)


def test_reserve_policy_only_flips_past_its_two_thresholds():
    rp = cq.ReservePolicy()
    assert rp.on is False
    changes = [rp.update(x) for x in (0.5, 0.8, 0.9, 0.7, 0.6)]
    assert changes == [False, True, False, False, True]      # turns on at 0.8 (>= 0.75), stays on through 0.9 and 0.7 (>= 0.65), off at 0.6 (< 0.65)
    assert rp.on is False
