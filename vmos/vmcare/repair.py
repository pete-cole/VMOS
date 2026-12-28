"""VM Care auto-repair: the agentless 'outside' recovery actions, each wrapped in a safe sequence.

Nothing here runs inside a guest. Each fix takes a restore point FIRST (so it is reversible), then acts, then checks; if a step fails it stops and
hands back the manual recommendation, having changed as little as possible. Slice 2a wires the two clearly-correct recovery actions as admin-pressed
"Fix now":

  * restart  - a machine that crashed (stopped on its own) is started again.         core.open_vm
  * rollback - a machine that keeps crashing / will not boot is rolled back one restore point (the point taken just now captures the current state,
               so the roll-back itself can be undone).                                core.snapshot + core.restore (which needs the machine stopped)

raise-memory, fix-boot and the in-guest fixes stay recommendation-only for now (shown with their best-practice fix, no button). Automatic application
in a maintenance window is slice 2b; today every fix is pressed by the administrator.
"""
from . import catalog

ACTIONS = {"restart", "rollback"}          # the outside actions implemented so far
AUTO_OK = {"restart"}                      # which may later run on their own (slice 2b); rollback discards changes, so it stays a deliberate press


def action_for(cid: str) -> str:
    """The implemented auto-fix action for a condition, or "" if it is recommend-only."""
    c = catalog.CONDITIONS.get(cid)
    a = c.autofix if c else ""
    return a if a in ACTIONS else ""


def _running(core, vid) -> bool:
    try:
        return bool(core.is_running(vid))
    except Exception:
        return False


def _res(ok, action, detail, point=None):
    r = {"ok": ok, "action": action, "detail": detail}
    if point is not None:
        r["point"] = point.get("id") if isinstance(point, dict) else point
    return r


def run_fix(core, vid, action, actor="vmcare") -> dict:
    """Apply one agentless recovery action to a machine, a restore point taken first. Returns {ok, action, detail, point?}; never raises."""
    if action not in ACTIONS:
        return _res(False, action, "There is no automatic fix for this; use the recommended fix.")
    try:
        if action == "restart":
            if _running(core, vid):
                return _res(False, action, "The machine is already running.")
            try:
                point = core.snapshot(vid, "auto", actor)
            except Exception as e:
                return _res(False, action, f"Could not take a restore point first, so nothing was changed: {e}")
            core.open_vm(vid, actor=actor)
            ok = _running(core, vid)
            return _res(ok, action, "Started the machine again." if ok else "Tried to start it, but it is not running - open the machine and look.", point)

        if action == "rollback":
            try:
                pts = core.snapshots(vid)
            except Exception as e:
                return _res(False, action, f"Could not read the machine's restore points: {e}")
            # the newest point is where changes are saved now (the live head); rolling back means going to the one before it
            target = pts[1]["id"] if len(pts) >= 2 else None
            if not target:
                return _res(False, action, "There is no earlier restore point to go back to.")
            try:
                point = core.snapshot(vid, "auto", actor)          # capture the current (bad) state so this roll-back can be undone
            except Exception as e:
                return _res(False, action, f"Could not take a restore point first, so nothing was changed: {e}")
            if _running(core, vid):
                try:
                    core.stop_active(vid)                          # restore needs the machine stopped
                except Exception as e:
                    return _res(False, action, f"Could not stop the machine to roll it back, so nothing was rolled back: {e}", point)
            core.restore(vid, target)
            return _res(True, action, "Rolled back to the last restore point. The point taken just now lets you undo this.", point)
    except Exception as e:
        return _res(False, action, f"The fix did not work, so nothing more was changed: {e}")
    return _res(False, action, "There is no automatic fix for this; use the recommended fix.")
