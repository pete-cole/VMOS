"""Web API of VM Backups: the plan (which machines, one destination, how long to keep backups and which steady-state type), the administrator's
opt-in for each Storage destination, and running a backup or a restore. Looking needs the signed-in console; every change needs the administrator's
password (or an open admin window) and is written to the audit log, the same as Storage's own API. The Public Preview is refused all of it
(previewgate.py denies what it does not list).

File-level recovery (browse a backup point's files, or search across several) is read-only, so -- like the live "File transfer" and "Find files"
features it is built on -- it needs only the signed-in console, not the admin password; every open and every download is still written to the
audit log, the same as a live machine's file downloads are."""
from __future__ import annotations
from urllib.parse import quote

from fastapi import Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from .crypto import PolicyError

PW = Field("", max_length=200)


def _stream_file(path, chunk=1 << 20):
    with open(path, "rb") as f:
        while b := f.read(chunk):
            yield b


class DestIn(BaseModel):
    admin_password: str = PW
    on: bool = True


class CleanStrayIn(BaseModel):
    admin_password: str = PW


class PlanIn(BaseModel):
    admin_password: str = PW
    machines: list[str] = Field(default_factory=list, max_length=64)
    destination: str = Field("", max_length=64)
    keep_days: float = 30
    steady_type: str = Field("incremental", max_length=16)
    schedule: dict = Field(default_factory=dict)
    new_full_days: float = 0


class RunIn(BaseModel):
    admin_password: str = PW
    kind: str | None = Field(None, max_length=16)


class CancelIn(BaseModel):
    admin_password: str = PW


class RestoreIn(BaseModel):
    admin_password: str = PW
    destination: str = Field("", max_length=64)
    point: str = Field(..., max_length=100)        # a machine name folder-safed to 40 characters, plus "_" and a timestamp -- see new_point_name
    to: str = Field("existing", pattern="^(existing|new)$")
    new_name: str = Field("", max_length=60)


class ForgetIn(BaseModel):
    admin_password: str = PW
    destination: str = Field("", max_length=64)


class DeleteBackupIn(BaseModel):
    admin_password: str = PW
    destination: str = Field("", max_length=64)
    point: str = Field(..., max_length=100)


class BrowseIn(BaseModel):
    destination: str = Field("", max_length=64)
    point: str = Field(..., max_length=100)


class SelectedItem(BaseModel):
    volume: str = Field(..., max_length=32)
    path: str = Field(..., max_length=4096)
    type: str = Field("file", pattern="^(file|dir)$")


class DownloadSelectedIn(BaseModel):
    items: list[SelectedItem] = Field(default_factory=list, max_length=500)


def register(app, core, S):
    def svc():
        if not core.vmbk:
            raise PolicyError("Unlock the vault first.")
        return core.vmbk

    @app.get("/api/vmbackup", dependencies=S)
    def vmbackup_overview():
        s = svc()
        return {"destinations": s.destinations(), "plan": s.plan_get(), "machines": s.machines(), "ready": s.ready(), "jobs": s.jobs(),
                "backed_up": s.machines_with_history(), "timezones": s.timezones()}

    @app.post("/api/vmbackup/clean-stray", dependencies=S)
    def vmbackup_clean_stray(b: CleanStrayIn):
        """An admin-approved sweep, across every destination, for files this feature can leave behind that nothing can ever restore or look
        inside: backup points that never finished (a crash or a server restart partway through one), and scratch folders from a preview or
        search session that isn't open right now (the same kind of loss -- their only record lives in memory, so a restart drops it). Most of
        this is also swept on its own (a new backup sweeps its own destination's unfinished points; a vault unlock sweeps every destination's
        scratch folders) -- this is for immediate relief rather than waiting for the next one of those."""
        return svc().clean_stray(b.admin_password)

    @app.post("/api/vmbackup/destinations/{did}", dependencies=S)
    def vmbackup_destination(did: str, b: DestIn):
        return {"destinations": svc().set_allowed(b.admin_password, did, b.on)}

    @app.post("/api/vmbackup/plan", dependencies=S)
    def vmbackup_plan(b: PlanIn):
        return svc().plan_set(b.admin_password, b.machines, b.destination, b.keep_days, b.steady_type, b.schedule, b.new_full_days)

    @app.get("/api/vmbackup/{vid}/points", dependencies=S)
    def vmbackup_points(vid: str, dest: str = Query("", max_length=64)):
        """dest left out: every destination this server has ever known about, each point saying where it lives -- not just the plan's current
        destination, so a machine's earlier backups never vanish from this list just because the plan (or a destination's own opt-in) moved on."""
        return {"points": svc().points(vid, dest or None)}

    @app.post("/api/vmbackup/{vid}/run", dependencies=S)
    def vmbackup_run(vid: str, b: RunIn):
        """Starts a backup and returns its job at once -- see run_now's own wait=False for why. Watch it in the "jobs" list the overview (GET
        /api/vmbackup) carries, or dismiss a finished one below."""
        return svc().run_now(b.admin_password, vid, b.kind, wait=False)

    @app.post("/api/vmbackup/jobs/{jid}/dismiss", dependencies=S)
    def vmbackup_job_dismiss(jid: str):
        svc().dismiss_job(jid)
        return {"ok": True}

    @app.post("/api/vmbackup/jobs/{jid}/cancel", dependencies=S)
    def vmbackup_job_cancel(jid: str, b: CancelIn):
        svc().cancel_job(b.admin_password, jid)
        return {"ok": True}

    @app.get("/api/vmbackup/{vid}/restore-plan/{point}", dependencies=S)
    def vmbackup_restore_plan(vid: str, point: str, dest: str = Query("", max_length=64)):
        s = svc()
        dest = dest or s.plan_get()["destination"]
        return {"apply": s.restore_plan(vid, dest, point) if dest else []}

    @app.post("/api/vmbackup/{vid}/restore", dependencies=S)
    def vmbackup_restore(vid: str, b: RestoreIn):
        s = svc()
        dest = b.destination or s.plan_get()["destination"]
        return s.restore_now(b.admin_password, vid, dest, b.point, b.to, b.new_name)

    @app.post("/api/vmbackup/{vid}/forget", dependencies=S)
    def vmbackup_forget(vid: str, b: ForgetIn):
        s = svc()
        dest = b.destination or s.plan_get()["destination"]
        s.forget(b.admin_password, vid, dest)
        return {"ok": True}

    @app.post("/api/vmbackup/{vid}/delete", dependencies=S)
    def vmbackup_delete(vid: str, b: DeleteBackupIn):
        s = svc()
        dest = b.destination or s.plan_get()["destination"]
        return s.delete_backup(b.admin_password, vid, dest, b.point)

    # ---- File-level recovery: look inside a backup point without restoring the whole machine ---------------------------------------------------
    @app.post("/api/vmbackup/{vid}/browse", dependencies=S)
    def vmbackup_browse_open(vid: str, b: BrowseIn):
        """Starts reconstructing the point and returns its job at once -- see browse_open_start's own docstring for why. Watch it with
        GET /api/vmbackup/jobs2; once status is "done", its result holds {"bid", "volumes"}."""
        s = svc()
        dest = b.destination or s.plan_get()["destination"]
        return s.browse_open_start(vid, dest, b.point)

    @app.get("/api/vmbackup/jobs2", dependencies=S)
    def vmbackup_jobs2():
        return {"jobs": svc().jobs2()}

    @app.post("/api/vmbackup/jobs2/{jid}/dismiss", dependencies=S)
    def vmbackup_job2_dismiss(jid: str):
        svc().dismiss_job2(jid)
        return {"ok": True}

    @app.get("/api/vmbackup/browse/{handle}/list", dependencies=S)
    def vmbackup_browse_list(handle: str, volume: str = Query(..., max_length=32), path: str = Query("/", max_length=4096)):
        return svc().browse_list(handle, volume, path)

    @app.get("/api/vmbackup/browse/{handle}/download", dependencies=S)
    def vmbackup_browse_download(handle: str, volume: str = Query(..., max_length=32), path: str = Query(..., max_length=4096)):
        name, size, chunks = svc().browse_file(handle, volume, path)
        return StreamingResponse(chunks, media_type="application/octet-stream",
                                  headers={"Content-Length": str(size), "Content-Disposition": "attachment; filename*=UTF-8''" + quote(name)})

    @app.post("/api/vmbackup/browse/{handle}/download-selected", dependencies=S)
    def vmbackup_browse_download_selected(handle: str, b: DownloadSelectedIn):
        """Starts zipping a tree-view selection in the background and returns its job at once -- watch it with GET /api/vmbackup/jobs2; once
        done, fetch the file from /api/vmbackup/browse/{handle}/download-zip."""
        return svc().browse_download_selected(handle, [i.model_dump() for i in b.items])

    @app.get("/api/vmbackup/browse/{handle}/download-zip", dependencies=S)
    def vmbackup_browse_download_zip(handle: str):
        s = svc()
        path = s.browse_zip_path(handle)
        name = s.browse_zip_name(handle)
        return StreamingResponse(_stream_file(path), media_type="application/zip",
                                  headers={"Content-Length": str(path.stat().st_size), "Content-Disposition": "attachment; filename*=UTF-8''" + quote(name)})

    @app.post("/api/vmbackup/browse/{handle}/close", dependencies=S)
    def vmbackup_browse_close(handle: str):
        svc().browse_close(handle)
        return {"ok": True}

    # ---- Cross-backup search: a file by name, everywhere or on one machine, across a date or a date range -----------------------------------
    @app.get("/api/vmbackup/search", dependencies=S)
    def vmbackup_search(q: str = Query(..., max_length=200), vid: str = Query("", max_length=16), dest: str = Query("", max_length=64),
                         since: float | None = Query(None), until: float | None = Query(None)):
        """Starts a cross-backup search in the background and returns its job at once -- see search_start's own docstring for why. Watch it
        with GET /api/vmbackup/jobs2; once status is "done", its result is the {"results", "errors", ...} shape the search itself produces."""
        s = svc()
        dest = dest or s.plan_get()["destination"]
        if not dest:
            return {"id": "", "status": "done", "error": "", "started": 0, "finished": 0,
                     "result": {"results": [], "errors": [], "points_searched": 0, "points_available": 0, "truncated": False}}
        return s.search_start(dest, q, vid or None, since, until)
