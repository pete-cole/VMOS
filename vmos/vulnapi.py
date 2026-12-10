"""Web API of Security and Vulnerabilities. Reading is open to a signed-in administrator; anything that changes a machine, switches machines on and off,
accepts a risk or changes the settings needs the administrator's password again."""
from __future__ import annotations

from pydantic import BaseModel, Field

from .crypto import PolicyError


class CheckIn(BaseModel):
    scope: str = Field("awake", pattern="^(awake|all)$")
    admin_password: str = ""


class ScanIn(BaseModel):
    vid: str = Field(min_length=1, max_length=40)
    admin_password: str = ""


class PlanIn(BaseModel):
    vids: list[str] | None = Field(None, max_length=200)
    cves: list[str] | None = Field(None, max_length=2000)


class PatchIn(PlanIn):
    admin_password: str = Field(min_length=1)
    restart: bool | None = None
    restore_point: bool | None = None


class RestartIn(BaseModel):
    vid: str = Field(min_length=1, max_length=40)
    admin_password: str = Field(min_length=1)


class IgnoreIn(BaseModel):
    cve: str = Field(min_length=1, max_length=20)
    vid: str = Field("", max_length=40)
    days: int = Field(0, ge=0, le=3650)
    reason: str = Field("", max_length=200)
    admin_password: str = Field(min_length=1)


class SettingsIn(BaseModel):
    admin_password: str = Field(min_length=1)
    settings: dict


class NotifyTestIn(BaseModel):
    channel: str = Field(pattern="^(email|hook)$")
    admin_password: str = Field(min_length=1)


class ReadIn(BaseModel):
    ids: list[str] | None = Field(None, max_length=200)


def register(app, core, S):
    def svc():
        if not core.vuln:
            raise PolicyError("Unlock the vault first.")
        return core.vuln

    @app.get("/api/vuln", dependencies=S)
    def vuln_overview():
        return svc().overview()

    @app.get("/api/vuln/summary", dependencies=S)
    def vuln_summary():
        return svc().summary()

    @app.get("/api/vuln/job", dependencies=S)
    def vuln_job():
        return {"job": svc().job_view()}

    @app.get("/api/vuln/machine/{vid}", dependencies=S)
    def vuln_machine(vid: str):
        return svc().machine_detail(vid)

    @app.get("/api/vuln/host", dependencies=S)
    def vuln_host():
        return svc().host_commands()

    @app.post("/api/vuln/check", dependencies=S)
    def vuln_check(b: CheckIn):
        return svc().check(scope=b.scope, kind="manual", admin_pw=b.admin_password or None)

    @app.post("/api/vuln/scan", dependencies=S)
    def vuln_scan(b: ScanIn):
        return svc().scan(b.vid, b.admin_password or None)

    @app.post("/api/vuln/plan", dependencies=S)
    def vuln_plan(b: PlanIn):
        return svc().plan_preview(b.vids, b.cves)

    @app.post("/api/vuln/patch", dependencies=S)
    def vuln_patch(b: PatchIn):
        return svc().patch(b.admin_password, b.vids, b.cves, b.restart, b.restore_point)

    @app.post("/api/vuln/restart", dependencies=S)
    def vuln_restart(b: RestartIn):
        return svc().restart_machine(b.admin_password, b.vid)

    @app.post("/api/vuln/cancel", dependencies=S)
    def vuln_cancel():
        return svc().cancel()

    @app.post("/api/vuln/ignore", dependencies=S)
    def vuln_ignore(b: IgnoreIn):
        return svc().ignore(b.admin_password, b.cve, b.vid, b.days, b.reason)

    @app.post("/api/vuln/unignore", dependencies=S)
    def vuln_unignore(b: IgnoreIn):
        return svc().unignore(b.admin_password, b.cve, b.vid)

    @app.post("/api/vuln/settings", dependencies=S)
    def vuln_settings(b: SettingsIn):
        return svc().save_settings(b.admin_password, b.settings)

    @app.post("/api/vuln/notify-test", dependencies=S)
    def vuln_notify_test(b: NotifyTestIn):
        return svc().test_notify(b.admin_password, b.channel)

    @app.post("/api/vuln/notes/read", dependencies=S)
    def vuln_notes_read(b: ReadIn):
        return svc().notes_read(b.ids)
