"""Web API of Security and Vulnerabilities. Reading is open to a signed-in administrator; anything that changes a machine, switches machines on and off,
accepts a risk or changes the settings needs the administrator's password again."""
from __future__ import annotations

from fastapi import Response
from pydantic import BaseModel, Field

from .crypto import PolicyError
from .dev import DevError


class CheckIn(BaseModel):
    scope: str = Field("awake", pattern="^awake$")


class ScanIn(BaseModel):
    vid: str = Field(min_length=1, max_length=40)


class PlanIn(BaseModel):
    vids: list[str] | None = Field(None, max_length=200)
    cves: list[str] | None = Field(None, max_length=2000)


class KbChoice(BaseModel):
    kb: str = Field(min_length=1, max_length=12)
    reject: bool


class PatchIn(PlanIn):
    admin_password: str = ""
    restart: bool | None = None
    restore_point: bool | None = None
    dry_run: bool = False
    kb_choices: list[KbChoice] | None = Field(None, max_length=60)


class KbDecideIn(BaseModel):
    choices: list[KbChoice] = Field(min_length=1, max_length=60)
    admin_password: str = ""


class RestartIn(BaseModel):
    vid: str = Field(min_length=1, max_length=40)
    admin_password: str = ""


class IgnoreIn(BaseModel):
    cve: str = Field(min_length=1, max_length=20)
    vid: str = Field("", max_length=40)
    days: int = Field(0, ge=0, le=3650)
    reason: str = Field("", max_length=200)
    admin_password: str = ""


class KbIn(BaseModel):
    kb: str = Field(min_length=1, max_length=12)
    problem: str = Field("", max_length=300)
    site: str = Field("patchmanagement.org", max_length=60)
    url: str = Field("", max_length=400)
    admin_password: str = ""


class SettingsIn(BaseModel):
    admin_password: str = ""
    settings: dict


class NotifyTestIn(BaseModel):
    channel: str = Field(pattern="^(email|hook)$")
    admin_password: str = ""


class HostUpdateIn(BaseModel):
    admin_password: str = ""


class ReadIn(BaseModel):
    ids: list[str] | None = Field(None, max_length=200)


def register(app, core, S):
    def svc():
        if not core.vuln:
            raise PolicyError("Unlock the vault first.")
        return core.vuln

    @app.get("/api/vuln", dependencies=S)
    def vuln_overview():
        return Response(svc().overview_json(), media_type="application/json")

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

    @app.post("/api/vuln/host/security-update", dependencies=S)
    def vuln_host_security_update(b: HostUpdateIn):
        pkgs = svc().host_security_packages()
        if not pkgs:
            raise PolicyError("There are no standard security updates to apply to this server right now.")
        core.admin(b.admin_password, "vuln.host-security-update", packages=len(pkgs))
        dev = getattr(app.state, "dev", None)
        if dev is None:
            raise PolicyError("The server updater is not available right now.")
        try:
            jid = dev.host_security_update(pkgs)
        except DevError as e:
            raise PolicyError(str(e))
        return {"started": True, "packages": len(pkgs), "job": jid}

    @app.post("/api/vuln/check", dependencies=S)
    def vuln_check(b: CheckIn):
        return svc().check(scope=b.scope, kind="manual")

    @app.post("/api/vuln/scan", dependencies=S)
    def vuln_scan(b: ScanIn):
        return svc().scan(b.vid)

    @app.post("/api/vuln/plan", dependencies=S)
    def vuln_plan(b: PlanIn):
        return svc().plan_preview(b.vids, b.cves)

    @app.post("/api/vuln/patch", dependencies=S)
    def vuln_patch(b: PatchIn):
        return svc().patch(b.admin_password, b.vids, b.cves, b.restart, b.restore_point, b.dry_run, [c.model_dump() for c in b.kb_choices] if b.kb_choices else None)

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

    @app.get("/api/vuln/kbissues", dependencies=S)
    def vuln_kbissues():
        return svc().kb_issues()

    @app.post("/api/vuln/kbissues/add", dependencies=S)
    def vuln_kb_add(b: KbIn):
        return svc().kb_add(b.admin_password, b.kb, b.problem, b.site, b.url)

    @app.post("/api/vuln/kbissues/decide", dependencies=S)
    def vuln_kb_decide(b: KbDecideIn):
        return svc().kb_decide(b.admin_password, [c.model_dump() for c in b.choices])

    @app.post("/api/vuln/kbissues/remove", dependencies=S)
    def vuln_kb_remove(b: KbIn):
        return svc().kb_remove(b.admin_password, b.kb, b.site)

    @app.post("/api/vuln/settings", dependencies=S)
    def vuln_settings(b: SettingsIn):
        return svc().save_settings(b.admin_password, b.settings)

    @app.post("/api/vuln/notify-test", dependencies=S)
    def vuln_notify_test(b: NotifyTestIn):
        return svc().test_notify(b.admin_password, b.channel)

    @app.post("/api/vuln/notes/read", dependencies=S)
    def vuln_notes_read(b: ReadIn):
        return svc().notes_read(b.ids)
