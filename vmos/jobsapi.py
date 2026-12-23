"""Web API of the Jobs page: looking needs the signed-in console; every change needs the administrator's password (or an open admin window)
and is written to the audit log."""
from __future__ import annotations

from pydantic import BaseModel, Field

from .crypto import PolicyError

PW = Field("", max_length=200)


class ScheduleIn(BaseModel):
    freq: str = Field("off", max_length=12)
    time: str = Field("", max_length=8)
    weekday: int | None = None
    day: int | None = None


class SetScheduleIn(BaseModel):
    admin_password: str = PW
    schedule: ScheduleIn
    # None (the field left out of the request body) leaves the stored e-mail alone -- the pen test job's "Edit schedule" no longer sends
    # this at all, since its e-mail now lives in the Connection dialog instead; the other jobs still send a string (even "") to set/clear it.
    notify: str | None = Field(None, max_length=200)


class SetEnabledIn(BaseModel):
    admin_password: str = PW
    enabled: bool = False


class RunIn(BaseModel):
    admin_password: str = PW


class PentestSetupIn(BaseModel):
    admin_password: str = PW
    vm_id: str = Field("", max_length=40)
    user: str = Field("", max_length=40)
    port: int = 22
    notify: str | None = Field(None, max_length=200)


def register(app, core, S):
    def svc():
        if not core.jobs:
            raise PolicyError("Unlock the vault first.")
        return core.jobs

    @app.get("/api/jobs", dependencies=S)
    def jobs_list():
        return {"jobs": svc().list(), "ssh_key": svc().ssh_key_info()}

    @app.post("/api/jobs/{jid}/schedule", dependencies=S)
    def jobs_schedule(jid: str, b: SetScheduleIn):
        return svc().set_schedule(jid, b.admin_password, b.schedule.model_dump(), b.notify)

    @app.post("/api/jobs/{jid}/enabled", dependencies=S)
    def jobs_enabled(jid: str, b: SetEnabledIn):
        return svc().set_enabled(jid, b.admin_password, b.enabled)

    @app.post("/api/jobs/{jid}/run", dependencies=S)
    def jobs_run(jid: str, b: RunIn):
        return svc().run_now(jid, b.admin_password)

    @app.post("/api/jobs/pentest/key", dependencies=S)
    def jobs_pentest_key(b: RunIn):
        return svc().make_ssh_key(b.admin_password)

    @app.post("/api/jobs/pentest/setup", dependencies=S)
    def jobs_pentest_setup(b: PentestSetupIn):
        return svc().set_pentest_setup(b.admin_password, b.vm_id, b.user, b.port, b.notify)

    @app.post("/api/jobs/pentest/check", dependencies=S)
    def jobs_pentest_check(b: RunIn):
        return svc().check_pentest_connection(b.admin_password)
