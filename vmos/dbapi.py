"""Web API of the Databases page. The page is behind its own gate: the console must be signed in AND the administrator's password (or a paired phone's fingerprint) must have been given within
the last 20 minutes. Reading the list of databases, their machines and their instructions needs the gate; every change needs the administrator's password again (or an open admin
window) and is written to the audit log. VMOS never stores a database password: the only time one is returned is in the answer to the call that made it."""
from __future__ import annotations

import threading
import time

from fastapi import Depends, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from . import dbmodel as DM
from .crypto import PolicyError

GATE_S = 1200                       # the page stays open this long after the last thing you did there
PW = Field("", max_length=200)


class GateError(PolicyError):
    code = "db-locked"


class Gate:
    """Which console cookies have opened the Databases page, and until when."""

    def __init__(self, core, now=time.time):
        self.c, self.now = core, now
        self.mu = threading.Lock()
        self.open: dict[str, float] = {}

    def enter(self, tok, admin_pw):
        self.c.admin(admin_pw, "database.enter", strict=True)
        self.open_gate(tok)

    def open_gate(self, tok):
        """The caller has already proved who is asking (the admin password, or the admin approval of a paired phone: both are in the activity log)."""
        with self.mu:
            self.open[tok] = self.now() + GATE_S
            for t in [t for t, e in self.open.items() if e < self.now()]:
                self.open.pop(t, None)

    def ok(self, tok) -> bool:
        with self.mu:
            e = self.open.get(tok or "")
            if not e or e < self.now():
                self.open.pop(tok or "", None)
                return False
            self.open[tok] = self.now() + GATE_S
            return True

    def leave(self, tok):
        with self.mu:
            self.open.pop(tok or "", None)


class GateIn(BaseModel):
    admin_password: str = Field(min_length=1, max_length=200)


class AdminIn(BaseModel):
    admin_password: str = PW


class FormIn(BaseModel):
    form: dict


class ServerIn(AdminIn):
    form: dict = {}


class CreateIn(AdminIn):
    form: dict


class OffIn(AdminIn):
    delete_data: bool = False
    confirm: str = Field("", max_length=130)


class OptionsIn(AdminIn):
    auto_update: bool | None = None
    window: str | None = Field(None, max_length=5)
    checks_hours: int | None = Field(None, ge=1, le=24)


class AckIn(BaseModel):
    id: str = Field(min_length=1, max_length=120)


class RestoreIn(AdminIn):
    id: str = Field(min_length=1, max_length=40)


class AttachIn(AdminIn):
    vid: str = Field(min_length=1, max_length=40)
    app: str = Field("", max_length=40)


class DeleteIn(AdminIn):
    confirm: str = Field("", max_length=64)


class MaintainIn(AdminIn):
    level: str = Field(pattern="^(quick|full)$")


class ScheduleIn(AdminIn):
    schedule: dict


def register(app, core, S, CK):
    gate = Gate(core)
    app.state.dbgate = gate

    def svc():
        if not core.database:
            raise PolicyError("Unlock the vault first.")
        return core.database

    @app.exception_handler(GateError)
    async def _gate_err(_, e):
        return JSONResponse({"error": str(e), "code": e.code}, 403)

    def need_gate(request: Request):
        from .previewer import PREVIEW_CTX
        if PREVIEW_CTX.get():
            return                                                   # a Public Preview visitor sees the made-up Databases (database.preview), so there is no admin password to ask for
        if not gate.ok(request.cookies.get(CK)):
            raise GateError("Type the admin password to open the Databases page.")

    G = [*S, Depends(need_gate)]

    # ---- the gate ----------------------------------------------------------------------------------------------------------------------------
    @app.get("/api/db/gate", dependencies=S)
    def db_gate(request: Request):
        from .previewer import PREVIEW_CTX
        a = getattr(core, "approvals", None)
        return {"open": gate.ok(request.cookies.get(CK)) or bool(PREVIEW_CTX.get()), "staging": bool(core.cfg.staging), "phone": bool(a and a.can("dev"))}

    @app.post("/api/db/enter", dependencies=S)
    def db_enter(b: GateIn, request: Request):
        gate.enter(request.cookies.get(CK), b.admin_password)
        return {"ok": True, "staging": bool(core.cfg.staging)}

    @app.post("/api/db/leave", dependencies=S)
    def db_leave(request: Request):
        gate.leave(request.cookies.get(CK))
        return {"ok": True}

    # ---- reading ------------------------------------------------------------------------------------------------------------------------------
    @app.get("/api/db/summary", dependencies=S)
    def db_summary():
        """Only whether there is a database server, how it is, and how many databases: no names. (For the menu.)"""
        return svc().summary()

    @app.get("/api/db/status", dependencies=G)
    def db_status():
        return svc().status()

    @app.get("/api/db/catalog", dependencies=G)
    def db_catalog():
        return DM.wizard_catalog()

    @app.get("/api/db/machines/{vid}/apps", dependencies=G)
    def db_apps(vid: str):
        return svc().detect(vid)

    @app.post("/api/db/machines/{vid}/scan", dependencies=G)
    def db_scan(vid: str):
        return svc().scan_machine(vid)

    @app.post("/api/db/plan", dependencies=G)
    def db_plan(b: FormIn):
        return svc().plan(b.form)

    @app.get("/api/db/databases/{rid}/instructions", dependencies=G)
    def db_instructions(rid: str):
        return svc().instructions(rid)

    @app.get("/api/db/certificate", dependencies=G)
    def db_certificate():
        return svc().certificate()

    @app.get("/api/db/certificate.crt", dependencies=G)
    def db_certificate_file():
        c = svc().certificate()
        if not c.get("pem"):
            raise PolicyError("The database server has no certificate yet.")
        return Response(c["pem"], media_type="application/x-x509-ca-cert", headers={"Content-Disposition": 'attachment; filename="vmos-database.crt"'})

    # ---- the server ----------------------------------------------------------------------------------------------------------------------------
    @app.post("/api/db/server", dependencies=G)
    def db_server_create(b: ServerIn):
        return svc().create_server(b.form, b.admin_password)

    @app.post("/api/db/server/retry", dependencies=G)
    def db_server_retry(b: AdminIn):
        return svc().retry(b.admin_password)

    @app.post("/api/db/server/reset", dependencies=G)
    def db_server_reset(b: AdminIn):
        return svc().reset_page(b.admin_password)

    @app.post("/api/db/server/off", dependencies=G)
    def db_server_off(b: OffIn):
        return svc().disable(b.admin_password, b.delete_data, b.confirm)

    @app.post("/api/db/server/on", dependencies=G)
    def db_server_on(b: AdminIn):
        return svc().switch_on(b.admin_password)

    @app.post("/api/db/server/build", dependencies=G)
    def db_server_build(b: AdminIn):
        return svc().build_now(b.admin_password)

    @app.post("/api/db/server/patch", dependencies=G)
    def db_server_patch(b: AdminIn):
        return svc().patch(b.admin_password)

    @app.post("/api/db/server/update", dependencies=G)
    def db_server_update(b: AdminIn):
        return svc().update_now(b.admin_password)

    @app.post("/api/db/server/options", dependencies=G)
    def db_server_options(b: OptionsIn):
        return svc().set_options(b.admin_password, b.auto_update, b.window, b.checks_hours)

    @app.post("/api/db/server/selftest", dependencies=G)
    def db_server_selftest():
        return svc().selftest_now()

    @app.post("/api/db/server/check", dependencies=G)
    def db_server_check():
        svc().run_check_now()
        return {"ok": True}

    @app.post("/api/db/server/repair", dependencies=G)
    def db_server_repair(b: AdminIn):
        return svc().repair(b.admin_password)

    @app.post("/api/db/server/snapshots", dependencies=G)
    def db_snap(b: AdminIn):
        return svc().snapshot_now(b.admin_password)

    @app.post("/api/db/server/snapshots/restore", dependencies=G)
    def db_restore(b: RestoreIn):
        return svc().restore_snapshot(b.admin_password, b.id)

    @app.post("/api/db/ack", dependencies=G)
    def db_ack(b: AckIn):
        svc().ack(b.id)
        return {"ok": True}

    # ---- the databases -----------------------------------------------------------------------------------------------------------------------
    @app.post("/api/db/databases", dependencies=G)
    def db_create(b: CreateIn):
        return svc().create_db(b.form, b.admin_password)

    @app.post("/api/db/databases/{rid}/attach", dependencies=G)
    def db_attach(rid: str, b: AttachIn):
        return svc().attach(rid, b.vid, b.app, b.admin_password)

    @app.post("/api/db/databases/{rid}/detach", dependencies=G)
    def db_detach(rid: str, b: AdminIn):
        return svc().detach(rid, b.admin_password)

    @app.post("/api/db/databases/{rid}/password", dependencies=G)
    def db_password(rid: str, b: AdminIn):
        return svc().reset_password(rid, b.admin_password)

    @app.post("/api/db/databases/{rid}/delete", dependencies=G)
    def db_delete(rid: str, b: DeleteIn):
        return svc().delete_db(rid, b.confirm, b.admin_password)

    @app.post("/api/db/databases/{rid}/maintain", dependencies=G)
    def db_maintain(rid: str, b: MaintainIn):
        return svc().maintain(rid, b.level, b.admin_password)

    @app.post("/api/db/databases/{rid}/schedule", dependencies=G)
    def db_schedule(rid: str, b: ScheduleIn):
        return svc().set_schedule(rid, b.schedule, b.admin_password)
