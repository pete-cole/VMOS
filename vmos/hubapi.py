"""Web API of the cloud hub card (Firewall, VPN tab). Changing anything needs the administrator's password; looking and testing needs only a signed-in console."""
from __future__ import annotations

from pydantic import BaseModel, Field


class SetupIn(BaseModel):
    host: str = Field(min_length=1, max_length=253)
    ssh_port: int = Field(22, ge=1, le=65535)
    admin_password: str = Field("", max_length=200)


class TrustIn(BaseModel):
    fingerprint: str = Field(min_length=1, max_length=80)
    admin_password: str = Field("", max_length=200)


class EnabledIn(BaseModel):
    enabled: bool
    admin_password: str = Field("", max_length=200)


class PwIn(BaseModel):
    admin_password: str = Field("", max_length=200)


def register(app, core, S):
    def hub():
        if core.cfg.staging:
            return None
        if not core.hub:
            from .crypto import PolicyError
            raise PolicyError("Unlock the vault first.")
        return core.hub

    @app.get("/api/fw/hub", dependencies=S)
    def hub_overview():
        h = hub()
        if h is None:
            return {"available": False, "reason": "This is the Hot Staging Zone, a preview. It never connects to the cloud hub; use the live site."}
        return h.overview()

    @app.post("/api/fw/hub/prepare", dependencies=S)
    def hub_prepare(b: PwIn):
        return _need(hub()).prepare(b.admin_password)

    @app.post("/api/fw/hub/setup", dependencies=S)
    def hub_setup(b: SetupIn):
        return _need(hub()).setup(b.host, b.ssh_port, b.admin_password)

    @app.post("/api/fw/hub/trust", dependencies=S)
    def hub_trust(b: TrustIn):
        return _need(hub()).trust(b.fingerprint, b.admin_password)

    @app.post("/api/fw/hub/check", dependencies=S)
    def hub_check():
        return _need(hub()).check()

    @app.post("/api/fw/hub/enabled", dependencies=S)
    def hub_enabled(b: EnabledIn):
        return _need(hub()).set_enabled(b.enabled, b.admin_password)

    @app.post("/api/fw/hub/forget", dependencies=S)
    def hub_forget(b: PwIn):
        return _need(hub()).forget(b.admin_password)

    @app.post("/api/fw/hub/rotate-key", dependencies=S)
    def hub_rotate(b: PwIn):
        return _need(hub()).rotate_key(b.admin_password)


def _need(h):
    if h is None:
        from .hub import HubError
        raise HubError("This is the Hot Staging Zone, a preview. It never connects to the cloud hub; use the live site.")
    return h
