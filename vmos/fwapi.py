"""Web API of the firewall (Share & network). Every change needs the administrator's password and is checked, applied and remembered by fw/store.py."""
from __future__ import annotations

from fastapi import Response
from pydantic import BaseModel, Field

from .fw import compile as C, model as M, wizard as W


class FwBody(BaseModel):
    model_config = {"extra": "allow"}
    admin_password: str = ""

    def data(self) -> dict:
        return {k: v for k, v in self.model_dump().items() if k != "admin_password"}


class CheckIn(BaseModel):
    domain: str = Field(min_length=1, max_length=300)


class AddrIn(BaseModel):
    address: str = Field(min_length=1, max_length=60)


class HostIn(BaseModel):
    host: str = Field("", max_length=253)


class PlanIn(BaseModel):
    scenario: str = Field(min_length=1, max_length=30)
    answers: dict = Field(default_factory=dict)
    setup: str | None = Field(None, max_length=10)


class ApplyIn(PlanIn):
    admin_password: str = ""


class TestIn(BaseModel):
    src: str = Field(min_length=1, max_length=60)
    dst: str = Field(min_length=1, max_length=60)
    proto: str = Field("tcp", pattern="^(tcp|udp|icmp)$")
    port: int | None = Field(None, ge=1, le=65535)


def register(app, core, S):
    def fw():
        if not core.fw:
            from .crypto import PolicyError
            raise PolicyError("Unlock the vault first.")
        return core.fw

    @app.get("/api/fw", dependencies=S)
    def fw_overview():
        f = fw()
        f.sync_machines()                                   # a machine made a moment ago is listed at once
        pol = f.policy()
        st = f.state(pol)
        rules = C.role_rules(st["policy"], st["roles"], st["machines"]) + C.nat_rules(st["policy"], st["machines"], st["fqdn"])        # as the firewall will apply them
        return {"overview": f.overview(), "policy": pol, "generated": rules, "names": st["fqdn"], "roles": [r["name"] for r in core.accounts.roles()], "people": f.people_names()}

    @app.get("/api/fw/stats", dependencies=S)
    def fw_stats():
        return {"hits": fw().stats()}

    @app.get("/api/fw/connections", dependencies=S)
    def fw_connections():
        return {"connections": fw().connections()}

    @app.get("/api/fw/history", dependencies=S)
    def fw_history():
        return {"history": fw().history()}

    @app.post("/api/fw/test", dependencies=S)
    def fw_test(b: TestIn):
        return fw().simulate(b.src, b.dst, b.proto, b.port)

    @app.post("/api/fw/zones", dependencies=S)
    def fw_zone_add(b: FwBody):
        d = b.data()
        return fw().save_zone(d, b.admin_password, True, internet=bool(d.pop("internet", True)))

    @app.patch("/api/fw/zones/{zid}", dependencies=S)
    def fw_zone_edit(zid: str, b: FwBody):
        return fw().save_zone({**b.data(), "id": zid}, b.admin_password, False)

    @app.post("/api/fw/zones/{zid}/delete", dependencies=S)
    def fw_zone_del(zid: str, b: FwBody):
        return fw().delete_zone(zid, b.admin_password)

    @app.post("/api/fw/objects/{kind}", dependencies=S)
    def fw_obj_add(kind: str, b: FwBody):
        r, oid = fw().save_object(_kind(kind), b.data(), b.admin_password, True)
        return {**r, "id": oid}

    @app.patch("/api/fw/objects/{kind}/{oid}", dependencies=S)
    def fw_obj_edit(kind: str, oid: str, b: FwBody):
        r, _ = fw().save_object(_kind(kind), {**b.data(), "id": oid}, b.admin_password, False)
        return r

    @app.post("/api/fw/objects/{kind}/{oid}/delete", dependencies=S)
    def fw_obj_del(kind: str, oid: str, b: FwBody):
        return fw().delete_object(_kind(kind), oid, b.admin_password)

    @app.post("/api/fw/rules", dependencies=S)
    def fw_rule_add(b: FwBody):
        d = b.data()
        pos = d.pop("position", "bottom")
        r, rid = fw().save_rule(d, b.admin_password, True, "top" if pos == "top" else "bottom")
        return {**r, "id": rid}

    @app.patch("/api/fw/rules/{rid}", dependencies=S)
    def fw_rule_edit(rid: str, b: FwBody):
        r, _ = fw().save_rule({**b.data(), "id": rid}, b.admin_password, False)
        return r

    @app.post("/api/fw/rules/{rid}/delete", dependencies=S)
    def fw_rule_del(rid: str, b: FwBody):
        return fw().delete_rule(rid, b.admin_password)

    @app.post("/api/fw/rules/{rid}/move", dependencies=S)
    def fw_rule_move(rid: str, b: FwBody):
        return fw().move_rule(rid, int(b.data().get("to", 0)), b.admin_password)

    @app.post("/api/fw/nat", dependencies=S)
    def fw_nat_add(b: FwBody):
        r, nid = fw().save_nat(b.data(), b.admin_password, True)
        return {**r, "id": nid}

    @app.patch("/api/fw/nat/{nid}", dependencies=S)
    def fw_nat_edit(nid: str, b: FwBody):
        r, _ = fw().save_nat({**b.data(), "id": nid}, b.admin_password, False)
        return r

    @app.post("/api/fw/nat/{nid}/delete", dependencies=S)
    def fw_nat_del(nid: str, b: FwBody):
        return fw().delete_nat(nid, b.admin_password)

    @app.post("/api/fw/dns", dependencies=S)
    def fw_dns(b: FwBody):
        return fw().set_dns(list(b.data().get("servers") or []), b.admin_password)

    @app.post("/api/fw/rollback", dependencies=S)
    def fw_rollback(b: FwBody):
        return fw().rollback(int(b.data().get("n", 0)), b.admin_password)

    @app.post("/api/fw/machines/{vid}/zone", dependencies=S)
    def fw_machine_zone(vid: str, b: FwBody):
        return fw().move_machine(vid, str(b.data().get("zone", "")), b.admin_password)

    @app.post("/api/fw/machines/{vid}/address", dependencies=S)
    def fw_machine_ip(vid: str, b: FwBody):
        return fw().set_machine_ip(vid, b.data().get("ip", ""), b.admin_password)

    @app.post("/api/fw/items/{kind}", dependencies=S)
    def fw_item_add(kind: str, b: FwBody):
        r, oid = fw().save_item(_item(kind), b.data(), b.admin_password, True)
        return {**r, "id": oid}

    @app.patch("/api/fw/items/{kind}/{oid}", dependencies=S)
    def fw_item_edit(kind: str, oid: str, b: FwBody):
        r, _ = fw().save_item(_item(kind), {**b.data(), "id": oid}, b.admin_password, False)
        return r

    @app.post("/api/fw/items/{kind}/{oid}/delete", dependencies=S)
    def fw_item_del(kind: str, oid: str, b: FwBody):
        return fw().delete_item(_item(kind), oid, b.admin_password)

    @app.get("/api/fw/filter", dependencies=S)
    def fw_filter():
        return fw().filter_overview()

    @app.post("/api/fw/filter/update", dependencies=S)
    def fw_filter_update(b: FwBody):
        return fw().update_lists("all" if b.data().get("which") == "all" else "used", b.admin_password)

    @app.post("/api/fw/filter/check", dependencies=S)
    def fw_filter_check(b: CheckIn):
        return fw().filter_check(b.domain)

    @app.get("/api/fw/threat", dependencies=S)
    def fw_threat():
        return fw().threat_overview()

    @app.post("/api/fw/threat", dependencies=S)
    def fw_threat_save(b: FwBody):
        return fw().save_threat(b.data(), b.admin_password)

    @app.post("/api/fw/threat/update", dependencies=S)
    def fw_threat_update(b: FwBody):
        return fw().update_threat("known" if b.data().get("which") == "known" else "used", b.admin_password)

    @app.post("/api/fw/threat/check", dependencies=S)
    def fw_threat_check(b: AddrIn):
        return fw().threat_check(b.address)

    @app.post("/api/fw/threat/release", dependencies=S)
    def fw_threat_release(b: FwBody):
        return fw().release_ban(str(b.data().get("ip", "")), b.admin_password)

    @app.get("/api/fw/vpn", dependencies=S)
    def fw_vpn():
        return fw().vpn_overview()

    @app.post("/api/fw/vpn", dependencies=S)
    def fw_vpn_save(b: FwBody):
        return fw().save_vpn(b.data(), b.admin_password)

    @app.post("/api/fw/vpn/devices", dependencies=S)
    def fw_vpn_device_add(b: FwBody, response: Response):
        response.headers["Cache-Control"] = "no-store"                      # the answer holds a private key: nothing may keep a copy
        d = b.data()
        return fw().vpn_add_device(str(d.get("name") or ""), d.get("person"), b.admin_password, str(d.get("host") or ""))

    @app.patch("/api/fw/vpn/devices/{did}", dependencies=S)
    def fw_vpn_device_edit(did: str, b: FwBody):
        return fw().vpn_edit_device(did, b.data(), b.admin_password)

    @app.post("/api/fw/vpn/devices/{did}/reissue", dependencies=S)
    def fw_vpn_device_reissue(did: str, b: FwBody, response: Response):
        response.headers["Cache-Control"] = "no-store"
        return fw().vpn_reissue_device(did, b.admin_password, str(b.data().get("host") or ""))

    @app.post("/api/fw/vpn/devices/{did}/delete", dependencies=S)
    def fw_vpn_device_del(did: str, b: FwBody):
        return fw().vpn_remove_device(did, b.admin_password)

    @app.post("/api/fw/vpn/sites", dependencies=S)
    def fw_vpn_site_add(b: FwBody):
        r, sid = fw().vpn_save_site(b.data(), b.admin_password, True)
        return {**r, "id": sid}

    @app.patch("/api/fw/vpn/sites/{sid}", dependencies=S)
    def fw_vpn_site_edit(sid: str, b: FwBody):
        r, _ = fw().vpn_save_site({**b.data(), "id": sid}, b.admin_password, False)
        return r

    @app.post("/api/fw/vpn/sites/{sid}/delete", dependencies=S)
    def fw_vpn_site_del(sid: str, b: FwBody):
        return fw().vpn_remove_site(sid, b.admin_password)

    @app.post("/api/fw/vpn/sites/{sid}/snippet", dependencies=S)
    def fw_vpn_site_snippet(sid: str, b: HostIn):
        return fw().vpn_site_snippet(sid, b.host)

    @app.post("/api/fw/vpn/key", dependencies=S)
    def fw_vpn_key(b: FwBody):
        return fw().vpn_new_key(str(b.data().get("which") or ""), b.admin_password)

    # ---- Start here: guided set-ups, My set-ups, computers outside VMOS ------------------------------------------------------------------------------
    @app.get("/api/fw/wizard", dependencies=S)
    def fw_wizard():
        f = fw()
        f.sync_machines()
        return {"catalog": W.catalog(), "context": f.wizard_context(), "setups": f.setups_list()}

    @app.post("/api/fw/wizard/plan", dependencies=S)
    def fw_wizard_plan(b: PlanIn):
        return fw().wizard_plan(b.scenario, b.answers, b.setup)

    @app.post("/api/fw/wizard/apply", dependencies=S)
    def fw_wizard_apply(b: ApplyIn):
        return fw().wizard_apply(b.scenario, b.answers, b.admin_password, b.setup)

    @app.get("/api/fw/setups", dependencies=S)
    def fw_setups():
        return {"setups": fw().setups_list()}

    @app.post("/api/fw/setups/{sid}/toggle", dependencies=S)
    def fw_setup_toggle(sid: str, b: FwBody):
        return fw().setup_toggle(sid, bool(b.data().get("enabled")), b.admin_password)

    @app.post("/api/fw/setups/{sid}/delete", dependencies=S)
    def fw_setup_delete(sid: str, b: FwBody):
        return fw().setup_remove(sid, b.admin_password)

    @app.post("/api/fw/setups/{sid}/test", dependencies=S)
    def fw_setup_test(sid: str):
        return {"checks": fw().setup_test(sid)}

    @app.get("/api/fw/outside", dependencies=S)
    def fw_outside():
        return fw().outside_info()

    @app.post("/api/fw/outside", dependencies=S)
    def fw_outside_edit(b: FwBody):
        d = b.data()
        return fw().outside_edit(str(d.pop("op", "")), d, b.admin_password)

    @app.post("/api/fw/apply", dependencies=S)
    def fw_apply(b: FwBody):
        f = fw()
        core.admin(b.admin_password, "fw.apply")
        r = f.reconcile(force=True, refresh_names=True)
        return {"ok": bool(r.get("ok")), "error": r.get("error", ""), "live": f.live}


def _kind(k: str) -> str:
    from .crypto import PolicyError
    if k not in ("address", "service", "schedule"):
        raise PolicyError("Unknown kind of object.")
    return k


def _item(k: str) -> str:
    from .crypto import PolicyError
    if k not in ("name", "forwarder", "bwclass", "bwassign", "webprofile"):
        raise PolicyError("Unknown kind of entry.")
    return k
