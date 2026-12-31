"""Web API of the Directory page (Active Directory). Reading is open to a signed-in administrator; every change needs the administrator's password again, and is written to the audit log."""
from __future__ import annotations

import base64

from pydantic import BaseModel, Field

from . import dirmodel as D
from .dirmodel import DirError
from .crypto import PolicyError

PW = Field("", max_length=200)
NAME = Field(min_length=1, max_length=64)


class NamesIn(BaseModel):
    domain: str = ""                       # no length limits here: too long a name is answered in words by the check itself, never with a validation error
    netbios: str = ""
    host: str = ""


class GenIn(BaseModel):
    policy: dict | None = None


class CreateIn(BaseModel):
    form: dict
    admin_password: str = PW
    dc_password: str = Field(min_length=1, max_length=130)


class RetryIn(BaseModel):
    dc_password: str = Field(min_length=1, max_length=130)
    admin_password: str = PW


class OffIn(BaseModel):
    admin_password: str = PW
    delete_data: bool = False
    confirm: str = Field("", max_length=130)


class AdminIn(BaseModel):
    admin_password: str = PW


class PauseIn(AdminIn):
    paused: bool


class OptionsIn(AdminIn):
    auto_update: bool | None = None
    window: str | None = Field(None, max_length=5)
    checks_hours: int | None = Field(None, ge=1, le=24)


class PolicyIn(AdminIn):
    policy: dict


class PolicySpec(BaseModel):
    guid: str = Field("", max_length=60)
    name: str = Field("", max_length=100)
    description: str = Field("", max_length=500)
    template: str = Field("", max_length=60)
    custom: bool = False
    settings: dict = Field(default_factory=dict)
    raw: list[dict] = Field(default_factory=list, max_length=200)
    admx: dict = Field(default_factory=dict)
    target: dict = Field(default_factory=dict)
    account: dict | None = None


class PolicyPlanIn(BaseModel):
    spec: PolicySpec


class PolicyApplyIn(AdminIn):
    spec: PolicySpec


class PolicyGuidIn(AdminIn):
    guid: str = Field(min_length=1, max_length=60)


class PolicyStateIn(PolicyGuidIn):
    enabled: bool


class PolicyOrderIn(AdminIn):
    guids: list[str] = Field(default_factory=list, max_length=500)


class LibSaveIn(BaseModel):
    name: str = Field("", max_length=100)
    description: str = Field("", max_length=500)
    settings: dict = Field(default_factory=dict)
    raw: list[dict] = Field(default_factory=list, max_length=200)
    admx: dict = Field(default_factory=dict)
    id: str = Field("", max_length=40)


MAX_TEMPLATES_B64 = 56_000_000                                                  # the zip as it is sent (base64): dirtemplates.MAX_ZIP and a third more. api.py lets this door take that much (bodylimit)


class TemplatesIn(AdminIn):
    file: str = Field(min_length=8, max_length=MAX_TEMPLATES_B64)               # the zip of the PolicyDefinitions folder, base64
    name: str = Field("", max_length=120)
    merge: bool = False


class LibDeleteIn(BaseModel):
    id: str = Field(min_length=1, max_length=40)


class AckIn(BaseModel):
    id: str = Field(min_length=1, max_length=120)


class UserIn(AdminIn):
    name: str = Field(min_length=1, max_length=20)
    password: str = Field("", max_length=130)
    given: str = Field("", max_length=40)
    surname: str = Field("", max_length=40)
    must_change: bool = False


class UserPwIn(AdminIn):
    name: str = Field(min_length=1, max_length=20)
    password: str = Field(min_length=1, max_length=130)
    must_change: bool = False


class UserStateIn(AdminIn):
    name: str = Field(min_length=1, max_length=20)
    enable: bool


class NameIn(AdminIn):
    name: str = Field(min_length=1, max_length=64)


class GroupIn(AdminIn):
    group: str = NAME
    description: str = Field("", max_length=100)


class MemberIn(AdminIn):
    group: str = NAME
    member: str = Field(min_length=1, max_length=20)
    add: bool


class NewPwIn(AdminIn):
    password: str = Field(min_length=1, max_length=130)


class BindIn(AdminIn):
    vm: str = Field(min_length=1, max_length=40)
    computer: str = Field("", max_length=40)


class AssignIn(AdminIn):
    user: str = Field(min_length=1, max_length=20)
    vm: str = Field("", max_length=40)


class RestoreIn(AdminIn):
    id: str = Field(min_length=1, max_length=40)


# ---- Advanced Services ------------------------------------------------------------------------------------------------------------
class DnsZonesIn(BaseModel):
    user: str = Field("", max_length=20)
    password: str = Field("", max_length=130)


class ShellIn(BaseModel):
    mode: str = Field("bash", max_length=12)
    line: str = Field("", max_length=700)
    admin_password: str = Field("", max_length=200)
    domain_password: str = Field("", max_length=130)


class DnsRecordsIn(DnsZonesIn):
    zone: str = Field("", max_length=255)


class DnsTestIn(BaseModel):
    name: str = Field("", max_length=255)
    type: str = Field("A", max_length=10)


class DnsAddPlanIn(BaseModel):
    zone: str = Field("", max_length=255)
    type: str = Field("A", max_length=10)
    label: str = Field("", max_length=255)
    value: str = Field("", max_length=255)


class DnsZonePlanIn(BaseModel):
    zone: str = Field("", max_length=255)
    reverse_of: str = Field("", max_length=64)


class TrustCreatePlanIn(BaseModel):
    domain: str = Field("", max_length=255)
    direction: str = Field("both", max_length=10)
    account: str = Field("", max_length=80)


class PsoCreatePlanIn(BaseModel):
    name: str = Field("", max_length=64)
    precedence: str = Field("", max_length=10)
    target: str = Field("", max_length=64)
    complexity: str = Field("", max_length=10)
    min_pwd_length: str = Field("", max_length=10)
    history_length: str = Field("", max_length=10)
    min_pwd_age: str = Field("", max_length=10)
    max_pwd_age: str = Field("", max_length=10)


class BackupOnlinePlanIn(BaseModel):
    target_dir: str = Field("", max_length=255)


class BackupRestorePlanIn(BaseModel):
    backup_file: str = Field("", max_length=255)
    new_server_name: str = Field("", max_length=64)
    target_dir: str = Field("", max_length=255)


class RecoveryRestoreIn(BaseModel):
    admin_password: str = PW
    dn: str = Field("", max_length=2000)
    target: str = Field("", max_length=2000)


class SchemaAddPlanIn(BaseModel):
    name: str = Field("", max_length=64)
    oid: str = Field("", max_length=255)
    syntax: str = Field("", max_length=16)
    single: bool = True


class SvcAcctCreatePlanIn(BaseModel):
    name: str = Field("", max_length=32)
    dns_host: str = Field("", max_length=253)
    principals: str = Field("", max_length=2000)


def register(app, core, S):
    def svc():
        if not core.directory:
            raise PolicyError("Unlock the vault first.")
        return core.directory

    def dom():
        if not core.domacc:
            raise PolicyError("Unlock the vault first.")
        return core.domacc

    @app.get("/api/directory", dependencies=S)
    def dir_status():
        return svc().status()

    @app.get("/api/directory/summary", dependencies=S)
    def dir_summary():
        return svc().summary()

    @app.post("/api/directory/names", dependencies=S)
    def dir_names(b: NamesIn):
        """Live check of the three names while they are typed: never an error status, so the page can show the reason beside the field."""
        try:
            return {"ok": True, **D.check_names(b.domain[:300], b.netbios[:100], b.host[:100])}
        except PolicyError as e:
            return {"ok": False, "error": str(e), "notes": []}

    @app.post("/api/directory/password", dependencies=S)
    def dir_password(b: GenIn):
        return {"password": D.generate_password(b.policy)}

    @app.post("/api/directory/create", dependencies=S)
    def dir_create(b: CreateIn):
        return svc().create(b.form, b.admin_password, b.dc_password)

    @app.post("/api/directory/retry", dependencies=S)
    def dir_retry(b: RetryIn):
        return svc().retry(b.dc_password, b.admin_password)

    @app.post("/api/directory/off", dependencies=S)
    def dir_off(b: OffIn):
        return svc().disable(b.admin_password, b.delete_data, b.confirm)

    @app.post("/api/directory/on", dependencies=S)
    def dir_on(b: AdminIn):
        return svc().switch_on(b.admin_password)

    @app.post("/api/directory/pause", dependencies=S)
    def dir_pause(b: PauseIn):
        return svc().pause(b.paused, b.admin_password)

    @app.post("/api/directory/options", dependencies=S)
    def dir_options(b: OptionsIn):
        return svc().set_options(b.admin_password, b.auto_update, b.window, b.checks_hours)

    @app.post("/api/directory/policy", dependencies=S)
    def dir_policy(b: PolicyIn):
        return svc().set_policy(b.admin_password, b.policy)

    @app.post("/api/directory/build", dependencies=S)
    def dir_build(b: AdminIn):
        return svc().build_now(b.admin_password)

    @app.post("/api/directory/update", dependencies=S)
    def dir_update(b: AdminIn):
        return svc().update_now(b.admin_password)

    @app.post("/api/directory/selftest", dependencies=S)
    def dir_selftest():
        return svc().selftest_now()

    @app.post("/api/directory/ack", dependencies=S)
    def dir_ack(b: AckIn):
        svc().ack(b.id)
        return {"ok": True}

    @app.post("/api/directory/groups/accept", dependencies=S)
    def dir_accept(b: AdminIn):
        svc().accept_groups(b.admin_password)
        return {"ok": True}

    @app.get("/api/directory/users", dependencies=S)
    def dir_users():
        return {"users": svc().users()}

    @app.post("/api/directory/users", dependencies=S)
    def dir_user_create(b: UserIn):
        return svc().user_create(b.admin_password, b.name, b.password, b.given, b.surname, b.must_change)

    @app.post("/api/directory/users/password", dependencies=S)
    def dir_user_pw(b: UserPwIn):
        return svc().user_password(b.admin_password, b.name, b.password, b.must_change)

    @app.post("/api/directory/users/state", dependencies=S)
    def dir_user_state(b: UserStateIn):
        return svc().user_state(b.admin_password, b.name, b.enable)

    @app.post("/api/directory/users/delete", dependencies=S)
    def dir_user_del(b: NameIn):
        return svc().user_delete(b.admin_password, b.name)

    # ---- which machines are computers of the domain, and which domain user gets which (the portal shows a domain user the machine they are given)
    @app.get("/api/directory/binding", dependencies=S)
    def dir_binding():
        d = dom()
        return {"machines": d.machines(), "assignments": d.assignments(), "joined": d.joined(), **d.names()}

    @app.post("/api/directory/binding/bind", dependencies=S)
    def dir_bind(b: BindIn):
        return dom().bind(b.vm, b.computer, b.admin_password)

    @app.post("/api/directory/binding/unbind", dependencies=S)
    def dir_unbind(b: BindIn):
        dom().unbind(b.vm, b.admin_password)
        return {"ok": True}

    @app.post("/api/directory/assign", dependencies=S)
    def dir_assign(b: AssignIn):
        if not b.vm:
            dom().unassign(b.user, b.admin_password)
            return {"ok": True}
        return dom().assign(b.user, b.vm, b.admin_password)

    @app.get("/api/directory/groups", dependencies=S)
    def dir_groups():
        return {"groups": svc().groups()}

    @app.get("/api/directory/groups/{group}/members", dependencies=S)
    def dir_members(group: str):
        return {"members": svc().group_members(group)}

    @app.post("/api/directory/groups", dependencies=S)
    def dir_group_create(b: GroupIn):
        return svc().group_create(b.admin_password, b.group, b.description)

    @app.post("/api/directory/groups/member", dependencies=S)
    def dir_member(b: MemberIn):
        return svc().group_change(b.admin_password, b.group, b.member, b.add)

    @app.get("/api/directory/computers", dependencies=S)
    def dir_computers():
        return {"computers": svc().computers()}

    @app.post("/api/directory/computers/delete", dependencies=S)
    def dir_computer_del(b: NameIn):
        return svc().computer_delete(b.admin_password, b.name)

    # ---- Directory Services Policy: Group Policy objects for the domain's Windows (and Linux) computers
    @app.get("/api/directory/policies/catalog", dependencies=S)
    def pol_catalog():
        return svc().policy_catalog()

    @app.get("/api/directory/policies", dependencies=S)
    def pol_overview():
        return svc().policy_overview()

    @app.get("/api/directory/policies/effective", dependencies=S)
    def pol_effective(computer: str = ""):
        return svc().policy_effective(computer)

    @app.post("/api/directory/policies/plan", dependencies=S)
    def pol_plan(b: PolicyPlanIn):
        return svc().policy_plan(b.spec.model_dump())

    @app.post("/api/directory/policies/apply", dependencies=S)
    def pol_apply(b: PolicyApplyIn):
        return svc().policy_apply(b.admin_password, b.spec.model_dump())

    @app.post("/api/directory/policies/state", dependencies=S)
    def pol_state(b: PolicyStateIn):
        return svc().policy_state(b.admin_password, b.guid, b.enabled)

    @app.post("/api/directory/policies/delete", dependencies=S)
    def pol_delete(b: PolicyGuidIn):
        return svc().policy_delete(b.admin_password, b.guid)

    @app.post("/api/directory/policies/order", dependencies=S)
    def pol_order(b: PolicyOrderIn):
        return svc().policy_order(b.admin_password, b.guids)

    @app.post("/api/directory/policies/library", dependencies=S)
    def pol_lib_save(b: LibSaveIn):
        return {"library": svc().policy_library_save(b.name, b.description, b.settings, b.raw, b.id, b.admx)}

    # the Windows policy templates (ADMX/ADML): loaded once from the administrator's own PolicyDefinitions folder, then searched and set like any other setting
    @app.get("/api/directory/policies/templates", dependencies=S)
    def pol_tpl_status():
        return svc().policy_templates_status()

    @app.post("/api/directory/policies/templates/import", dependencies=S)
    def pol_tpl_import(b: TemplatesIn):
        try:
            data = base64.b64decode(b.file, validate=True)
        except ValueError:
            raise DirError("That file could not be read.") from None
        return svc().policy_templates_import(b.admin_password, data, b.name, b.merge)

    @app.post("/api/directory/policies/templates/forget", dependencies=S)
    def pol_tpl_forget(b: AdminIn):
        return svc().policy_templates_forget(b.admin_password)

    @app.get("/api/directory/policies/templates/tree", dependencies=S)
    def pol_tpl_tree(scope: str = "machine"):
        return svc().policy_templates_tree(scope)

    @app.get("/api/directory/policies/templates/search", dependencies=S)
    def pol_tpl_search(q: str = "", scope: str = "machine", cat: str = "", offset: int = 0, limit: int = 40):
        return svc().policy_templates_search(q[:200], scope, cat[:300], offset, limit)

    @app.get("/api/directory/policies/templates/policy", dependencies=S)
    def pol_tpl_policy(id: str = ""):
        return svc().policy_templates_detail(id[:300])

    @app.post("/api/directory/policies/library/delete", dependencies=S)
    def pol_lib_del(b: LibDeleteIn):
        return {"library": svc().policy_library_delete(b.id)}

    @app.post("/api/directory/administrator", dependencies=S)
    def dir_admin_pw(b: NewPwIn):
        return svc().reset_admin_password(b.admin_password, b.password)

    @app.post("/api/directory/krbtgt", dependencies=S)
    def dir_krbtgt(b: AdminIn):
        return svc().renew_krbtgt(b.admin_password)

    @app.get("/api/directory/logs/{kind}", dependencies=S)
    def dir_logs(kind: str):
        if kind not in ("auth", "change"):
            raise PolicyError("Pick the sign-in log or the change log.")
        return {"events": svc().logs(kind)}

    @app.post("/api/directory/snapshots", dependencies=S)
    def dir_snap(b: AdminIn):
        return svc().snapshot_now(b.admin_password)

    @app.post("/api/directory/snapshots/restore", dependencies=S)
    def dir_restore(b: RestoreIn):
        return svc().restore_snapshot(b.admin_password, b.id)

    # ---- the Terminal tab: Bash and PowerShell lines turned into samba-tool commands -------------------------------------------------
    @app.get("/api/directory/shell", dependencies=S)
    def shell_catalog():
        return svc().shell_catalog()

    @app.post("/api/directory/shell/run", dependencies=S)
    def shell_run(b: ShellIn):
        return svc().shell_run(b.mode, b.line, b.admin_password, b.domain_password)

    # ---- Advanced Services: the catalog of less-common Active Directory areas, each with its own wizard ---------------------------
    @app.get("/api/directory/advanced", dependencies=S)
    def adv_catalog():
        return svc().advanced_catalog()

    @app.post("/api/directory/advanced/dns/zones", dependencies=S)
    def adv_dns_zones(b: DnsZonesIn):
        return svc().dns_zones(b.user, b.password)

    @app.post("/api/directory/advanced/dns/records", dependencies=S)
    def adv_dns_records(b: DnsRecordsIn):
        return svc().dns_records(b.zone, b.user, b.password)

    @app.post("/api/directory/advanced/dns/test", dependencies=S)
    def adv_dns_test(b: DnsTestIn):
        return svc().dns_test(b.name, b.type)

    @app.post("/api/directory/advanced/dns/add-plan", dependencies=S)
    def adv_dns_add_plan(b: DnsAddPlanIn):
        return svc().dns_add_record_plan(b.zone, b.type, b.label, b.value)

    @app.post("/api/directory/advanced/dns/zone-plan", dependencies=S)
    def adv_dns_zone_plan(b: DnsZonePlanIn):
        return svc().dns_create_zone_plan(b.zone, b.reverse_of)

    @app.get("/api/directory/advanced/auditing/{kind}", dependencies=S)
    def adv_auditing(kind: str):
        return svc().advanced_auditing(kind)

    @app.get("/api/directory/advanced/trusts", dependencies=S)
    def adv_trusts():
        return svc().trusts_list()

    @app.post("/api/directory/advanced/trusts/create-plan", dependencies=S)
    def adv_trust_create_plan(b: TrustCreatePlanIn):
        return svc().trust_create_plan(b.domain, b.direction, b.account)

    @app.get("/api/directory/advanced/privileged", dependencies=S)
    def adv_privileged():
        return svc().privileged_audit()

    @app.post("/api/directory/advanced/password-policies/create-plan", dependencies=S)
    def adv_pso_create_plan(b: PsoCreatePlanIn):
        return svc().pso_create_plan(b.name, b.precedence, b.target, complexity=b.complexity, min_pwd_length=b.min_pwd_length,
                                      history_length=b.history_length, min_pwd_age=b.min_pwd_age, max_pwd_age=b.max_pwd_age)

    @app.post("/api/directory/advanced/backup/online-plan", dependencies=S)
    def adv_backup_online_plan(b: BackupOnlinePlanIn):
        return svc().backup_online_plan(b.target_dir)

    @app.post("/api/directory/advanced/backup/restore-plan", dependencies=S)
    def adv_backup_restore_plan(b: BackupRestorePlanIn):
        return svc().backup_restore_plan(b.backup_file, b.new_server_name, b.target_dir)

    @app.get("/api/directory/advanced/recovery", dependencies=S)
    def adv_recovery():
        return svc().recovery_list()

    @app.post("/api/directory/advanced/recovery/restore", dependencies=S)
    def adv_recovery_restore(b: RecoveryRestoreIn):
        return svc().recovery_restore(b.admin_password, b.dn, b.target)

    @app.get("/api/directory/advanced/schema", dependencies=S)
    def adv_schema():
        return svc().schema_overview()

    @app.post("/api/directory/advanced/schema/add-plan", dependencies=S)
    def adv_schema_add_plan(b: SchemaAddPlanIn):
        return svc().schema_add_attribute_plan(b.name, b.oid, b.syntax, b.single)

    @app.get("/api/directory/advanced/service-accounts", dependencies=S)
    def adv_service_accounts():
        return svc().service_accounts_list()

    @app.post("/api/directory/advanced/service-accounts/create-plan", dependencies=S)
    def adv_service_account_create_plan(b: SvcAcctCreatePlanIn):
        return svc().service_account_create_plan(b.name, b.dns_host, b.principals)
