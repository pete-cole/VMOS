import { h, icon, toast, modal, clear, askAdmin, confirmDialog } from "../dom.js";
import { api } from "../api.js";

const KINDS = { user: ["Person", "Uses their own machine."], admin: ["Administrator", "Signs in to this console. Sensitive actions still ask for the admin password."], auditor: ["Auditor", "Reads the audit log. Cannot open any machine."] };
const fmtMem = (mb) => `${(mb / 1024).toFixed(mb % 1024 ? 1 : 0)} GB`;
const minutes = (s) => (s ? `${Math.round(s / 60)} min` : null);
const hours = (s) => (s ? (s >= 86400 ? `${(s / 86400).toFixed(s % 86400 ? 1 : 0)} days` : `${(s / 3600).toFixed(s % 3600 ? 1 : 0)} h`) : null);
const parseFolders = (txt) => txt.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => { const i = l.lastIndexOf(":"); const name = i > 0 ? l.slice(0, i).trim() : l; const a = i > 0 ? l.slice(i + 1).trim().toLowerCase() : "read"; return { name, access: /^(w|rw|write|read and write)$/.test(a) ? "write" : "read" }; });
export const parseSites = (txt) => txt.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => { const i = l.indexOf("|"); return i > 0 ? { name: l.slice(0, i).trim(), url: l.slice(i + 1).trim() } : { name: "", url: l }; });
export const showSites = (list) => list.map((x) => `${x.name} | ${x.url}`).join("\n");
const showFolders = (list) => list.map((f) => `${f.name}: ${f.access}`).join("\n");

export function mount() {
  const list = h("div", { class: "grid gauto" });
  let data = { roles: [], templates: [], kiosk: null };
  const el = h("div", {}, h("div", { class: "page-head" }, h("div", { style: { flex: 1 } }, h("h1", {}, "Roles"),
      h("p", {}, "A role decides what a person gets: which kind of person they are, which machine is built for them, how big it is, how long before they are locked out, and which software and folders they should have. Roles never hold a key to anyone's machine.")),
    h("button", { class: "btn primary", onclick: () => edit(null) }, icon("plus", 18), "New role")),
    h("div", { class: "card", style: { marginBottom: "16px" } }, h("div", { class: "row", style: { flexWrap: "nowrap", alignItems: "flex-start" } }, icon("info", 20), h("div", {},
      h("b", {}, "What is applied today"), h("p", { class: "hint", style: { marginTop: "4px" } }, "Applied now: the kind of person, the machine built for them (template, memory, CPUs), and their idle lock and longest session. Recorded for later: the software list and the folder access. Installing software and mounting shared folders into machines is the next phase, so those two are listed on the role and shown to people but not enforced yet."))), ), list);

  function card(r) {
    const tpl = r.machine === "kiosk" ? `Browser only${r.mem ? ` · ${fmtMem(r.mem)}` : ""} · ${r.sites.length} site${r.sites.length === 1 ? "" : "s"} to choose from${r.restrict ? ` · nothing else can be opened${r.allow?.length ? `, except ${r.allow.length} more address${r.allow.length === 1 ? "" : "es"}` : ""}` : ""}` : r.template ? `${r.template_label || "template"}${r.mem ? ` · ${fmtMem(r.mem)}` : ""}${r.cpus ? ` · ${r.cpus} CPU${r.cpus > 1 ? "s" : ""}` : ""}` : (r.kind === "user" ? "none: people are added without a machine" : "none");
    const line = (k, v) => h("div", { class: "hint", style: { marginTop: "4px" } }, h("b", {}, `${k}: `), v);
    return h("div", { class: "card" }, h("div", { class: "row", style: { flexWrap: "nowrap" } }, icon(r.kind === "admin" ? "key" : r.kind === "auditor" ? "eye" : "user", 22), h("h3", { style: { flex: 1 } }, r.label), h("span", { class: `chip ${r.kind === "admin" ? "admin" : ""}` }, KINDS[r.kind][0])),
      h("div", { class: "hint" }, `${r.name}${r.builtin ? " · built in" : ""} · ${r.people} ${r.people === 1 ? "person" : "people"}`),
      line("Machine", tpl), line("Locks after", minutes(r.idle_s) ? `${minutes(r.idle_s)} idle` : "the system's setting"), line("Longest session", hours(r.max_s) || "the system's setting"),
      line("Software (not installed yet)", r.software.length ? r.software.join(", ") : "none listed"),
      line("Folders (not mounted yet)", r.folders.length ? r.folders.map((f) => `${f.name} (${f.access === "write" ? "read and write" : "read"})`).join(", ") : "none listed"),
      h("div", { class: "row", style: { marginTop: "14px", justifyContent: "flex-end" } }, h("button", { class: "btn sm", onclick: () => edit(r) }, "Edit"), r.builtin ? null : h("button", { class: "btn sm danger", onclick: () => del(r) }, "Remove")));
  }

  function edit(r) {
    const mk = (a, v) => h("input", { class: "input", ...a, value: v ?? "" });
    const name = mk({ "aria-label": "Role name", maxlength: 30, placeholder: "for example linux-user" }, r?.name), label = mk({ "aria-label": "Display name", maxlength: 40, placeholder: "Linux user" }, r?.label);
    const kind = h("select", { class: "input", disabled: !!r?.builtin }, Object.entries(KINDS).map(([k, [t]]) => h("option", { value: k }, t))); kind.value = r?.kind || "user";
    const tpl = h("select", { class: "input" }, h("option", { value: "" }, "None: don't build a machine"), data.templates.map((t) => h("option", { value: t.vm_id }, `${t.label} · ${t.vm_name}`))); tpl.value = r?.template || "";
    const machine = h("select", { class: "input", "aria-label": "Machine to build" }, h("option", { value: "none" }, "None: don't build a machine"), h("option", { value: "template" }, "A copy of a template"), h("option", { value: "kiosk" }, "Browser only (locked-down kiosk)")); machine.value = r?.machine || "none";
    const sites = h("textarea", { class: "input", rows: 5, placeholder: "Intranet | https://intranet.example.com\nHR portal | https://hr.example.com", "aria-label": "Web sites" }); sites.value = showSites(r?.sites || []);
    const restrict = h("input", { type: "checkbox", "aria-label": "Only these sites" }); restrict.checked = r ? !!r.restrict : true;
    const allow = h("textarea", { class: "input", rows: 3, placeholder: "login.microsoftonline.com\nm365.cloud.microsoft", "aria-label": "Also allow" }); allow.value = (r?.allow || []).join("\n");
    const k = data.kiosk;
    const tplField = h("div", { class: "field" }, h("label", {}, "Template"), tpl, h("span", { class: "hint" }, "A template is a finished machine you sealed on the Templates screen. Each person gets their own copy, under their own key."));
    const kioskField = h("div", { class: "stack", style: { gap: "10px" } },
      h("div", { class: `hint ${k && k.ready ? "" : "warn"}` }, k && k.ready ? "The kiosk disc is in the Image library, so these machines can be built." : ["The kiosk disc isn't built yet. On the server, run ", h("code", {}, "sudo ./tools/kiosk/build.sh"), " (10 to 20 minutes), or upload VMOS-Kiosk-Browser.iso to the Image library. People can't be given this machine until it exists."]),
      h("div", { class: "field" }, h("label", {}, "Web sites people can be given (one per line: Name | address)"), sites, h("span", { class: "hint" }, "A pool to pick from. When you add a person you tick the ones they need, and can add more just for them. Each person ends up with their own list.")),
      h("label", { class: "row", style: { gap: "8px" } }, restrict, "Only these sites: every other address is refused"),
      h("div", { class: "field" }, h("label", {}, "Also allow these addresses (one per line)"), allow, h("span", { class: "hint" }, "Used with “Only these sites”. A site often sends people through another address, such as a company sign-in page (office.com goes on to m365.cloud.microsoft). If someone sees “That site isn't available here”, add the address it names. An address also covers its sub-domains, and the sub-domains of every site above are always allowed.")),
      h("span", { class: "hint" }, "People get a full-screen browser with these bookmarks and nothing else: no address bar, no tabs, no way out to the system underneath. Lock, Sign out and Shut down stay available in the bar above the screen."));
    const paintMachine = () => { tplField.style.display = machine.value === "template" ? "" : "none"; kioskField.style.display = machine.value === "kiosk" ? "" : "none"; };
    machine.onchange = paintMachine; paintMachine();
    const mem = mk({ type: "number", min: 0, step: 0.5, "aria-label": "Memory in GB" }, r ? r.mem / 1024 : 0), cpus = mk({ type: "number", min: 0, max: 64, "aria-label": "CPUs" }, r?.cpus || 0);
    const sw = h("textarea", { class: "input", rows: 4, placeholder: "firefox\nlibreoffice\ngit", "aria-label": "Software" }); sw.value = (r?.software || []).join("\n");
    const fo = h("textarea", { class: "input", rows: 3, placeholder: "Team documents: write\nPolicies: read", "aria-label": "Folders" }); fo.value = showFolders(r?.folders || []);
    const idle = mk({ type: "number", min: 0, "aria-label": "Idle minutes" }, r ? Math.round(r.idle_s / 60) : 0), mx = mk({ type: "number", min: 0, step: 0.5, "aria-label": "Longest session in hours" }, r ? +(r.max_s / 3600).toFixed(2) : 0);
    const hint = h("p", { class: "hint" });
    const paint = () => { hint.textContent = KINDS[kind.value][1]; }; kind.onchange = paint; paint();
    const m = modal({ title: r ? `Edit ${r.label}` : "New role", kind: "admin", wide: true, body: [
      r ? null : h("div", { class: "field" }, h("label", {}, "Role name"), name, h("span", { class: "hint" }, "Lowercase letters, digits and dashes. It can't be changed later.")),
      h("div", { class: "field" }, h("label", {}, "Display name"), label),
      h("div", { class: "field" }, h("label", {}, "Kind of person"), kind, hint),
      h("div", { class: "field" }, h("label", {}, "Machine to build"), machine), tplField, kioskField,
      h("div", { class: "grid g2" }, h("div", { class: "field" }, h("label", {}, "Memory (GB)"), mem, h("span", { class: "hint" }, "0 = the template's own")), h("div", { class: "field" }, h("label", {}, "CPUs"), cpus, h("span", { class: "hint" }, "0 = the template's own"))),
      h("div", { class: "grid g2" }, h("div", { class: "field" }, h("label", {}, "Lock after idle (minutes)"), idle, h("span", { class: "hint" }, "0 = the system's setting")), h("div", { class: "field" }, h("label", {}, "Longest session (hours)"), mx, h("span", { class: "hint" }, "0 = the system's setting"))),
      h("div", { class: "field" }, h("label", {}, "Software they should have (one per line)"), sw, h("span", { class: "hint" }, "Recorded on the role. Not installed automatically yet.")),
      h("div", { class: "field" }, h("label", {}, "Folders they may reach (name: read or write)"), fo, h("span", { class: "hint" }, "Recorded on the role. Not mounted into machines yet."))],
      actions: [{ label: "Cancel", kind: "ghost" }, { label: r ? "Save" : "Create role", kind: "admin", icon: "check", close: false, onclick: async () => {
        const apw = await askAdmin(r ? `Changing the role ${r.label} needs your admin password.` : "Creating a role needs your admin password."); if (!apw) return;
        const body = { label: label.value, kind: kind.value, machine: machine.value, template: machine.value === "template" ? tpl.value : "", sites: parseSites(sites.value), restrict: restrict.checked, allow: allow.value.split("\n"), mem_mb: Math.round(+mem.value * 1024), cpus: +cpus.value || 0, software: sw.value.split("\n"), folders: parseFolders(fo.value), idle_s: Math.round(+idle.value * 60), max_s: Math.round(+mx.value * 3600), admin_password: apw };
        try { r ? await api(`/api/roles/${r.name}`, body, "PATCH") : await api("/api/roles", { ...body, name: name.value }); m.close("ok"); toast("Saved.", "ok"); load(); } catch (e) { toast(e.message, "error"); } } }] });
    setTimeout(() => (r ? label : name).focus(), 30);
  }
  async function del(r) {
    if (!(await confirmDialog({ title: `Remove ${r.label}?`, message: "People still in this role must be moved first. Nothing else is touched.", confirm: "Remove", danger: true }))) return;
    const apw = await askAdmin(`Removing the role ${r.label} needs your admin password.`); if (!apw) return;
    try { await api(`/api/roles/${r.name}/delete`, { admin_password: apw }); toast("Role removed.", "ok"); load(); } catch (e) { toast(e.message, "error"); }
  }
  async function load() {
    try { data = await api("/api/roles"); } catch { return; }
    clear(list).append(...data.roles.map(card));
  }
  load();
  return { el, update() {}, destroy() {} };
}
