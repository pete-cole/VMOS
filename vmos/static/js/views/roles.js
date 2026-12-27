import { h, icon, toast, modal, clear, askAdmin, confirmDialog } from "../dom.js";
import { api } from "../api.js";
import { field, sel, seg, check, zoneItems, addressItems, serviceItems, context, vpnZones } from "./netkit.js";

const KINDS = { user: ["Person", "Uses their own machine."], admin: ["Administrator", "Signs in to this console. Sensitive actions still ask for the admin password."], auditor: ["Auditor", "Reads the audit log. Cannot open any machine."] };
const fmtMem = (mb) => `${(mb / 1024).toFixed(mb % 1024 ? 1 : 0)} GB`;
const minutes = (s) => (s ? `${Math.round(s / 60)} min` : null);
const hours = (s) => (s ? (s >= 86400 ? `${(s / 86400).toFixed(s % 86400 ? 1 : 0)} days` : `${(s / 3600).toFixed(s % 3600 ? 1 : 0)} h`) : null);
const parseFolders = (txt) => txt.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => { const i = l.lastIndexOf(":"); const name = i > 0 ? l.slice(0, i).trim() : l; const a = i > 0 ? l.slice(i + 1).trim().toLowerCase() : "read"; return { name, access: /^(w|rw|write|read and write)$/.test(a) ? "write" : "read" }; });
export const parseSites = (txt) => txt.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => { const i = l.indexOf("|"); return i > 0 ? { name: l.slice(0, i).trim(), url: l.slice(i + 1).trim() } : { name: "", url: l }; });
export const showSites = (list) => list.map((x) => `${x.name} | ${x.url}`).join("\n");
const INTERNET_TEXT = { inherit: "the zone's own setting", all: "everything", web: "web only", none: "none" }, PEERS_TEXT = { inherit: "the zone's own setting", role: "own role only", all: "anyone in the zone", none: "nobody" };
const VPN_TEXT = { own: "their own machine", zone: "every machine in the zone" };
const netText = (n) => (n && n.zone ? `zone ${n.zone} · Internet: ${INTERNET_TEXT[n.internet || "inherit"]} · other machines: ${PEERS_TEXT[n.peers || "inherit"]}${n.local && n.local.length ? ` · ${n.local.length} extra grant${n.local.length === 1 ? "" : "s"}` : ""}${n.vpn && (n.vpn.mode !== "none" || n.vpn.internet !== "none") ? ` · by VPN: ${[VPN_TEXT[n.vpn.mode], n.vpn.internet === "all" ? "the Internet" : n.vpn.internet === "web" ? "the web" : ""].filter(Boolean).join(" and ")}` : ""}` : "the default zone and its settings");
const showFolders = (list) => list.map((f) => `${f.name}: ${f.access}`).join("\n");

/** The role's network profile. It becomes ordinary firewall rules (Firewall, Access rules, From roles). */
function networkSection(cx, r) {
  const pol = cx.pol, n = (r && r.net) || {}, on = check("Set this role's network access", !!n.zone, "Off: the role's machines follow their zone's settings and nothing else.");
  const zone = sel(pol.zones.map((z) => [z.id, z.name]), n.zone || (pol.zones[0] && pol.zones[0].id), { "aria-label": "Zone" });
  const internet = seg([["inherit", "Follow the zone"], ["all", "Everything"], ["web", "Web only"], ["none", "None"]], n.internet || "inherit");
  const peers = seg([["inherit", "Follow the zone"], ["role", "Own role only"], ["all", "Anyone in the zone"], ["none", "Nobody"]], n.peers || "inherit");
  const vp = n.vpn || {};
  const vmode = seg([["none", "No remote access"], ["own", "Their own machine"], ["zone", "Every machine in the zone"]], vp.mode || "none");
  const vsvc = sel(serviceItems(pol), vp.service || "all", { "aria-label": "What they may use over the VPN" });
  const vnet = seg([["none", "None"], ["web", "Web only"], ["all", "Everything"]], vp.internet || "none");
  const grants = h("div", { class: "stack", style: { gap: "8px" } }), rows = [];
  const addrs = addressItems(cx, { any: false }).filter((g) => g.group === "Saved addresses");
  const add = (g = {}) => {
    const a = sel(addrs, g.dst || "private", { "aria-label": "Address" }), v = sel(serviceItems(pol), g.service || "all", { "aria-label": "Service" }), z = sel([["lan", "Local network"], ...pol.zones.map((x) => [x.id, x.name]), ...vpnZones(pol).filter(([id]) => id !== "vpn")], g.zone || "lan", { "aria-label": "In" });
    const row = h("div", { class: "grid g3", style: { gap: "8px", alignItems: "center" } }, a, v, h("div", { class: "row", style: { flexWrap: "nowrap", gap: "6px" } }, z, h("button", { class: "icon-btn sm", type: "button", "aria-label": "Remove this grant", onclick: () => { rows.splice(rows.indexOf(o), 1); row.remove(); } }, icon("x", 16))));
    const o = { a, v, z }; rows.push(o); grants.append(row);
  };
  (n.local || []).forEach(add);
  const inner = h("div", { class: "stack", style: { gap: "4px" } }, field("Zone its machines live in", zone), field("Internet", internet.el, "Web only allows ordinary web browsing (ports 80 and 443) and blocks the rest."),
    field("Talking to other machines in the zone", peers.el, "“Own role only” lets people in this role reach each other and nobody else."),
    h("div", { class: "field" }, h("label", {}, "Remote access (VPN)"), vmode.el, h("span", { class: "hint" }, "When the administrator gives a person in this role a VPN device (Firewall, VPN), this decides what the device may reach. “Their own machine” is the machine assigned to that person.")),
    field("Which service over the VPN", vsvc, "For example only remote desktop. “Any service” opens every port of the machines above."),
    field("Internet through the VPN", vnet.el, "Only used when the VPN sends everything through this server (VPN settings). “Web only” allows ports 80 and 443."),
    h("div", { class: "field" }, h("label", {}, "Also allow reaching (address, service, where)"), grants, h("div", {}, h("button", { class: "btn sm", type: "button", style: { marginTop: "8px" }, onclick: () => add() }, icon("plus", 14), "Add")),
      h("span", { class: "hint" }, "For example the company intranet or a file server on your own network. Make addresses on Firewall, Objects.")));
  const paint = () => (inner.style.display = on.i.checked ? "" : "none"); on.i.addEventListener("change", paint); paint();
  return { el: h("div", { class: "card flat", style: { marginBottom: "14px", padding: "16px" } }, h("div", { class: "row", style: { marginBottom: "8px" } }, icon("net", 18, "faint"), h("b", {}, "Network")), on.el, h("div", { style: { marginTop: "12px" } }, inner)),
    value: () => (on.i.checked ? { zone: zone.value, internet: internet.value, peers: peers.value, local: rows.map((o) => ({ dst: o.a.value, service: o.v.value, zone: o.z.value })), vpn: { mode: vmode.value, service: vsvc.value, internet: vnet.value } } : {}) };
}

/** Mounted on the Developers page (the standalone Roles screen moved there): a section, not a full page, so its own heading is lighter than a page-head. */
export function mount() {
  const list = h("div", { class: "grid gauto" });
  let data = { roles: [], templates: [], kiosk: null };
  const el = h("div", { id: "dv-roles" }, h("div", { class: "dv-head" }, h("h3", { style: { margin: 0, flex: 1 } }, "Roles"),
    h("button", { class: "btn primary", onclick: () => edit(null) }, icon("plus", 18), "New role")),
    h("p", { class: "lead", style: { marginTop: "6px" } }, "A role is a reusable blueprint, not a person. It sets what someone gets the moment you add them: their account type (person, administrator or auditor), which machine is built for them and how big it is, and how long before they are locked out. This screen only defines the roles; a role never holds a key to anyone's machine."),
    h("div", { class: "dv-note", style: { marginTop: "12px" } }, icon("info", 16), h("div", {},
      h("b", {}, "What is applied today. "), "the kind of person, the machine built for them (template, memory, CPUs), and their idle lock and longest session. Recorded for later: the software list and the folder access. Installing software and mounting shared folders into machines is the next phase, so those two are listed on the role and shown to people but not enforced yet.")),
    list,
    h("div", { class: "dv-note", style: { marginTop: "14px" } }, icon("user", 16), h("div", {},
      h("b", {}, "Users. "), "Yado One users are created in Local accounts: you enter the person, pick their role (the roles above), set their password, and their machine is built from that role's template when they first sign in.",
      h("div", { style: { marginTop: "10px" } }, h("button", { class: "btn sm", onclick: () => { try { sessionStorage.setItem("vmos.dir.section", "people"); } catch { /* private window */ } location.hash = "#/directory"; } }, icon("user", 15), "Local accounts")))));

  function card(r) {
    const tpl = r.machine === "kiosk" ? `Browser only${r.mem ? ` · ${fmtMem(r.mem)}` : ""} · ${r.sites.length} site${r.sites.length === 1 ? "" : "s"} to choose from${r.restrict ? ` · nothing else can be opened${r.allow?.length ? `, except ${r.allow.length} more address${r.allow.length === 1 ? "" : "es"}` : ""}` : ""}` : r.template ? `${r.template_label || "template"}${r.mem ? ` · ${fmtMem(r.mem)}` : ""}${r.cpus ? ` · ${r.cpus} CPU${r.cpus > 1 ? "s" : ""}` : ""}` : (r.kind === "user" ? "none: people are added without a machine" : "none");
    const line = (k, v) => h("div", { class: "hint", style: { marginTop: "4px" } }, h("b", {}, `${k}: `), v);
    return h("div", { class: "card" }, h("div", { class: "row", style: { flexWrap: "nowrap" } }, icon(r.kind === "admin" ? "key" : r.kind === "auditor" ? "eye" : "user", 22), h("h3", { style: { flex: 1 } }, r.label), h("span", { class: `chip ${r.kind === "admin" ? "admin" : ""}` }, KINDS[r.kind][0])),
      h("div", { class: "hint" }, `${r.name}${r.builtin ? " · built in" : ""} · ${r.people} ${r.people === 1 ? "person" : "people"}`),
      line("Machine", tpl), line("Locks after", minutes(r.idle_s) ? `${minutes(r.idle_s)} idle` : "the system's setting"), line("Longest session", hours(r.max_s) || "the system's setting"),
      line("Network", netText(r.net)),
      line("Software (not installed yet)", r.software.length ? r.software.join(", ") : "none listed"),
      line("Folders (not mounted yet)", r.folders.length ? r.folders.map((f) => `${f.name} (${f.access === "write" ? "read and write" : "read"})`).join(", ") : "none listed"),
      h("div", { class: "row", style: { marginTop: "14px", justifyContent: "flex-end" } }, h("button", { class: "btn sm", onclick: () => edit(r) }, "Edit"), r.builtin ? null : h("button", { class: "btn sm danger", onclick: () => del(r) }, "Remove")));
  }

  async function edit(r) {
    const fwd = await api("/api/fw").catch(() => null), cxf = fwd ? context(fwd) : null;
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
    const netBox = cxf ? networkSection(cxf, r) : null;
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
      h("div", { class: "field" }, h("label", {}, "Folders they may reach (name: read or write)"), fo, h("span", { class: "hint" }, "Recorded on the role. Not mounted into machines yet.")), netBox ? netBox.el : null],
      actions: [{ label: "Cancel", kind: "ghost" }, { label: r ? "Save" : "Create role", kind: "admin", icon: "check", close: false, onclick: async () => {
        const apw = await askAdmin(r ? `Changing the role ${r.label} needs your admin password.` : "Creating a role needs your admin password."); if (!apw) return;
        const body = { label: label.value, kind: kind.value, machine: machine.value, template: machine.value === "template" ? tpl.value : "", sites: parseSites(sites.value), restrict: restrict.checked, allow: allow.value.split("\n"), ...(netBox ? { net: netBox.value() } : {}), mem_mb: Math.round(+mem.value * 1024), cpus: +cpus.value || 0, software: sw.value.split("\n"), folders: parseFolders(fo.value), idle_s: Math.round(+idle.value * 60), max_s: Math.round(+mx.value * 3600), admin_password: apw };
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
