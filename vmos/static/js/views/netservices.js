// Network services: the address every machine is handed, names for equipment, name servers for company domains, and speed limits.
import { h, icon, toast, confirmDialog, modal } from "../dom.js";
import { change, send, field, input, sel, check, note, zoneLabel } from "./netkit.js";

export const section = (title, intro, onAdd, addLabel, head, rows) => h("div", { class: "card", style: { padding: 0 } },
  h("div", { class: "row", style: { padding: "18px 20px 6px" } }, h("div", { style: { flex: 1, minWidth: "240px" } }, h("h3", {}, title), h("p", { class: "hint", style: { marginTop: "4px" } }, intro)),
    onAdd ? h("button", { class: "btn primary", onclick: onAdd }, icon("plus", 16), addLabel) : null),
  h("div", { style: { overflowX: "auto" } }, h("table", { class: "tbl" }, h("thead", {}, h("tr", {}, head.map((t) => h("th", {}, t)))), h("tbody", {}, rows))));
export const empty = (cols, text) => [h("tr", {}, h("td", { colspan: cols, class: "hint" }, text))];

export function speedText(k) { return !k ? "no limit" : k < 1000 ? `${k} kbit/s` : `${+(k / 1000).toFixed(3)} Mbit/s`; }
export function whoText(cx, who) {
  if (who === "any") return "Everyone";
  const [kind, v] = [who.split(":")[0], who.slice(who.indexOf(":") + 1)];
  if (kind === "role") return `People in the role ${v}`;
  if (kind === "zone") return `Everything in ${zoneLabel(cx.pol, v)}`;
  const m = cx.machines[v]; return m ? `The machine ${m.name}` : "A machine that no longer exists";
}
const limitText = (l) => (l ? `${l.name}: ${l.down ? "↓ " + speedText(l.down) : "↓ no limit"} · ${l.up ? "↑ " + speedText(l.up) : "↑ no limit"}` : "No limit");

function dialog(app, kind, o, title, fields, collect, label) {
  const dlg = modal({ title, kind: "admin", wide: true, body: fields, actions: [{ label: "Cancel", kind: "ghost" }, { label: label || (o ? "Save" : "Add"), kind: "admin", icon: "key", close: false, onclick: async () => {
    let body; try { body = collect(); } catch (e) { toast(e.message, "error"); return; }
    const ok = await change(o ? `Change “${o.name || o.domain || o.id}”.` : `Add ${title.toLowerCase().replace(/^new /, "a ")}.`, (pw) => o ? send(`/api/fw/items/${kind}/${o.id}`, pw, body, "PATCH") : send(`/api/fw/items/${kind}`, pw, body));
    if (ok) { dlg.close("ok"); toast("Saved.", "ok"); app.reload(); } } }] });
  return dlg;
}
async function remove(app, kind, o, what) {
  if (!(await confirmDialog({ title: `Remove ${what}?`, message: "Machines stop using it as soon as this is applied. You can undo it from History.", confirm: "Remove", danger: true }))) return;
  if (await change(`Remove ${what}.`, (pw) => send(`/api/fw/items/${kind}/${o.id}/delete`, pw))) { toast("Removed.", "ok"); app.reload(); }
}
const rowActions = (app, kind, o, what, edit) => h("td", { class: "end" }, h("button", { class: "btn sm", onclick: () => edit(o) }, "Edit"), " ", h("button", { class: "btn sm danger", onclick: () => remove(app, kind, o, what) }, "Remove"));

/* ---------------------------------------------------------------------------------------------------------------- addresses and names */
export function mountNames(app) {
  const { cx } = app, pol = cx.pol, zones = app.d.overview.zones;
  const machines = zones.flatMap((z) => z.machines.map((m) => ({ ...m, zone: z.id })));
  const addrRow = (m) => h("tr", {}, h("td", {}, h("b", {}, m.name), m.role ? h("div", { class: "hint" }, `role ${m.role}`) : null), h("td", {}, zoneLabel(pol, m.zone)),
    h("td", {}, h("code", {}, m.ip), " ", m.fixed ? h("span", { class: "chip", title: "You chose this address" }, "chosen") : h("span", { class: "chip faint", title: "Yado One picked the next free address" }, "automatic")),
    h("td", {}, m.awake ? h("span", { class: "chip ok" }, "awake") : h("span", { class: "chip" }, "asleep")), h("td", { class: "hint" }, limitText(m.limit).replace(/^No limit$/, "—")),
    h("td", { class: "end" }, h("button", { class: "btn sm", onclick: () => addressEditor(app, m) }, "Change address")));
  const nameRow = (n) => h("tr", {}, h("td", {}, h("b", {}, n.name), n.note ? h("div", { class: "hint" }, n.note) : null), h("td", { class: "mono" }, n.ip), rowActions(app, "name", n, `the name ${n.name}`, (o) => nameEditor(app, o)));
  const fwdRow = (f) => h("tr", {}, h("td", {}, h("b", {}, f.domain), f.note ? h("div", { class: "hint" }, f.note) : null), h("td", { class: "mono" }, f.server), rowActions(app, "forwarder", f, `the name server for ${f.domain}`, (o) => forwarderEditor(app, o)));
  const el = h("div", { class: "stack", style: { gap: "20px" } },
    note("info", h("b", {}, "How addresses work. "), "Yado One hands every machine one fixed address in its zone (a DHCP reservation), so rules about a machine never go stale. Machines can't use any other address. You can choose the address below, which is handy for a server others point at."),
    section("Machine addresses", "Every machine, the zone it lives in and the address it is given when it starts. A machine must be asleep to change its address.", null, "", ["Machine", "Zone", "Address", "Now", "Speed limit", ""],
      machines.length ? machines.map(addrRow) : empty(6, "No machines yet.")),
    section("Names for equipment", "Give a name to a printer, server or any address, and every machine can use it. For example “files” for 192.168.1.20.", () => nameEditor(app, null), "New name", ["Name", "Address", ""],
      pol.names_local.length ? pol.names_local.map(nameRow) : empty(3, "No names yet.")),
    section("Name servers for company domains", "Ask a particular name server about one domain, such as your office's own directory server for corp.example.com. Everything else goes to the usual name servers.", () => forwarderEditor(app, null), "New domain", ["Domain", "Ask this server", ""],
      pol.names_forward.length ? pol.names_forward.map(fwdRow) : empty(3, "No domains yet.")),
    h("p", { class: "hint" }, "Machine names are not shared between zones on purpose: a machine can look up only the names you list here. The usual name servers machines use are on the Overview tab."));
  return { el };
}

function addressEditor(app, m) {
  const z = app.d.overview.zones.find((x) => x.id === m.zone), ip = input({ "aria-label": "Address", placeholder: z.gateway.replace(/\.\d+$/, ".50"), inputmode: "decimal", autocomplete: "off" }, m.ip);
  const body = [h("p", { class: "muted", style: { marginBottom: "12px" } }, `${m.name} lives in ${z.name} (${z.subnet}). The server itself is ${z.gateway}.`), field("Address", ip, m.awake ? "This machine is awake. Freeze or shut it down first: it is given its address when it starts." : "Any free address in this zone. The last four addresses are kept for web filtering."),
    h("div", { style: { marginTop: "8px" } }, h("button", { class: "btn sm ghost", type: "button", onclick: () => { ip.value = ""; toast("Save with the box empty to go back to an automatic address.", "ok", 3500); } }, "Use an automatic address instead"))];
  const dlg = modal({ title: `Address for ${m.name}`, kind: "admin", body, actions: [{ label: "Cancel", kind: "ghost" }, { label: "Save", kind: "admin", icon: "key", close: false, onclick: async () => {
    if (await change(`Set the address of ${m.name}.`, (pw) => send(`/api/fw/machines/${m.vid}/address`, pw, { ip: ip.value.trim() }))) { dlg.close("ok"); toast("Saved.", "ok"); app.reload(); } } }] });
  setTimeout(() => ip.focus(), 30);
}
function nameEditor(app, n) {
  const name = input({ "aria-label": "Name", maxlength: 253, placeholder: "files or intranet.example.com", autocapitalize: "none", spellcheck: "false" }, n && n.name), ip = input({ "aria-label": "Address", placeholder: "192.168.1.20", inputmode: "decimal" }, n && n.ip), noteI = input({ "aria-label": "Note", maxlength: 200 }, n && n.note);
  dialog(app, "name", n, "New name", [field("Name", name, "Letters, digits and dashes. One word, or a full web name."), field("Address it stands for", ip, "One IPv4 address."), field("Note (optional)", noteI)], () => ({ name: name.value.trim(), ip: ip.value.trim(), note: noteI.value }));
}
function forwarderEditor(app, f) {
  const dom = input({ "aria-label": "Domain", maxlength: 253, placeholder: "corp.example.com", autocapitalize: "none", spellcheck: "false" }, f && f.domain), srv = input({ "aria-label": "Name server", placeholder: "192.168.1.2", inputmode: "decimal" }, f && f.server), noteI = input({ "aria-label": "Note", maxlength: 200 }, f && f.note);
  dialog(app, "forwarder", f, "New domain", [field("Domain", dom, "Includes everything under it, such as app.corp.example.com."), field("Name server to ask", srv, "The server's IPv4 address. It must be reachable from this computer."), field("Note (optional)", noteI)], () => ({ domain: dom.value.trim(), server: srv.value.trim(), note: noteI.value }));
}

/* ---------------------------------------------------------------------------------------------------------------- speed limits */
export function mountLimits(app) {
  const { cx } = app, pol = cx.pol;
  const used = (c) => pol.bw_assign.filter((a) => a.class === c.id).length;
  const classRow = (c) => h("tr", {}, h("td", {}, h("b", {}, c.name)), h("td", {}, c.down ? speedText(c.down) : h("span", { class: "hint" }, "no limit")), h("td", {}, c.up ? speedText(c.up) : h("span", { class: "hint" }, "no limit")), h("td", { class: "hint" }, used(c) ? `${used(c)} assigned` : "not used yet"),
    rowActions(app, "bwclass", c, `the limit ${c.name}`, (o) => classEditor(app, o)));
  const assignRow = (a) => { const c = pol.bw_classes.find((x) => x.id === a.class);
    return h("tr", {}, h("td", {}, h("b", {}, whoText(cx, a.who))), h("td", {}, c ? c.name : "?", h("div", { class: "hint" }, c ? limitText(c).replace(/^[^:]*: /, "") : "")), rowActions(app, "bwassign", a, `the limit given to ${whoText(cx, a.who)}`, (o) => assignEditor(app, o))); };
  const machines = app.d.overview.zones.flatMap((z) => z.machines.map((m) => ({ ...m, zone: z.id })));
  const nowRow = (m) => h("tr", {}, h("td", {}, h("b", {}, m.name)), h("td", {}, m.limit ? [m.limit.name, h("div", { class: "hint" }, `given to: ${whoText(cx, m.limit.from)}`)] : h("span", { class: "hint" }, "No limit")),
    h("td", {}, m.limit && m.limit.down ? speedText(m.limit.down) : "—"), h("td", {}, m.limit && m.limit.up ? speedText(m.limit.up) : "—"));
  const el = h("div", { class: "stack", style: { gap: "20px" } },
    note("info", h("b", {}, "How limits work. "), "Download is what a machine receives, upload is what it sends. A limit applies to everything the machine does through Yado One: the Internet, your local network and other machines. Downloads are paced smoothly. Uploads over the limit are dropped, so the speed settles around the limit after a few seconds."),
    section("Speed limits", "Make a limit once, then give it to people, zones or single machines.", () => classEditor(app, null), "New limit", ["Name", "Download", "Upload", "Used", ""], pol.bw_classes.length ? pol.bw_classes.map(classRow) : empty(5, "No limits yet. Machines run at full speed.")),
    section("Who gets which limit", "A machine's own limit beats its role's, which beats its zone's, which beats the one for everyone.", pol.bw_classes.length ? () => assignEditor(app, null) : null, "Give a limit", ["Who", "Limit", ""], pol.bw_assign.length ? pol.bw_assign.map(assignRow) : empty(3, pol.bw_classes.length ? "Nobody has a limit yet." : "Make a limit first.")),
    section("What applies now", "The limit each machine ends up with.", null, "", ["Machine", "Limit", "Download", "Upload"], machines.length ? machines.map(nowRow) : empty(4, "No machines yet.")),
    h("p", { class: "hint" }, "Limits take effect when a machine starts (its network port is created then) and are updated while it runs. They are rough shaping, not a guarantee: a machine can be slower than its limit when the server or the Internet is busy."));
  return { el };
}

const MBIT = (k) => (k ? String(+(k / 1000).toFixed(3)) : "");
function speedField(label, k) {
  const none = check("No limit", !k), v = input({ "aria-label": label, type: "number", min: "0.001", step: "any", inputmode: "decimal", placeholder: "for example 20" }, MBIT(k));
  const paint = () => { v.disabled = none.i.checked; if (none.i.checked) v.value = ""; }; none.i.onchange = paint; paint();
  return { el: field(label, h("div", { class: "row", style: { flexWrap: "nowrap", gap: "12px", alignItems: "center" } }, h("div", { style: { width: "150px" } }, v), h("span", { class: "hint" }, "Mbit/s"), none.el)),
    get kbit() { if (none.i.checked) return 0; const n = parseFloat(v.value); if (!(n > 0)) throw new Error(`Enter a speed for “${label.toLowerCase()}” or tick “No limit”.`); return Math.round(n * 1000); } };
}
function classEditor(app, c) {
  const name = input({ "aria-label": "Name", maxlength: 40, placeholder: "for example Office desks" }, c && c.name), down = speedField("Download", c ? c.down : 20000), up = speedField("Upload", c ? c.up : 5000);
  dialog(app, "bwclass", c, "New limit", [field("Name", name), down.el, up.el, h("p", { class: "hint" }, "1 Mbit/s is about 125 kilobytes per second. A fast home connection is around 100 Mbit/s.")], () => {
    const d = down.kbit, u = up.kbit; if (!d && !u) throw new Error("Limit at least one direction."); return { name: name.value.trim(), down: d, up: u }; });
}
export const whoItems = (cx) => [["any", "Everyone"], { group: "A role", items: cx.roles.map((r) => [`role:${r}`, `People in the role ${r}`]) }, { group: "A zone", items: cx.pol.zones.map((z) => [`zone:${z.id}`, `Everything in ${z.name}`]) },
  { group: "One machine", items: Object.values(cx.machines).map((m) => [`machine:${m.vid}`, `${m.name} (${m.ip})`]) }];
function assignEditor(app, a) {
  const { cx } = app, pol = cx.pol;
  const who = sel(whoItems(cx), a ? a.who : "any", { "aria-label": "Who" });
  const cls = sel(pol.bw_classes.map((c) => [c.id, `${c.name} (${limitText(c).replace(/^[^:]*: /, "")})`]), a ? a.class : pol.bw_classes[0].id, { "aria-label": "Limit" });
  const taken = new Set(pol.bw_assign.filter((x) => !a || x.id !== a.id).map((x) => x.who));
  const warn = h("p", { class: "hint", style: { color: "var(--warn, #b45309)" } }); const chk = () => { warn.textContent = taken.has(who.value) ? "This one already has a limit. Edit that one instead." : ""; }; who.onchange = chk; chk();
  dialog(app, "bwassign", a, "New assignment", [field("Who", who), warn, field("Limit", cls)], () => ({ who: who.value, class: cls.value }), a ? "Save" : "Give limit");
}
