// Objects: named addresses, services and schedules that rules point at. Change one and every rule that uses it follows.
import { h, icon, toast, confirmDialog, modal } from "../dom.js";
import { change, send, field, input, seg, sel, addrText, svcText, scheduleText, DAYS } from "./netkit.js";

const ATYPES = [["host", "One address"], ["range", "A range"], ["network", "A network"], ["fqdn", "A web name"], ["group", "A group"]];
const ATEXT = Object.fromEntries(ATYPES);
const HOLD = { host: "192.168.1.20", range: "192.168.1.20-192.168.1.40", network: "192.168.1.0/24", fqdn: "intranet.example.com" };

const shown = { services: false };
export function mount(app) {
  const { cx } = app, pol = cx.pol;
  const builtinRow = (n) => h("tr", {}, h("td", { colspan: 4 }, h("button", { class: "btn sm ghost", onclick: () => { shown.services = !shown.services; app.go("objects"); } }, shown.services ? `Hide the ${n} built-in services` : `Show the ${n} built-in services (web, mail, file sharing, remote desktop and more)`)));
  const section = (title, intro, onAdd, addLabel, head, rows) => h("div", { class: "card", style: { padding: 0 } }, h("div", { class: "row", style: { padding: "18px 20px 6px" } }, h("div", { style: { flex: 1, minWidth: "240px" } }, h("h3", {}, title), h("p", { class: "hint", style: { marginTop: "4px" } }, intro)), h("button", { class: "btn primary", onclick: onAdd }, icon("plus", 16), addLabel)),
    h("div", { style: { overflowX: "auto" } }, h("table", { class: "tbl" }, h("thead", {}, h("tr", {}, head.map((t) => h("th", {}, t)))), h("tbody", {}, rows))));
  const actions = (o, kind, edit) => h("td", { class: "end" }, o.system ? h("span", { class: "chip" }, "built in") : [h("button", { class: "btn sm", onclick: () => edit(o) }, "Edit"), " ", h("button", { class: "btn sm danger", onclick: () => del(app, kind, o) }, "Remove")]);
  const el = h("div", { class: "stack", style: { gap: "20px" } },
    section("Addresses", "Name a machine, a range, a network or a web address once, then use it in any rule. Groups collect several.", () => addressEditor(app, null), "New address", ["Name", "Kind", "Value", ""],
      pol.addresses.filter((a) => !/^pn\d/.test(a.id)).map((a) => h("tr", {}, h("td", {}, h("b", {}, a.name), a.note ? h("div", { class: "hint" }, a.note) : null), h("td", {}, ATEXT[a.type]), h("td", { class: "mono wrap" }, addrText(a, pol)), actions(a, "address", (o) => addressEditor(app, o))))),
    section("Services", "A service is a kind of traffic: web, file sharing, remote desktop, or ports of your own.", () => serviceEditor(app, null), "New service", ["Name", "Kind", "Ports and protocols", ""],
      [...pol.services.filter((s) => !s.system), ...pol.services.filter((s) => s.system)].filter((s) => !s.system || shown.services).map((s) => h("tr", {}, h("td", {}, h("b", {}, s.name), s.note ? h("div", { class: "hint" }, s.note) : null), h("td", {}, s.type === "group" ? "Group" : "Single"), h("td", { class: "mono wrap" }, svcText(s, pol)), actions(s, "service", (o) => serviceEditor(app, o)))).concat([builtinRow(pol.services.filter((s) => s.system).length)])),
    section("Schedules", "Limit a rule to certain days and hours, such as office time. Outside them the rule does nothing.", () => scheduleEditor(app, null), "New schedule", ["Name", "When", ""],
      pol.schedules.length ? pol.schedules.map((s) => h("tr", {}, h("td", {}, h("b", {}, s.name)), h("td", {}, scheduleText(s)), actions(s, "schedule", (o) => scheduleEditor(app, o)))) : [h("tr", {}, h("td", { colspan: 3, class: "hint" }, "No schedules yet."))]));
  return { el };
}
async function del(app, kind, o) {
  if (!(await confirmDialog({ title: `Remove “${o.name}”?`, message: "If a rule still uses it, Yado One tells you which one and leaves it in place.", confirm: "Remove", danger: true }))) return;
  if (await change(`Remove “${o.name}”.`, (pw) => send(`/api/fw/objects/${kind}/${o.id}/delete`, pw))) { toast("Removed.", "ok"); app.reload(); }
}
function editor(app, kind, o, title, fields, collect) {
  const dlg = modal2({ title: o ? `Edit ${o.name}` : title, body: fields, onSave: async () => {
    let body; try { body = collect(); } catch (e) { toast(e.message, "error"); return; }
    const ok = await change(o ? `Change “${o.name}”.` : `Add ${title.toLowerCase().replace("new ", "a ")}.`, (pw) => o ? send(`/api/fw/objects/${kind}/${o.id}`, pw, body, "PATCH") : send(`/api/fw/objects/${kind}`, pw, body));
    if (ok) { dlg.close("ok"); toast("Saved.", "ok"); app.reload(); } }, label: o ? "Save" : "Create" });
}
function modal2({ title, body, onSave, label }) {
  return modal({ title, kind: "admin", wide: true, body, actions: [{ label: "Cancel", kind: "ghost" }, { label, kind: "admin", icon: "key", close: false, onclick: onSave }] });
}
const checklist = (items, chosen) => {
  const boxes = items.map(([v, l]) => { const i = h("input", { type: "checkbox", value: v }); i.checked = chosen.includes(v); return [i, h("label", { class: "check" }, i, h("span", {}, l))]; });
  return { el: h("div", { class: "pick" }, boxes.map((b) => b[1])), get value() { return boxes.filter((b) => b[0].checked).map((b) => b[0].value); } };
};

function addressEditor(app, a) {
  const { cx } = app, pol = cx.pol;
  const name = input({ "aria-label": "Name", maxlength: 40, placeholder: "for example File server" }, a && a.name), noteI = input({ "aria-label": "Note", maxlength: 200 }, a && a.note);
  const type = seg(ATYPES, a ? a.type : "host", () => paint()), val = input({ "aria-label": "Value" }, a && a.type !== "group" ? a.value : "");
  const others = [...pol.addresses.filter((x) => x.id !== (a && a.id) && !/^pn\d/.test(x.id)).map((x) => [x.id, x.name]), ...cx.roles.map((r) => [`role:${r}`, `People in the role ${r}`])];
  const members = checklist(others, a ? a.members : []), valF = field("Value", val), memF = field("Members", members.el, "Pick the addresses this group stands for.");
  const hints = { host: "One IPv4 address.", range: "First and last address, separated by a dash.", network: "An address and size, such as 192.168.1.0/24.", fqdn: "A name like intranet.example.com. Yado One looks it up again every few minutes." };
  function paint() { const g = type.value === "group"; valF.style.display = g ? "none" : ""; memF.style.display = g ? "" : "none"; if (!g) { val.placeholder = HOLD[type.value]; valF.querySelector(".hint").textContent = hints[type.value]; } }
  valF.append(h("span", { class: "hint" }, ""));
  editor(app, "address", a, "New address", [field("Name", name), field("Kind", type.el), valF, memF, field("Note (optional)", noteI)], () => ({ name: name.value.trim(), type: type.value, value: val.value.trim(), members: members.value, note: noteI.value }));
  paint();
}

function serviceEditor(app, s) {
  const { pol } = app.cx;
  const name = input({ "aria-label": "Name", maxlength: 40, placeholder: "for example Payroll system" }, s && s.name), noteI = input({ "aria-label": "Note", maxlength: 200 }, s && s.note);
  const type = seg([["single", "Ports and protocols"], ["group", "A group of services"]], s ? s.type : "single", () => paint());
  const list = h("div", { class: "stack", style: { gap: "8px" } }), entries = [];
  const addEntry = (e = { proto: "tcp", ports: "" }) => {
    const p = sel([["tcp", "TCP"], ["udp", "UDP"], ["icmp", "Ping"], ["ip", "Any protocol"]], e.proto, { "aria-label": "Protocol" }), ports = input({ "aria-label": "Ports", placeholder: "443 or 8000-8100 or 80,443" }, e.ports), kind = sel([["echo-request", "Ping request"], ["any", "Any ICMP message"]], e.icmp || "echo-request", { "aria-label": "ICMP type" });
    const row = h("div", { class: "row", style: { flexWrap: "nowrap", gap: "8px" } }, h("div", { style: { width: "150px", flex: "none" } }, p), h("div", { style: { flex: 1 } }, ports, kind), h("button", { class: "icon-btn sm", type: "button", "aria-label": "Remove this line", onclick: () => { entries.splice(entries.indexOf(ent), 1); row.remove(); } }, icon("x", 16)));
    const ent = { p, ports, kind, row }; entries.push(ent); list.append(row);
    const paintE = () => { ports.style.display = ["tcp", "udp"].includes(p.value) ? "" : "none"; kind.style.display = p.value === "icmp" ? "" : "none"; }; p.onchange = paintE; paintE();
  };
  (s && s.type === "single" ? s.entries : [{ proto: "tcp", ports: "" }]).forEach(addEntry);
  const members = checklist(pol.services.filter((x) => x.id !== (s && s.id) && x.type === "single").map((x) => [x.id, x.name]), s ? s.members : []);
  const single = h("div", {}, list, h("button", { class: "btn sm", type: "button", style: { marginTop: "10px" }, onclick: () => addEntry() }, icon("plus", 14), "Add another")), grp = field("Members", members.el, "A group allows any of the services you tick.");
  function paint() { const g = type.value === "group"; single.style.display = g ? "none" : ""; grp.style.display = g ? "" : "none"; }
  editor(app, "service", s, "New service", [field("Name", name), field("Kind", type.el), h("div", { class: "field" }, h("label", {}, "Ports and protocols"), single), grp, field("Note (optional)", noteI)], () => ({
    name: name.value.trim(), type: type.value, note: noteI.value, members: members.value,
    entries: type.value === "group" ? [] : entries.map((e) => (e.p.value === "icmp" ? { proto: "icmp", icmp: e.kind.value } : e.p.value === "ip" ? { proto: "ip" } : { proto: e.p.value, ports: e.ports.value.trim() })) }));
  paint();
}

function scheduleEditor(app, s) {
  const name = input({ "aria-label": "Name", maxlength: 40, placeholder: "for example Office hours" }, s && s.name), list = h("div", { class: "stack", style: { gap: "12px" } }), wins = [];
  const add = (w = { days: [0, 1, 2, 3, 4], start: "08:00", end: "18:00" }) => {
    const days = DAYS.map((d, i) => { const b = h("button", { type: "button", "aria-pressed": String(w.days.includes(i)), onclick: () => b.setAttribute("aria-pressed", String(b.getAttribute("aria-pressed") !== "true")) }, d); return b; });
    const a = input({ type: "time", "aria-label": "From" }, w.start), z = input({ type: "time", "aria-label": "Until" }, w.end);
    const row = h("div", { class: "card flat", style: { padding: "12px" } }, h("div", { class: "seg" }, days), h("div", { class: "row", style: { marginTop: "10px", flexWrap: "nowrap" } }, h("span", { class: "hint" }, "from"), h("div", { style: { width: "130px" } }, a), h("span", { class: "hint" }, "until"), h("div", { style: { width: "130px" } }, z), h("span", { class: "spacer" }),
      h("button", { class: "icon-btn sm", type: "button", "aria-label": "Remove this window", onclick: () => { wins.splice(wins.indexOf(o), 1); row.remove(); } }, icon("x", 16))));
    const o = { days, a, z }; wins.push(o); list.append(row);
  };
  (s ? s.windows : [undefined]).forEach((w) => add(w));
  editor(app, "schedule", s, "New schedule", [field("Name", name), h("div", { class: "field" }, h("label", {}, "When it is on"), list, h("button", { class: "btn sm", type: "button", style: { marginTop: "10px" }, onclick: () => add() }, icon("plus", 14), "Add another window"),
    h("span", { class: "hint" }, "If “until” is earlier than “from”, the window runs past midnight into the next day.")),],
    () => ({ name: name.value.trim(), windows: wins.map((w) => ({ days: w.days.map((b, i) => (b.getAttribute("aria-pressed") === "true" ? i : -1)).filter((i) => i >= 0), start: w.a.value, end: w.z.value })) }));
}
