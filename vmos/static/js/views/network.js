// Share & network: the firewall. Zones (separate networks), access rules, publishing, objects, a connection tester and a way back.
import { h, icon, toast, clear, modal, confirmDialog, ago, editing } from "../dom.js";
import { api } from "../api.js";
import { setTabHowto } from "../guide.js";
import { clockText } from "../adminwin.js";
import { change, send, context, zoneLabel, field, input, check, sel, zoneItems, suggestSubnet, shortName, note, onEditLock, lockEditing, heldUntil, editingUnlocked, FIXED } from "./netkit.js";
import * as rules from "./netrules.js";
import * as objects from "./netobjects.js";
import * as publish from "./netnat.js";
import * as services from "./netservices.js";
import * as filter from "./netfilter.js";
import * as threat from "./netthreat.js";
import * as vpn from "./netvpn.js";
import * as files from "./sharefiles.js";
import * as wiz from "./netwiz.js";
import * as setups from "./netsetups.js";
import * as outside from "./netoutside.js";
import * as seclusion from "./netseclusion.js";
import { tourNudge } from "../tour.js";

const TABS = [["start", "Start here"], ["setups", "My set-ups"], ["outside", "Outside computers"], ["seclusion", "Seclusion"], ["overview", "Overview"], ["zones", "Zones"], ["rules", "Access rules"], ["publish", "Publish"], ["objects", "Objects"], ["names", "Addresses & names"], ["limits", "Speed limits"], ["filter", "Web filtering"], ["threat", "Threat blocking"], ["vpn", "VPN"], ["test", "Test"], ["connections", "Connections"], ["history", "History"], ["files", "Files & windows"]];
let lastTab = "start";
/** Makes the next visit to Share & network open on this tab (the Security page links to Seclusion). */
export function openTab(id) { lastTab = id; }

export function mount() {
  const app = { d: null, cx: null, tab: lastTab, filter: null, pending: null, go: (t) => show(t), stale: () => { app.d = null; app.cx = null; } };
  const banner = h("div", { class: "stack", style: { gap: "10px", marginBottom: "16px" } }), body = h("div"), lockChip = h("div");
  const strip = h("div", { class: "ntabs", role: "tablist", "aria-label": "Firewall sections" }, TABS.map(([id, label]) => h("button", { role: "tab", id: `ntab-${id}`, "aria-selected": String(id === app.tab), onclick: () => show(id) }, label)));
  let view = null, tick = null, soft = null, dead = false;

  async function load() { app.d = await api("/api/fw"); app.cx = context(app.d); paintBanner(); }
  function paintBanner() {
    const ov = app.d.overview; clear(banner);
    if (!ov.live) banner.append(note("warn", h("b", {}, "Rules are saved but not enforced. "), "Machine networking is switched off on this server (VMOS_NET=none), so nothing is blocked or allowed yet. Everything below still works as a preview, and the Test tab shows what would happen."));
    else if (ov.last && ov.last.ok === false) banner.append(note("bad", h("b", {}, "The last change could not be applied. "), `${ov.last.error || "Unknown reason"}. The firewall is still running the previous settings.`, " ", h("button", { class: "btn sm", onclick: reapply }, "Try again")));
  }
  async function reapply() { if (await change("Apply the firewall settings again.", async (pw) => { const r = await send("/api/fw/apply", pw); if (!r.ok) throw new Error(r.error || "It could not be applied."); toast("Applied.", "ok"); })) app.reload(); }
  async function paint() {
    setTabHowto("net", app.tab, TABS);                                    // the how-to link follows the tab
    view && view.destroy && view.destroy(); view = null; clear(body);
    if (app.tab === "files") { view = files.mount(); body.append(view.el); return; }
    if (app.tab === "start" || app.tab === "setups" || app.tab === "outside" || app.tab === "seclusion") { view = ({ start: wiz.mountStart, setups: setups.mount, outside: outside.mount, seclusion: seclusion.mount })[app.tab](app); body.append(view.el); return; }       // these load what they need themselves
    if (!app.d) { try { await load(); } catch (e) { body.append(note("bad", e.message)); return; } }
    if (dead) return;
    view = TABVIEW[app.tab](app); body.append(view.el);
  }
  async function show(tab) {
    app.tab = lastTab = tab;
    [...strip.children].forEach((b) => b.setAttribute("aria-selected", String(b.id === `ntab-${tab}`)));
    await paint();
  }
  app.reload = async () => { try { await load(); } catch (e) { toast(e.message, "error"); return; } await paint(); };

  const paintLock = () => {
    clear(lockChip);
    if (!editingUnlocked()) return;
    const left = Math.max(0, Math.round((heldUntil() - Date.now()) / 1000));
    lockChip.append(h("span", { class: "chip admin" }, icon("key", 14), `Admin window open · ${clockText(left)}`, h("button", { class: "linkbtn", onclick: async () => { if (await lockEditing()) toast("Back to normal: the admin password is asked for again.", "ok", 3500); } }, "Back to normal")));
  };
  const off = onEditLock(paintLock); tick = setInterval(paintLock, 1000); paintLock();
  soft = setInterval(() => { if (app.tab === "overview" && !document.querySelector("dialog[open]") && !document.hidden && !editing(body)) app.reload(); }, 8000);        // never under a field being typed in

  const TABVIEW = {
    overview: (a) => overview(a), zones: (a) => zonesTab(a), rules: (a) => rules.mountRules(a), publish: (a) => publish.mount(a), objects: (a) => objects.mount(a),
    names: (a) => services.mountNames(a), limits: (a) => services.mountLimits(a), filter: (a) => filter.mount(a), threat: (a) => threat.mount(a), vpn: (a) => vpn.mount(a),
    test: (a) => rules.mountTest(a), connections: (a) => connections(a), history: (a) => history(a),
  };
  const el = h("div", {}, h("div", { class: "page-head" }, h("div", { style: { flex: 1 } }, h("h1", {}, "Share & network"),
      h("p", {}, "Not sure where to begin? Start here: say what you are trying to do and Yado One asks the questions, shows what it will change, and checks that it works. Under the hood, machines live in zones (separate networks), rules decide who may talk to whom, and anything you haven't allowed is blocked. Changes need your admin password and can be undone from History.")), lockChip),
    tourNudge("network"), banner, strip, body);
  paint();
  return { el, update() {}, destroy() { dead = true; clearInterval(tick); clearInterval(soft); off(); view && view.destroy && view.destroy(); } };
}

/* ---------------------------------------------------------------------------------------------------------------- overview */
function reach(cx, z) {
  const all = [...cx.pol.rules, ...cx.d.generated].filter((r) => r.enabled && r.src_zone === z.id && r.action === "allow");
  const by = {};
  for (const r of all) { const w = (by[r.dst_zone] ||= { full: false }); if (r.src === "any" && r.dst === "any" && r.service === "all" && !r.schedule) w.full = true; }
  return Object.entries(by).map(([id, w]) => h("span", { class: `chip ${w.full ? "ok" : ""}` }, icon("arrow", 13), zoneLabel(cx.pol, id), w.full ? "" : " (some)"));
}
function overview(app) {
  const { cx, d } = app, ov = d.overview, pol = cx.pol;
  const zoneCard = (z) => h("div", { class: "card zone" }, h("div", { class: "row", style: { flexWrap: "nowrap", alignItems: "flex-start" } }, icon("net", 22, "faint"), h("div", { style: { flex: 1, minWidth: 0 } }, h("h3", {}, z.name), h("div", { class: "hint mono" }, `${z.subnet} · server ${z.gateway}`)),
      h("button", { class: "btn sm ghost", onclick: () => { app.filter = { src: z.id, dst: "" }; app.go("rules"); } }, "See rules")),
    h("div", { class: "chips", style: { margin: "12px 0" } }, h("span", { class: `chip ${z.intra === "allow" ? "ok" : "warn"}` }, z.intra === "allow" ? "Machines can talk to each other" : "Machines are kept apart"), ...reach(cx, z), z.dhcp ? null : h("span", { class: "chip" }, "No automatic addresses")),
    z.machines.length ? h("div", { class: "mlist" }, z.machines.map((m) => h("div", { class: "mrow" }, h("span", { class: `dot ${m.awake ? "lit" : ""}`, title: m.awake ? "Awake" : "Asleep" }), h("span", { class: "mn" }, m.name, m.role ? h("span", { class: "hint" }, ` · ${m.role}`) : null), h("code", {}, m.ip), m.pin ? h("span", { class: "chip", title: "Moved here by hand, whatever its role says" }, "pinned") : null,
      h("button", { class: "btn sm ghost", onclick: () => moveMachine(app, m) }, "Move")))) : h("p", { class: "hint" }, "No machines here yet. A machine joins the zone its person's role names, or this one by default."));
  const outer = (id, ic, text) => h("div", { class: "outer" }, icon(ic, 20, "faint"), h("div", {}, h("b", {}, FIXED[id]), h("div", { class: "hint" }, text)));
  const dns = input({ "aria-label": "DNS servers", placeholder: "9.9.9.9, 149.112.112.112" }, pol.dns.join(", "));
  const tile = (n, t, sub) => h("div", { class: "card tile" }, h("div", {}, h("div", { class: "big" }, n), h("div", { class: "hint" }, t), sub ? h("div", { class: "hint faint" }, sub) : null));
  const el = h("div", { class: "stack", style: { gap: "18px" } },
    h("div", { class: "outers" }, outer("wan", "globe", "The wider Internet"), outer("lan", "wifi", "Your home or office network"), outer("host", "cpu", "This computer, which runs Yado One")),
    h("div", { class: "grid zones" }, ov.zones.map(zoneCard)),
    h("div", { class: "grid g3" }, tile(ov.rules, "rules you made", `${d.generated.filter((r) => r.origin.startsWith("role:")).length} more come from roles`), tile(ov.nat, "port forwards and address sharing"),
      tile(ov.last && ov.last.at ? ago(ov.last.at) : "never", "last applied", ov.last && ov.last.ok === false ? "it failed" : ov.live ? "all good" : "not enforced")),
    h("div", { class: "card" }, h("h3", {}, "Name servers machines use"), h("p", { class: "hint", style: { margin: "6px 0 12px" } }, "Machines ask the Yado One server to look up website names, and it asks these servers. Separate them with commas."),
      h("div", { class: "row" }, h("div", { style: { flex: 1, minWidth: "220px" } }, dns), h("button", { class: "btn admin", onclick: async () => {
        const servers = dns.value.split(/[\s,]+/).filter(Boolean);
        if (await change("Change the name servers machines use.", (pw) => send("/api/fw/dns", pw, { servers }))) { toast("Saved.", "ok"); app.reload(); } } }, icon("key", 16), "Save"))));
  return { el };
}

async function moveMachine(app, m) {
  const pol = app.cx.pol, s = sel(pol.zones.map((z) => [z.id, z.name]), m.zone || (app.cx.machines[m.vid] || {}).zone);
  const dlg = modal({ title: `Move ${m.name}`, kind: "admin", body: [h("p", { class: "muted", style: { marginBottom: "12px" } }, "Normally a machine joins the zone its person's role names. This pins it to a zone of your choice instead. It must be asleep, because its network connection moves with it."), field("Zone", s)],
    actions: [{ label: "Cancel", kind: "ghost" }, { label: "Move", kind: "admin", icon: "key", close: false, onclick: async () => { if (await change(`Move ${m.name} to another zone.`, (pw) => send(`/api/fw/machines/${m.vid}/zone`, pw, { zone: s.value }))) { dlg.close("ok"); toast(`${m.name} moved.`, "ok"); app.reload(); } } }] });
}

/* ---------------------------------------------------------------------------------------------------------------- zones */
function zonesTab(app) {
  const { cx } = app, pol = cx.pol;
  const row = (z) => h("tr", {}, h("td", {}, h("b", {}, z.name), h("div", { class: "hint mono" }, z.id)), h("td", { class: "mono" }, z.subnet), h("td", {}, z.intra === "allow" ? "talk to each other" : "kept apart"), h("td", {}, z.dhcp ? "automatic" : "none"),
    h("td", {}, String(cx.d.overview.zones.find((x) => x.id === z.id).machines.length)), h("td", { class: "end" }, h("button", { class: "btn sm", onclick: () => zoneEditor(app, z) }, "Edit"), " ", h("button", { class: "btn sm danger", onclick: () => delZone(app, z) }, "Remove")));
  const el = h("div", { class: "stack" }, h("div", { class: "row" }, h("p", { class: "hint", style: { flex: 1, minWidth: "260px" } }, "A zone is a separate network, like a VLAN. Each one has its own address range, and the Yado One server is the gateway inside it. Which zone a person's machine joins is set on their role."),
      h("button", { class: "btn primary", onclick: () => zoneEditor(app, null) }, icon("plus", 18), "New zone")),
    h("div", { class: "card", style: { padding: 0, overflowX: "auto" } }, h("table", { class: "tbl" }, h("thead", {}, h("tr", {}, ["Zone", "Network", "Machines", "Addresses", "In it", ""].map((t) => h("th", {}, t)))), h("tbody", {}, pol.zones.map(row)))));
  return { el };
}
async function delZone(app, z) {
  if (!(await confirmDialog({ title: `Remove the zone ${z.name}?`, message: "Its machines must be moved out first, and no rule or port forward may still use it. Nothing else is touched.", confirm: "Remove", danger: true }))) return;
  if (await change(`Remove the zone ${z.name}.`, (pw) => send(`/api/fw/zones/${z.id}/delete`, pw))) { toast("Zone removed.", "ok"); app.reload(); }
}
export function zoneEditor(app, z) {
  const pol = app.cx.pol, make = !z;
  const name = input({ "aria-label": "Zone name", maxlength: 40, placeholder: "for example Finance" }, z && z.name), sid = input({ "aria-label": "Short name", maxlength: 10 }, z && z.id);
  const subnet = input({ "aria-label": "Network", placeholder: "10.78.0.0/24" }, z ? z.subnet : suggestSubnet(pol.zones)), noteIn = input({ "aria-label": "Note", maxlength: 200 }, z && z.note);
  let touched = !!z; sid.oninput = () => (touched = true); name.oninput = () => { if (!touched) sid.value = shortName(name.value); };
  const intra = check("Machines in this zone may talk to each other", z ? z.intra === "allow" : true, "Turn this off for strict separation, then allow single doors with rules.");
  const net = check("Give this zone Internet access", true, "Adds one rule and address sharing for it. You can change both later.");
  const dhcp = check("Give machines their addresses automatically (DHCP)", z ? z.dhcp : true), dns = check("Let machines use the server for name lookups (DNS)", z ? z.host.dns : true), ping = check("Let machines ping the server", z ? z.host.ping : true);
  const lock = check("Stop machines from using addresses that aren't theirs", z ? z.lock : true, "Blocks spoofed network and hardware addresses. Leave on unless a machine needs to act as a router.");
  const dlg = modal({ title: make ? "New zone" : `Edit ${z.name}`, kind: "admin", wide: true, body: [
    h("div", { class: "grid g2" }, field("Name", name), make ? field("Short name", sid, "Letters and digits. It can't be changed later.") : null),
    field("Network", subnet, make ? "A private range, /20 to /28. Yado One uses the first address as its own." : "Changing the network gives machines new addresses the next time they start."), field("Note (optional)", noteIn),
    h("div", { class: "stack", style: { gap: "10px", marginBottom: "6px" } }, intra.el, make ? net.el : null, dhcp.el, dns.el, ping.el, lock.el)],
    actions: [{ label: "Cancel", kind: "ghost" }, { label: make ? "Create zone" : "Save", kind: "admin", icon: "key", close: false, onclick: async () => {
      const body = { name: name.value.trim(), subnet: subnet.value.trim(), note: noteIn.value, intra: intra.i.checked ? "allow" : "deny", dhcp: dhcp.i.checked, lock: lock.i.checked, host: { dhcp: dhcp.i.checked, dns: dns.i.checked, ping: ping.i.checked } };
      const ok = await change(make ? "Create a new zone." : `Change the zone ${z.name}.`, (pw) => make ? send("/api/fw/zones", pw, { ...body, id: sid.value.trim().toLowerCase(), internet: net.i.checked }) : send(`/api/fw/zones/${z.id}`, pw, body, "PATCH"));
      if (ok) { dlg.close("ok"); toast(make ? "Zone created." : "Saved.", "ok"); app.reload(); } } }] });
  setTimeout(() => name.focus(), 30);
}

/* ---------------------------------------------------------------------------------------------------------------- connections */
function connections(app) {
  const body = h("tbody"), q = input({ type: "search", placeholder: "Filter by machine, address or port", "aria-label": "Filter" }), msg = h("p", { class: "hint", style: { padding: "16px" } });
  let rows = [], stop = false, t = null;
  const paint = () => {
    const f = q.value.trim().toLowerCase(), list = rows.filter((c) => !f || JSON.stringify(c).toLowerCase().includes(f));
    clear(body).append(list.map((c) => h("tr", {}, h("td", {}, c.src_name || "", h("div", { class: "hint mono" }, c.src)), h("td", {}, c.dst_name || "", h("div", { class: "hint mono" }, c.dst)), h("td", {}, c.proto.toUpperCase()), h("td", { class: "mono" }, c.dport || ""), h("td", {}, c.state ? h("span", { class: "chip" }, c.state.toLowerCase()) : ""))));
    msg.textContent = list.length ? "" : app.d.overview.live ? "No connections from machines right now." : "The live list needs machine networking to be switched on.";
  };
  const poll = async () => { if (stop) return; try { rows = (await api("/api/fw/connections")).connections; paint(); } catch { /* next time */ } t = setTimeout(poll, 3000); };
  q.oninput = paint; poll();
  return { el: h("div", { class: "stack" }, h("div", { class: "row" }, h("p", { class: "hint", style: { flex: 1, minWidth: "240px" } }, "What machines are talking to right now, straight from the kernel's connection table. It refreshes every few seconds."), h("div", { style: { width: "280px" } }, q)),
    h("div", { class: "card", style: { padding: 0, overflowX: "auto" } }, h("table", { class: "tbl" }, h("thead", {}, h("tr", {}, ["From", "To", "Kind", "Port", "State"].map((x) => h("th", {}, x)))), body), msg)), destroy() { stop = true; clearTimeout(t); } };
}

/* ---------------------------------------------------------------------------------------------------------------- history */
const WHAT = { "zone.create": "Added a zone", "zone.edit": "Changed a zone", "zone.delete": "Removed a zone", "rule.create": "Added a rule", "rule.edit": "Changed a rule", "rule.delete": "Removed a rule", "rule.move": "Reordered rules",
  "address.create": "Added an address", "address.edit": "Changed an address", "address.delete": "Removed an address", "service.create": "Added a service", "service.edit": "Changed a service", "service.delete": "Removed a service",
  "schedule.create": "Added a schedule", "schedule.edit": "Changed a schedule", "schedule.delete": "Removed a schedule", "nat.create": "Added a port forward or address sharing", "nat.edit": "Changed a port forward or address sharing", "nat.delete": "Removed a port forward or address sharing",
  dns: "Changed the name servers", rollback: "Went back to an earlier version", initial: "Starting settings" };
function history(app) {
  const list = h("div", { class: "rlist" });
  const goBack = async (x) => {
    if (!(await confirmDialog({ title: "Go back to this version?", message: "The firewall returns to how it was right after this change. Everything done since then is undone, but stays in this list, so you can come forward again.", confirm: "Go back" }))) return;
    if (await change("Go back to an earlier version of the firewall.", (pw) => send("/api/fw/rollback", pw, { n: x.n }))) { toast("Done.", "ok"); app.reload(); }
  };
  const item = (x, i) => h("div", { class: "rrow" }, icon("clock", 18, "faint"), h("div", {}, h("div", { class: "rn" }, WHAT[x.action] || x.action),
    h("div", { class: "hint" }, `${new Date(x.at * 1000).toLocaleString()} · ${x.zones} zone${x.zones === 1 ? "" : "s"} · ${x.rules} rule${x.rules === 1 ? "" : "s"}`)),
    i === 0 ? h("span", { class: "chip ok" }, "Current") : h("button", { class: "btn sm", onclick: () => goBack(x) }, "Go back to this"));
  api("/api/fw/history").then(({ history }) => {
    clear(list).append(history.length ? history.map(item) : h("p", { class: "hint" }, "Nothing has been changed yet. Every change you make is kept here."));
  }).catch((e) => clear(list).append(note("bad", e.message)));
  return { el: h("div", { class: "stack" }, h("p", { class: "hint" }, "Every change is kept, the last 30 of them. Going back is itself a change, so nothing is ever lost."), list) };
}
