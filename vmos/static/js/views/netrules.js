// Access rules: who may talk to whom. A zone-to-zone grid on top, the ordered rules below, and a tester.
import { h, icon, toast, clear, modal, confirmDialog } from "../dom.js";
import { api } from "../api.js";
import { change, send, field, input, check, seg, sel, zoneItems, addressItems, serviceItems, toggle, sentence, actionChip, zoneLabel, vpnZones, note, scheduleText, FIXED } from "./netkit.js";

const BLOCKED_PAIRS = (s, d) => ["wan", "lan"].includes(s) && ["wan", "lan", "host"].includes(d);

/* ---------------------------------------------------------------------------------------------------------------- the grid */
function grid(app, filter, pick) {
  const { cx } = app, pol = cx.pol, all = [...pol.rules, ...cx.d.generated].filter((r) => r.enabled);
  const own = [...pol.zones.map((z) => [z.id, z.name]), ...vpnZones(pol)];
  const rowZ = [...own, ["lan", "Local network"], ["wan", "Internet"]], colZ = [...own, ["wan", "Internet"], ["lan", "Local network"], ["host", "Yado One server"]];
  const cell = (s, d) => {
    if (BLOCKED_PAIRS(s, d)) return h("td", { class: "na", title: "This traffic doesn't pass through Yado One" });
    const rs = all.filter((r) => r.src_zone === s && r.dst_zone === d), a = rs.filter((r) => r.action === "allow").length, b = rs.length - a, z = pol.zones.find((x) => x.id === s);
    let cls = "none", text = "—", tip = "Blocked: no rule allows it.";
    if (s === d && z) { const open = z.intra === "allow"; cls = open ? "ok" : "bad"; text = open ? "✓ open" : "✕ apart"; tip = open ? "Machines here may talk to each other." : "Machines here are kept apart."; if (rs.length) text += ` · ${rs.length}`; }
    else if (s === d && s === "vpn") { const open = pol.vpn.intra === "allow"; cls = open ? "ok" : "bad"; text = open ? "✓ open" : "✕ apart"; tip = open ? "VPN devices may talk to each other." : "VPN devices are kept apart."; if (rs.length) text += ` · ${rs.length}`; }
    else if (d === "host" && s === "vpn" && (pol.vpn.ping || pol.vpn.portal)) { cls = "ok"; text = `✓ basics${rs.length ? ` · ${rs.length}` : ""}`; tip = "Ping and the Yado One sign-in page are allowed by the VPN's own settings."; }
    else if (d === "host" && z && (z.host.dhcp || z.host.dns || z.host.ping)) { cls = "ok"; text = `✓ basics${rs.length ? ` · ${rs.length}` : ""}`; tip = "Addresses, name lookup and ping are allowed by the zone's own settings."; }
    else if (a && b) { cls = "mix"; text = `✓ ${a} · ✕ ${b}`; tip = "Some traffic is allowed, some blocked."; }
    else if (a) { cls = "ok"; text = `✓ ${a}`; tip = "Allowed by at least one rule."; }
    else if (b) { cls = "bad"; text = `✕ ${b}`; tip = "Blocked by a rule."; }
    const on = filter.src === s && filter.dst === d;
    return h("td", {}, h("button", { class: cls, title: tip, "aria-pressed": String(on), "aria-label": `From ${zoneLabel(pol, s)} to ${zoneLabel(pol, d)}: ${tip}`, onclick: () => pick(on ? { src: "", dst: "" } : { src: s, dst: d }) }, text));
  };
  return h("div", { class: "card", style: { padding: "14px", overflowX: "auto" } }, h("table", { class: "mx" }, h("thead", {}, h("tr", {}, h("th", {}, h("span", { class: "hint" }, "from ↓  to →")), colZ.map(([, n]) => h("th", {}, n)))),
    h("tbody", {}, rowZ.map(([s, n]) => h("tr", {}, h("th", { class: "rowh" }, n), colZ.map(([d]) => cell(s, d)))))));
}

/* ---------------------------------------------------------------------------------------------------------------- the rules */
export function mountRules(app) {
  const { cx } = app, pol = cx.pol;
  let filter = { src: (app.filter || {}).src || "", dst: (app.filter || {}).dst || "" }; app.filter = null;
  let hits = {}, q = "", stop = false, timer = null;
  const gridBox = h("div"), listBox = h("div", { class: "stack", style: { gap: "22px" } }), search = input({ type: "search", placeholder: "Search rules", "aria-label": "Search rules" });
  const manual = () => pol.rules.filter((r) => r.origin !== "system");
  const match = (r) => (!filter.src || r.src_zone === filter.src) && (!filter.dst || r.dst_zone === filter.dst) && (!q || (r.name + " " + sentence(cx, r) + " " + r.comment).toLowerCase().includes(q));

  function row(r, { locked = false, mine = false, i = 0, n = 0 } = {}) {
    const hit = hits[r.id] || 0, who = r.origin.startsWith("role:") ? `from the role ${r.origin.slice(5)}` : r.origin.startsWith("nat:") ? "from a port forward" : "";
    return h("div", { class: `rrow ${r.enabled ? "" : "off"} ${locked ? "lock" : ""}`, "data-rule": r.id },
      locked ? h("span", { title: "Made automatically. Change the role or the port forward instead." }, icon("lock", 18, "faint")) : toggle(r.enabled, async (want) => { const ok = await change(`Turn the rule “${r.name}” ${want ? "on" : "off"}.`, (pw) => send(`/api/fw/rules/${r.id}`, pw, { enabled: want }, "PATCH")); if (ok) app.reload(); return !!ok; }, `Rule ${r.name} on or off`),
      h("div", { style: { minWidth: 0 } }, h("div", { class: "rn" }, r.name), h("div", { class: "hint" }, sentence(cx, r)), r.comment && !locked ? h("div", { class: "hint faint" }, r.comment) : null,
        h("div", { class: "chips", style: { marginTop: "8px" } }, actionChip(r.action), who ? h("span", { class: "chip" }, who) : null, r.schedule ? h("span", { class: "chip", title: scheduleText(pol.schedules.find((s) => s.id === r.schedule) || { windows: [] }) }, icon("clock", 13), (pol.schedules.find((s) => s.id === r.schedule) || {}).name || "schedule") : null,
          r.log ? h("span", { class: "chip", title: "Matches are written to the server's kernel log" }, "logged") : null, hit ? h("span", { class: "chip ice", title: "Packets that matched since the last change" }, `${hit.toLocaleString()} matched`) : null)),
      locked ? h("span") : h("div", { class: "row", style: { gap: "4px", flexWrap: "nowrap" } },
        mine ? [h("button", { class: "icon-btn sm", "aria-label": "Move up", disabled: i === 0, onclick: () => move(r, -1) }, icon("up", 16)), h("button", { class: "icon-btn sm", "aria-label": "Move down", disabled: i === n - 1, onclick: () => move(r, 1) }, icon("down", 16))] : null,
        h("button", { class: "btn sm", onclick: () => ruleEditor(app, r) }, "Edit"), h("button", { class: "icon-btn sm", "aria-label": `Remove ${r.name}`, onclick: () => del(r) }, icon("trash", 16))));
  }
  async function move(r, dir) {
    const list = manual(), i = list.findIndex((x) => x.id === r.id), other = list[i + dir]; if (!other) return;
    if (await change("Change the order of the rules.", (pw) => send(`/api/fw/rules/${r.id}/move`, pw, { to: pol.rules.indexOf(other) }))) app.reload();
  }
  async function del(r) {
    if (!(await confirmDialog({ title: `Remove “${r.name}”?`, message: r.origin === "system" ? "This is one of Yado One's own starting rules. Without it, the traffic it allowed is blocked. You can go back from History." : "The rule is removed. You can go back from History.", confirm: "Remove", danger: true }))) return;
    if (await change(`Remove the rule “${r.name}”.`, (pw) => send(`/api/fw/rules/${r.id}/delete`, pw))) { toast("Rule removed.", "ok"); app.reload(); }
  }
  function section(title, hintText, rows, empty) {
    return h("div", {}, h("div", { class: "row", style: { marginBottom: "10px", alignItems: "baseline" } }, h("h3", {}, title), h("span", { class: "hint" }, hintText)), rows.length ? h("div", { class: "rlist" }, rows) : h("p", { class: "hint" }, empty));
  }
  function paintList() {
    const mine = manual().filter(match), roles = cx.d.generated.filter((r) => r.origin.startsWith("role:") && match(r)), builtin = [...pol.rules.filter((r) => r.origin === "system"), ...cx.d.generated.filter((r) => r.origin.startsWith("nat:"))].filter(match);
    const all = manual();
    clear(listBox).append(
      section("Your rules", "Read from the top. The first rule that matches decides.", mine.map((r) => row(r, { mine: !filter.src && !filter.dst && !q, i: all.indexOf(r), n: all.length })), filter.src || filter.dst || q ? "No rule of yours matches this view." : "You haven't added any rules. Machines follow their zone's settings and the rules below."),
      section("From roles", "Made automatically from each role's network settings. Edit them on the Roles screen.", roles.map((r) => row(r, { locked: true })), "No role has network settings yet."),
      section("Built in", "Yado One's starting rules and the rules behind your port forwards.", builtin.map((r) => row(r, { locked: r.origin.startsWith("nat:") })), "None in this view."),
      h("div", { class: "rrow lock" }, icon("shield", 18, "faint"), h("div", {}, h("div", { class: "rn" }, "Everything else is blocked"), h("div", { class: "hint" }, "Traffic that no rule allows is dropped.")), h("span")));
  }
  function paintGrid() {
    clear(gridBox).append(grid(app, filter, (f) => { filter = f; paintGrid(); paintList(); }));
    const bar = h("div", { class: "row", style: { marginTop: "12px" } }, filter.src || filter.dst ? h("span", { class: "chip ice" }, `From ${filter.src ? zoneLabel(pol, filter.src) : "anywhere"} to ${filter.dst ? zoneLabel(pol, filter.dst) : "anywhere"}`, h("button", { class: "linkbtn", onclick: () => { filter = { src: "", dst: "" }; paintGrid(); paintList(); } }, "show all")) : h("span", { class: "hint" }, "Click a square to see only the rules for that pair of zones."));
    gridBox.append(bar);
  }
  const loadHits = async () => { if (stop) return; try { hits = (await api("/api/fw/stats")).hits || {}; if (!document.querySelector("dialog[open]")) paintList(); } catch { /* next time */ } timer = setTimeout(loadHits, 5000); };
  search.oninput = () => { q = search.value.trim().toLowerCase(); paintList(); };
  paintGrid(); paintList(); if (cx.d.overview.live) loadHits();
  const el = h("div", { class: "stack", style: { gap: "20px" } }, h("div", { class: "row" }, h("p", { class: "hint", style: { flex: 1, minWidth: "260px" } }, "The grid shows what each zone may reach. Click a square to focus on it, or add a rule below."),
    h("div", { style: { width: "220px" } }, search), h("button", { class: "btn primary", onclick: () => ruleEditor(app, null, filter) }, icon("plus", 18), "Add rule")), gridBox, listBox);
  return { el, destroy() { stop = true; clearTimeout(timer); } };
}

/* ---------------------------------------------------------------------------------------------------------------- the rule editor */
export function ruleEditor(app, r, preset = {}) {
  const { cx } = app, pol = cx.pol, make = !r, first = pol.zones[0] ? pol.zones[0].id : "wan";
  const name = input({ "aria-label": "Rule name", maxlength: 80, placeholder: "for example Accounts can use the file server" }, r && r.name);
  const sz = sel(zoneItems(pol, { source: true }), r ? r.src_zone : preset.src || first, { "aria-label": "From zone" }), dz = sel(zoneItems(pol), r ? r.dst_zone : preset.dst || "wan", { "aria-label": "To zone" });
  const sa = sel(addressItems(cx), r ? r.src : "any", { "aria-label": "From address" }), da = sel(addressItems(cx), r ? r.dst : "any", { "aria-label": "To address" });
  const sv = sel(serviceItems(pol), r ? r.service : "any", { "aria-label": "Service" });
  const act = seg([["allow", "Allow"], ["deny", "Block"], ["discard", "Drop silently"]], r ? r.action : "allow", () => paint());
  const sch = sel([["", "Always"], ...pol.schedules.map((s) => [s.id, `${s.name} (${scheduleText(s)})`])], r ? r.schedule : "", { "aria-label": "Schedule" });
  const log = check("Write matches to the server's kernel log", r && r.log), comment = input({ "aria-label": "Comment", maxlength: 200, placeholder: "Why this rule exists (optional)" }, r && r.comment);
  const pos = seg([["bottom", "At the end of my rules"], ["top", "At the top"]], "bottom");
  const preview = h("div", { class: "preview" }), warn = h("div");
  const body = () => ({ name: name.value.trim(), src_zone: sz.value, dst_zone: dz.value, src: sa.value, dst: da.value, service: sv.value, action: act.value, schedule: sch.value, log: log.i.checked, comment: comment.value });
  function paint() {
    const b = body(); preview.replaceChildren(icon("arrow", 16), h("span", {}, sentence(cx, { ...b, schedule: b.schedule })));
    const bad = BLOCKED_PAIRS(b.src_zone, b.dst_zone) ? "Traffic between the Internet and your local network doesn't pass through Yado One, so a rule can't control it." : b.dst_zone === "host" && ["wan", "lan"].includes(b.src_zone) ? "Who reaches the Yado One server from outside is controlled by the server's own firewall." : "";
    clear(warn).append(bad ? note("warn", bad) : null); save.disabled = !!bad;
  }
  let save;
  [sz, dz, sa, da, sv, sch].forEach((c) => c.addEventListener("change", paint)); log.i.addEventListener("change", paint);
  const dlg = modal({ title: make ? "New rule" : `Edit ${r.name}`, kind: "admin", wide: true, body: [
    field("Name", name),
    h("div", { class: "grid g2" }, field("From zone", sz), field("From address", sa)), h("div", { class: "grid g2" }, field("To zone", dz), field("To address", da)),
    field("Service", sv, "What kind of traffic. Make your own on the Objects tab."), field("What happens", act.el, "Block tells the sender it was refused. Drop silently says nothing, which slows scanners down."),
    field("When", sch, pol.schedules.length ? "" : "Always. Add schedules on the Objects tab to limit a rule to office hours."), h("div", { class: "stack", style: { gap: "10px", marginBottom: "14px" } }, log.el), field("Comment", comment),
    make ? field("Where it goes", pos.el, "Rules are read from the top. The first match wins.") : null, preview, warn],
    actions: [{ label: "Cancel", kind: "ghost" }, { label: make ? "Add rule" : "Save", kind: "admin", icon: "key", close: false, onclick: async (e) => {
      const ok = await change(make ? "Add a firewall rule." : `Change the rule “${r.name}”.`, (pw) => make ? send("/api/fw/rules", pw, { ...body(), enabled: true, position: pos.value }) : send(`/api/fw/rules/${r.id}`, pw, body(), "PATCH"));
      if (ok) { dlg.close("ok"); toast(make ? "Rule added." : "Saved.", "ok"); app.reload(); } } }] });
  save = [...dlg.el.querySelectorAll(".mf button")].pop(); paint(); setTimeout(() => name.focus(), 30);
}

/* ---------------------------------------------------------------------------------------------------------------- try a connection */
export function mountTest(app) {
  const { cx } = app, pol = cx.pol, machines = Object.values(cx.machines);
  const gateways = pol.zones.map((z) => { const m = cx.d.overview.zones.find((x) => x.id === z.id); return [m.gateway, `Yado One server (${z.name} side)`]; });
  const pick = (label, dflt, typed) => {
    const s = sel([{ group: "Machines", items: machines.map((m) => [`machine:${m.vid}`, `${m.name} (${m.ip})`]) }, { group: "The server", items: gateways }, ["other", typed]], dflt, { "aria-label": label });
    const t = input({ placeholder: "an IP address, such as 192.168.1.20", "aria-label": `${label} address`, inputmode: "decimal" }), box = h("div", { style: { marginTop: "8px", display: "none" } }, t);
    s.onchange = () => (box.style.display = s.value === "other" ? "" : "none");
    return { el: h("div", {}, s, box), get value() { return s.value === "other" ? t.value.trim() : s.value; }, s, t, box };
  };
  const from = pick("From", machines[0] ? `machine:${machines[0].vid}` : "other", "An address I'll type"), to = pick("To", "other", "An address I'll type");
  to.t.value = "93.184.216.34"; to.box.style.display = "";
  const proto = seg([["tcp", "TCP"], ["udp", "UDP"], ["icmp", "Ping"]], "tcp", () => (portF.style.display = proto.value === "icmp" ? "none" : ""));
  const common = [];
  for (const s of pol.services) if (s.type === "single") for (const e of s.entries) if (["tcp", "udp"].includes(e.proto)) for (const part of e.ports.split(",")) { const p1 = part.split("-")[0]; common.push([`${e.proto}:${p1}`, `${s.name} · ${e.proto.toUpperCase()} ${p1}`]); }
  const svc = sel([["", "Pick a common service…"], ...common], "", { "aria-label": "Common service" });
  const port = input({ type: "number", min: 1, max: 65535, "aria-label": "Port" }, 443); const portF = field("Port", h("div", { class: "row", style: { flexWrap: "nowrap" } }, port, svc));
  svc.onchange = () => { if (svc.value) { const [p, n] = svc.value.split(":"); proto.value = p; port.value = n; } };
  const out = h("div", { style: { marginTop: "18px" } });
  const run = h("button", { class: "btn primary", onclick: async () => {
    run.disabled = true;
    try { const r = await api("/api/fw/test", { src: from.value, dst: to.value, proto: proto.value, port: proto.value === "icmp" ? null : +port.value }); clear(out).append(result(app, r)); } catch (e) { clear(out).append(note("bad", e.message)); } run.disabled = false; } }, icon("play", 16), "Try it");
  const el = h("div", { class: "stack" }, h("p", { class: "hint" }, "Ask the firewall what would happen to a new connection, without sending anything. It uses your current rules, schedules and port forwards."),
    h("div", { class: "card" }, h("div", { class: "grid g2", style: { alignItems: "start" } }, field("From", from.el), field("To", to.el)), field("Kind of traffic", proto.el), portF, h("div", { class: "row" }, run), out));
  return { el };
}
function result(app, r) {
  const ok = r.allowed, pol = app.cx.pol;
  return h("div", { class: `card verdict ${ok ? "ok" : "bad"}` }, h("div", { class: "row", style: { flexWrap: "nowrap" } }, icon(ok ? "check" : "x", 26), h("div", {}, h("h3", {}, ok ? "Allowed" : r.verdict === "deny" ? "Blocked (the sender is told)" : "Blocked"), h("div", { class: "hint" }, `From ${r.src_zone_name} to ${r.dst_zone_name}`))),
    h("p", { style: { margin: "12px 0 0" } }, r.text), r.nat ? h("p", { class: "hint", style: { marginTop: "8px" } }, r.nat) : null,
    r.rule ? h("div", { class: "chips", style: { marginTop: "12px" } }, h("span", { class: "chip" }, `Rule: ${r.rule.name}`), r.rule.origin !== "manual" ? h("span", { class: "chip" }, r.rule.origin === "system" ? "built in" : r.rule.origin.replace(/^role:/, "role ").replace(/^nat:.*/, "port forward")) : null) : null,
    !ok && !r.rule && r.path === "forward" ? h("p", { class: "hint", style: { marginTop: "10px" } }, "No rule allows this, so it's blocked. Add one on the Access rules tab.") : null);
}
