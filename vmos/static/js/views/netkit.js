// Shared pieces for the firewall screens: the admin-password step, plain-language names, form controls.
import { h, icon, toast, modal } from "../dom.js";
import { api } from "../api.js";

/* ---------- admin password: asked on the first change; the person may keep it for ten minutes ---------- */
const HOLD_MS = 10 * 60 * 1000;
let held = null, timer = null;
const watchers = new Set();
export const editingUnlocked = () => !!held && Date.now() < held.until;
export const heldUntil = () => (editingUnlocked() ? held.until : 0);
export function lockEditing() { held = null; clearTimeout(timer); watchers.forEach((f) => f()); }
export function onEditLock(f) { watchers.add(f); return () => watchers.delete(f); }
function hold(pw) { held = { pw, until: Date.now() + HOLD_MS }; clearTimeout(timer); timer = setTimeout(lockEditing, HOLD_MS); watchers.forEach((f) => f()); }

function askPw(why) {
  return new Promise((res) => {
    let val = null;
    const inp = h("input", { class: "input", type: "password", autocomplete: "off", "aria-label": "Admin password", onkeydown: (e) => { if (e.key === "Enter") { e.preventDefault(); ok(); } } });
    const keep = h("input", { type: "checkbox", "aria-label": "Keep editing unlocked for 10 minutes" });
    const ok = () => { if (inp.value) { val = inp.value; m.close("ok"); } };
    const m = modal({ title: "Admin password", kind: "admin", body: [h("p", { class: "muted", style: { marginBottom: "14px" } }, why), inp,
      h("label", { class: "check", style: { marginTop: "14px" } }, keep, h("span", {}, "Keep firewall editing unlocked for 10 minutes")),
      h("p", { class: "hint", style: { marginTop: "10px" } }, "This is the second password you chose, not the one that unlocks your vault. Every change is still checked and written to the activity log.")],
      actions: [{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Approve", kind: "admin", icon: "key", close: false, onclick: ok }] });
    m.done.then(() => { const pw = val; inp.value = ""; if (pw && keep.checked) hold(pw); res(pw); });
    setTimeout(() => inp.focus(), 50);
  });
}

/** Runs one firewall change. Resolves to the result (true when there is none), or false if it was cancelled or refused (the reason is shown). */
export async function change(why, fn) {
  const pw = editingUnlocked() ? held.pw : await askPw(why);
  if (pw == null) return false;
  try { const r = await fn(pw); return r === undefined ? true : r; } catch (e) {
    if (/admin password/i.test(e.message)) lockEditing();
    toast(e.message, "error"); return false;
  }
}
export const send = (url, pw, body = {}, method) => api(url, { ...body, admin_password: pw }, method);

/* ---------- names ---------- */
export const FIXED = { wan: "Internet", lan: "Local network", host: "VMOS server" };
/** The VPN is a zone for the rules ("VPN users"), and so is each tunnel to another site. */
export const vpnZones = (pol) => (pol.vpn ? [["vpn", "VPN users"], ...(pol.vpn.sites || []).map((s) => [s.id, s.name])] : []);
export const zoneLabel = (pol, id) => FIXED[id] || (pol.zones.find((z) => z.id === id) || {}).name || (vpnZones(pol).find(([v]) => v === id) || [])[1] || id;
export const bridgeZones = (pol) => pol.zones;

/** Everything the screens need to turn ids into words: built from /api/fw. */
export function context(d) {
  const machines = {}, byIp = {};
  for (const z of d.overview.zones) for (const m of z.machines) { machines[m.vid] = { ...m, zone: z.id }; byIp[m.ip] = machines[m.vid]; }
  return { d, pol: d.policy, machines, byIp, roles: d.roles, people: d.people || [] };
}
export const svcLabel = (pol, id) => (!id || id === "any" || id === "all" ? "all traffic" : (pol.services.find((s) => s.id === id) || {}).name || id);
export function addrLabel(cx, id) {
  if (!id || id === "any") return "any address";
  if (id.startsWith("role:")) return `people in the role ${id.slice(5)}`;
  if (id.startsWith("machine-ip:")) return (cx.byIp[id.slice(11)] || {}).name || id.slice(11);
  if (id.startsWith("machine:")) return (cx.machines[id.slice(8)] || {}).name || "a machine";
  if (id.startsWith("zone:")) return `everything in ${zoneLabel(cx.pol, id.slice(5))}`;
  if (id.startsWith("vpn:")) return `${id.slice(4)}'s VPN devices`;
  return (cx.pol.addresses.find((a) => a.id === id) || {}).name || id;
}
export function sentence(cx, r) {
  const verb = { allow: "Allow", deny: "Block", discard: "Silently drop" }[r.action] || r.action;
  const sc = r.schedule && cx.pol.schedules.find((s) => s.id === r.schedule), sch = r.schedule ? ` · only on the schedule “${sc ? sc.name : "?"}”` : "";
  return `${verb} ${svcLabel(cx.pol, r.service)} from ${zoneLabel(cx.pol, r.src_zone)}${r.src === "any" ? "" : ` (${addrLabel(cx, r.src)})`} to ${zoneLabel(cx.pol, r.dst_zone)}${r.dst === "any" ? "" : ` (${addrLabel(cx, r.dst)})`}${sch}`;
}
export const entryText = (e) => (e.proto === "ip" ? "any protocol" : e.proto === "icmp" ? `ping${e.icmp && e.icmp !== "any" && e.icmp !== "echo-request" ? ` (${e.icmp})` : ""}` : `${e.proto.toUpperCase()} ${e.ports}`);
export const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
export function scheduleText(s) {
  return s.windows.map((w) => { const d = w.days; const run = d.length === 7 ? "Every day" : d.join() === "0,1,2,3,4" ? "Weekdays" : d.join() === "5,6" ? "Weekends" : d.map((i) => DAYS[i]).join(", "); return `${run} ${w.start}–${w.end}`; }).join(" · ");
}
export function addrText(a, pol) {
  if (a.type === "group") return a.members.map((m) => (pol.addresses.find((x) => x.id === m) || {}).name || m).join(", ") || "empty";
  return a.value;
}
export function svcText(s, pol) {
  if (s.type === "group") return s.members.map((m) => svcLabel(pol, m)).join(", ") || "empty";
  return s.entries.map(entryText).join(", ");
}

/* ---------- little IPv4 helpers, to suggest a free network ---------- */
const ip2n = (s) => s.split(".").reduce((a, o) => a * 256 + (+o), 0);
const span = (c) => { const [ip, p] = c.split("/"); const size = 2 ** (32 - +p), base = Math.floor(ip2n(ip) / size) * size; return [base, base + size - 1]; };
export function suggestSubnet(zones) {
  const used = zones.map((z) => span(z.subnet));
  for (let i = 78; i < 250; i++) { const [a, b] = span(`10.${i}.0.0/24`); if (!used.some((u) => u[0] <= b && a <= u[1])) return `10.${i}.0.0/24`; }
  return "10.200.0.0/24";
}
export function shortName(name) {
  let s = name.toLowerCase().replace(/[^a-z0-9]/g, ""); if (!/^[a-z]/.test(s)) s = "z" + s; return s.slice(0, 10) || "zone";
}

/* ---------- controls ---------- */
export function toggle(on, onchange, label) {
  const b = h("button", { class: "sw", type: "button", role: "switch", "aria-checked": String(!!on), "aria-label": label, onclick: async () => {
    const want = b.getAttribute("aria-checked") !== "true"; b.disabled = true;
    const ok = await onchange(want); b.disabled = false; if (ok !== false) b.setAttribute("aria-checked", String(want)); } });
  return b;
}
export function check(label, on, hint) {
  const i = h("input", { type: "checkbox" }); i.checked = !!on;
  return { i, el: h("label", { class: "check" }, i, h("span", {}, label, hint ? h("span", { class: "hint", style: { display: "block" } }, hint) : null)) };
}
export function seg(options, value, onpick) {
  let cur = value; const wrap = h("div", { class: "seg", role: "group" });
  const paint = () => [...wrap.children].forEach((b, i) => b.setAttribute("aria-pressed", String(options[i][0] === cur)));
  options.forEach(([v, l]) => wrap.append(h("button", { type: "button", onclick: () => { cur = v; paint(); onpick && onpick(v); } }, l)));
  paint(); return { el: wrap, get value() { return cur; }, set value(v) { cur = v; paint(); } };
}
export function sel(items, value, attrs = {}) {
  const s = h("select", { class: "input", ...attrs });
  for (const it of items) {
    if (it.group) { if (it.items.length) s.append(h("optgroup", { label: it.group }, it.items.map(([v, l]) => h("option", { value: v }, l)))); }
    else s.append(h("option", { value: it[0] }, it[1]));
  }
  if (value != null) s.value = value;
  return s;
}
export function zoneItems(pol, { source = false } = {}) {
  const own = [...pol.zones.map((z) => [z.id, z.name]), ...vpnZones(pol)];
  return [...own, ["wan", "Internet"], ["lan", "Local network"], ...(source ? [] : [["host", "VMOS server"]])];
}
/** Address choices: any, saved addresses, a role's people, one machine, a whole zone. */
export function addressItems(cx, { any = true, only = null } = {}) {
  const pol = cx.pol, out = [];
  if (any) out.push(["any", "Any address"]);
  out.push({ group: "Saved addresses", items: pol.addresses.map((a) => [a.id, a.name]) });
  out.push({ group: "People in a role", items: cx.roles.map((r) => [`role:${r}`, `Role: ${r}`]) });
  out.push({ group: "One machine", items: Object.values(cx.machines).map((m) => [`machine:${m.vid}`, `${m.name} (${m.ip})`]) });
  out.push({ group: "A whole zone", items: [...pol.zones.map((z) => [z.id, z.name]), ...vpnZones(pol)].map(([id, name]) => [`zone:${id}`, `Everything in ${name}`]) });
  out.push({ group: "A person's VPN devices", items: (cx.people || []).map((n) => [`vpn:${n}`, `${n}'s VPN devices`]) });
  return only ? out.filter((g) => (g.group ? only.includes(g.group) : only.includes("any"))) : out;
}
export function serviceItems(pol, { any = true } = {}) {
  return [...(any ? [["any", "Any service"]] : []), ...pol.services.map((s) => [s.id, s.name])];
}
export const field = (label, control, hint) => h("div", { class: "field" }, h("label", {}, label), control, hint ? h("span", { class: "hint" }, hint) : null);
export const input = (attrs, v) => h("input", { class: "input", ...attrs, value: v ?? "" });
export const ACTION_TEXT = { allow: "Allow", deny: "Block", discard: "Drop silently" };
export const ACTION_CHIP = { allow: "ok", deny: "bad", discard: "warn" };
export const actionChip = (a) => h("span", { class: `chip ${ACTION_CHIP[a] || ""}` }, ACTION_TEXT[a] || a);
export function note(kind, ...kids) { return h("div", { class: `note ${kind}` }, icon(kind === "bad" ? "alert" : kind === "ok" ? "check" : "info", 18), h("div", {}, ...kids)); }
