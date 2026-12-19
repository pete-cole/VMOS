// The pop-up on Home when Yado One has found weaknesses that matter: which machines, how bad, and a button that opens the patches that are already worked out, ready for the administrator's approval.
// Only what attackers are using, or what is rated critical or high, is shown here; the number on the menu covers the rest. Nothing is installed from this box: the next screen shows exactly what would be installed and asks for the admin password.
import { h, icon, modal } from "./dom.js";
import { S } from "./store.js";
import { go, here } from "./nav.js";

const KEY = "vmos.valert", DAY = 86400, SHOW = 5;
const read = () => { try { return JSON.parse(localStorage.getItem(KEY)) || {}; } catch { return {}; } };
const write = (o) => { try { localStorage.setItem(KEY, JSON.stringify(o)); } catch { /* private browsing: it simply asks again next time */ } };
let showing = false;

/** Whether to speak up: something newer than what this browser was last told about, or a day since it was told (the weaknesses are still open). Each browser and phone keeps its own memory of this. */
export function wanted(alert, st = read(), now = Date.now() / 1000) {
  if (!alert || !alert.machines || !alert.machines.length) return false;
  return alert.newest > (st.seen || 0) || now >= (st.until || 0);
}
const told = (alert) => write({ seen: alert.newest || 0, until: Date.now() / 1000 + DAY });

const n = (c, one, many) => `${c} ${c === 1 ? one : many || one + "s"}`;
export const summaryText = (r) => [r.exploited ? `${r.exploited} being exploited` : "", r.critical ? `${r.critical} critical` : "", r.high ? `${r.high} high` : ""].filter(Boolean);

export function maybeAlert() {
  const a = S.vuln && S.vuln.alert;
  if (showing || here() !== "home" || !wanted(a)) return;
  if (document.querySelector("dialog[open], .tour-veil")) return;                // never on top of another box or the tour
  showing = true;
  const list = a.machines.slice(0, SHOW), more = a.total - list.length;
  const names = a.machines.map((r) => r.name);
  const title = a.total === 1 ? `Vulnerabilities found on ${names[0]}` : `Vulnerabilities found on ${a.total} machines`;
  const rows = list.map((r) => h("div", { class: "libitem valert-row" }, icon(r.host ? "chip" : "cube", 18, r.exploited ? "bad" : "faint"),
    h("div", { style: { flex: 1, minWidth: 0 } }, h("b", {}, r.name), r.host ? h("div", { class: "hint" }, "Yado One shows the commands; you run them") : null),
    h("div", { class: "row", style: { gap: "6px", justifyContent: "flex-end" } }, summaryText(r).map((t, i) => h("span", { class: `chip ${i === 0 && r.exploited ? "bad" : "warn"}` }, t)))));
  const fix = a.fixable;
  const body = [
    h("p", { class: "muted", style: { marginBottom: "12px" } }, a.total === 1 ? "The daily check found a weakness that attackers are using or that is rated critical or high." : "The daily check found weaknesses that attackers are using or that are rated critical or high."),
    h("div", { class: "stack", style: { gap: "8px" } }, rows),
    more > 0 ? h("p", { class: "hint", style: { marginTop: "8px" } }, `and ${n(more, "more machine")}`) : null,
    fix ? h("p", { class: "hint", style: { marginTop: "12px", display: "flex", gap: "8px", alignItems: "flex-start" } }, icon("shield", 16, "ok"), `Yado One has worked out the fixes for ${n(fix, "machine")}. Nothing is installed until you look at the list and approve it with your admin password.`)
      : h("p", { class: "hint", style: { marginTop: "12px" } }, "Yado One cannot install these by itself. The Vulnerabilities page says what to do for each.")];
  const m = modal({ title, kind: "valert", body, actions: [
    { label: "Later", kind: "ghost", onclick: () => { told(a); } },
    { label: fix ? "Review the patches" : "Open Vulnerabilities", kind: "primary", icon: "bolt", onclick: () => { told(a); S.patchOnArrival = fix ? { vids: a.patchable } : null; go("security"); } }] });
  m.done.then(() => { showing = false; });
}
