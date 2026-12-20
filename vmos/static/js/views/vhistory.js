// The History tab: what the administrator was told, what was patched (with the proof), and every check that ran.
import { h, icon, toast, clear, ago } from "../dom.js";
import { api } from "../api.js";
import { sevChip, plural, when, empty, names } from "./vkit.js";
import { resultsDialog, patchDialog } from "./vpatch.js";

const KINDS = { daily: "Daily check", manual: "Check started by you", auto: "Quiet check of the open machine" };

export function mount(app) {
  const d = app.d;
  const alerts = h("div", { class: "stack", style: { gap: "10px" } });
  const paintAlerts = () => {
    clear(alerts).append(d.notes.length ? d.notes.map((n) => h("div", { class: `card note-card ${n.read ? "" : "unread"}`, style: { padding: "14px 16px" } }, h("div", { class: "row", style: { flexWrap: "nowrap", alignItems: "flex-start" } },
      h("span", { class: `dot ${n.read ? "" : "lit"}`, style: { marginTop: "7px" } }), h("div", { style: { flex: 1, minWidth: 0 } }, h("div", { class: "row", style: { gap: "8px" } }, h("b", {}, n.title), n.kind === "patched" ? null : sevChip(n.sev), n.kind === "fix" ? h("span", { class: "chip ok" }, "Fix now available") : null), h("div", { class: "hint" }, when(n.at)),
        h("div", { class: "alert-body" }, n.body),
        n.kind === "fix" && n.vids && n.vids.length ? h("div", { class: "row", style: { marginTop: "10px" } }, h("button", { class: "btn sm primary", onclick: () => patchDialog(app, { vids: n.vids, cves: n.cves, title: "Apply the fix" }) }, icon("bolt", 14), "Apply the fix…")) : null,
        n.sent && Object.keys(n.sent).length ? h("div", { class: "chips", style: { marginTop: "8px" } }, Object.entries(n.sent).map(([ch, r]) => h("span", { class: `chip ${r.ok ? "ok" : "bad"}`, title: r.message }, icon(r.ok ? "check" : "alert", 13), `${ch === "email" ? "E-mail" : "Web hook"}: ${r.ok ? "sent" : "failed"}`))) : null)))) : [empty("info", "No alerts yet", "When a check finds something that was not known before, the message the administrator receives is kept here.")]);
  };
  paintAlerts();
  const mark = h("button", { class: "btn sm", onclick: async () => { try { await api("/api/vuln/notes/read", {}); d.notes.forEach((n) => (n.read = true)); paintAlerts(); app.badge(0); } catch (e) { toast(e.message, "error"); } } }, icon("check", 14), "Mark all as read");

  const patches = d.history.length ? d.history.map((r) => {
    const t = r.tally || {}, bad = (t.still || 0) + (t.partial || 0);
    return h("div", { class: "card", style: { padding: "14px 16px" } }, h("div", { class: "row", style: { flexWrap: "nowrap" } }, icon(r.ok ? (t.restart ? "refresh" : "check") : "alert", 20, r.ok ? "" : "bad"),
      h("div", { style: { flex: 1, minWidth: 0 } }, h("b", {}, r.name), h("div", { class: "hint" }, `${when(r.at)} · ${r.error ? r.error : `${plural(t.fixed || 0, "weakness", "weaknesses")} fixed${t.restart ? `, ${t.restart} waiting for a restart` : ""}${bad ? `, ${bad} still open` : ""}${r.restarted ? " · restarted" : ""}`}`)),
      (r.results && r.results.length) ? h("button", { class: "btn sm ghost", onclick: () => resultsDialog(app, { machines: [Object.assign({ tally: {} }, r)] }) }, "See the proof") : null));
  }) : [empty("bolt", "Nothing patched yet", "When you patch a machine, Yado One records what it installed and what the second reading confirmed.")];

  const runs = d.runs.length ? h("div", { class: "card", style: { padding: 0, overflowX: "auto" } }, h("table", { class: "tbl" }, h("thead", {}, h("tr", {}, ["When", "What", "Machines read", "New", "Sources"].map((t) => h("th", {}, t)))),
    h("tbody", {}, d.runs.map((r) => h("tr", {}, h("td", {}, when(r.at)), h("td", {}, KINDS[r.kind] || r.kind), h("td", {}, `${r.machines.read}${r.machines.failed ? ` · ${r.machines.failed} failed` : ""}${r.machines.skipped ? ` · ${r.machines.skipped} skipped` : ""}${r.machines.asleep ? ` · ${r.machines.asleep} asleep` : ""}`), h("td", {}, String(r.new)),
      h("td", {}, h("div", { class: "chips" }, Object.entries(r.feeds).map(([k, v]) => h("span", { class: `chip ${v.ok ? "ok" : "bad"}`, title: v.error || v.warn || "" }, k.toUpperCase()))))))))) : empty("clock", "No checks yet", "The first check runs a minute and a half after Yado One starts, then every day.");

  return { el: h("div", { class: "stack", style: { gap: "26px" } },
    h("section", { class: "stack", style: { gap: "12px" } }, h("div", { class: "row" }, h("h3", { style: { flex: 1 } }, "Alerts"), mark), alerts),
    h("section", { class: "stack", style: { gap: "12px" } }, h("h3", {}, "Patches"), h("div", { class: "stack", style: { gap: "10px" } }, patches)),
    h("section", { class: "stack", style: { gap: "12px" } }, h("h3", {}, "Checks"), runs)) };
}
export { names, ago };
