// The Vulnerabilities tab: every known weakness, worst first, with the machines it touches and a button that fixes it.
import { h, icon, clear, ago } from "../dom.js";
import { sevChip, flags, whoHas, fixLine, howText, stateChip, link, plural, empty, when } from "./vkit.js";
import { patchDialog, ignoreDialog, unignore } from "./vpatch.js";
import { seg, input, sel } from "./netkit.js";

const FILTERS = [["open", "Needs attention"], ["exploited", "Being exploited"], ["new", "New"], ["fixable", "Can be patched"], ["restart", "Waiting for restart"], ["ignored", "Set aside"], ["all", "Everything"]];
let lastFilter = "open";
const open = new Set();                                              // which cards are expanded: kept when the list is redrawn

export function mount(app) {
  const d = app.d, gs = d.cves;
  const q = input({ type: "search", placeholder: "Search by CVE number, name or software", "aria-label": "Search weaknesses" });
  const machine = sel([["", "All machines"], ...d.machines.filter((m) => m.open || m.scanned).map((m) => [m.vid, m.name])], "");
  const sev = sel([["", "Any severity"], ["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"]], "");
  const list = h("div", { class: "stack", style: { gap: "12px" } });
  let filter = lastFilter;

  const counts = (f) => gs.filter((g) => match(g, f)).length;
  function match(g, f) {
    const live = g.machines.filter((m) => m.state !== "ignored");
    switch (f) {
      case "open": return live.length > 0;
      case "exploited": return g.kev && live.length > 0;
      case "new": return g.new && live.length > 0;
      case "fixable": return g.fixable;
      case "restart": return g.machines.some((m) => m.state === "restart");
      case "ignored": return g.machines.some((m) => m.state === "ignored");
      default: return true;
    }
  }
  const tabs = h("div", { class: "seg", role: "group", "aria-label": "Which weaknesses to show" });
  const paintTabs = () => { clear(tabs).append(FILTERS.map(([id, label]) => h("button", { type: "button", "aria-pressed": String(id === filter), onclick: () => { filter = lastFilter = id; paintTabs(); paint(); } }, label, h("span", { class: "cnt" }, String(counts(id)))))); };

  function card(g) {
    const ex = open.has(g.cve), live = g.machines.filter((m) => m.state !== "ignored");
    const patchable = g.machines.filter((m) => m.auto && m.state === "open" && !m.host);
    const body = [h("div", { class: "row", style: { gap: "8px" } }, sevChip(g.sev), h("b", { class: "mono" }, g.cve), ...flags(g)),
      h("div", { class: "vt" }, g.title), h("p", { class: "hint", style: { marginTop: "4px" } }, live.length ? `${whoHas(g)} ${fixLine(g)}` : "Every machine has this set aside.")];
    const acts = h("div", { class: "row", style: { gap: "8px", marginTop: "12px" } },
      patchable.length ? h("button", { class: "btn primary sm", onclick: () => patchDialog(app, { cves: [g.cve], vids: patchable.map((m) => m.vid), title: `Patch ${g.cve}` }) }, icon("bolt", 15), patchable.length === 1 ? `Patch ${patchable[0].name}` : `Patch ${patchable.length} machines`) : null,
      h("button", { class: "btn sm ghost", "aria-expanded": String(ex), onclick: () => { ex ? open.delete(g.cve) : open.add(g.cve); paint(); } }, icon(ex ? "up" : "down", 15), ex ? "Hide details" : "Details"),
      live.length ? h("button", { class: "btn sm ghost", onclick: () => ignoreDialog(app, g, live.length === 1 ? live[0] : null) }, icon("eyeoff", 15), "Set aside") : null);
    const det = !ex ? null : h("div", { class: "vdet" },
      g.summary ? h("p", { class: "muted" }, g.summary) : null,
      h("div", { class: "chips", style: { margin: "10px 0" } }, g.score != null ? h("span", { class: "chip" }, `Score ${g.score}/10`) : null, g.epss != null ? h("span", { class: "chip" }, `${(g.epss * 100).toFixed(1)}% chance of attack in the next month`) : null,
        g.published ? h("span", { class: "chip" }, `Published ${g.published.slice(0, 10)}`) : null, g.kev_due ? h("span", { class: "chip bad" }, `Fix due ${g.kev_due}`) : null),
      h("div", { class: "card flat", style: { padding: 0, overflowX: "auto" } }, h("table", { class: "tbl" }, h("thead", {}, h("tr", {}, ["Machine", "Installed", "Fix", "Status", ""].map((t) => h("th", {}, t)))),
        h("tbody", {}, g.machines.map((m) => h("tr", {}, h("td", {}, h("b", {}, m.name), m.host ? h("div", { class: "hint" }, "The Yado One server") : null), h("td", {}, m.software, h("div", { class: "hint mono" }, m.have)), h("td", { class: "hint" }, howText(m)), h("td", {}, stateChip(m)),
          h("td", { class: "end" }, m.state === "ignored" ? h("button", { class: "btn sm", onclick: () => unignore(app, g, { vid: (m.ignore && m.ignore.vid) || "", name: m.name }) }, "Stop setting aside")
            : m.host ? h("button", { class: "btn sm", onclick: () => app.go("machines") }, "Show commands") : m.auto && m.state === "open" ? h("button", { class: "btn sm primary", onclick: () => patchDialog(app, { cves: [g.cve], vids: [m.vid], title: `Patch ${g.cve}` }) }, "Patch") : m.state === "restart" ? h("button", { class: "btn sm", onclick: () => app.go("machines") }, "Restart it") : null)))))),
      ((g.refs || []).length) ? h("div", { class: "hint", style: { marginTop: "10px" } }, "Read more: ", g.refs.map((r) => link(r, (() => { try { return new URL(r).hostname.replace(/^www\./, ""); } catch { return "Advisory"; } })())).filter(Boolean).flatMap((a, i) => (i ? [" · ", a] : [a]))) : null);
    return h("article", { class: `card vcve ${g.kev ? "hot" : ""}`, "aria-label": g.cve }, ...body, acts, det);
  }
  function paint() {
    paintTabs();
    const f = q.value.trim().toLowerCase();
    const rows = gs.filter((g) => match(g, filter) && (!sev.value || g.sev === sev.value) && (!machine.value || g.machines.some((m) => m.vid === machine.value))
      && (!f || `${g.cve} ${g.title} ${g.machines.map((m) => `${m.software} ${m.name}`).join(" ")}`.toLowerCase().includes(f)));
    clear(list);
    if (!rows.length) {
      list.append(!gs.length ? (d.summary.level === "none" ? empty("shield", "Nothing has been checked yet", "Yado One reads what is installed on each machine and compares it with the public vulnerability lists. Start with “Check now”.")
        : empty("check", "No known weaknesses", "Nothing installed on the machines Yado One has read matches a known vulnerability. It looks again every day."))
        : empty("search", "Nothing here", filter === "open" ? "No weakness needs attention with these filters." : "No weakness matches these filters."));
      return;
    }
    list.append(rows.slice(0, 150).map(card), rows.length > 150 ? h("p", { class: "hint" }, `Showing the 150 most urgent of ${rows.length}. Narrow the list with the filters.`) : null);
  }
  q.oninput = paint; machine.onchange = paint; sev.onchange = paint;
  paint();
  return { el: h("div", { class: "stack" }, h("div", { class: "vbar" }, tabs), h("div", { class: "row vfilters" }, h("div", { style: { flex: "1 1 240px" } }, q), h("div", { style: { width: "190px" } }, machine), h("div", { style: { width: "160px" } }, sev)), list) };
}
export { ago, when, plural, seg };
