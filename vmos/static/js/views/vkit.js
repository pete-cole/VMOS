// Shared pieces of the Security and Vulnerabilities screens: words for severities and states, the sentences that say what is wrong where, the progress card of a running job.
import { h, icon, clear, ago } from "../dom.js";
import { api } from "../api.js";
import { note } from "./netkit.js";

export const SEV = { critical: ["Critical", "bad"], high: ["High", "bad"], medium: ["Medium", "warn"], low: ["Low", ""], unknown: ["Not rated", ""] };
export const sevChip = (s) => { const [t, k] = SEV[s] || SEV.unknown; return h("span", { class: `chip sev ${k}` }, t); };
export const when = (ts) => (ts ? new Date(ts * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "never");
export const plural = (n, one, many) => `${n} ${n === 1 ? one : many || `${one}s`}`;
export function names(list) { return list.length <= 1 ? list.join("") : `${list.slice(0, -1).join(", ")} and ${list[list.length - 1]}`; }
/** Links come from public feeds: only plain web addresses are ever made clickable. */
export function safeUrl(u) { try { const x = new URL(u); return x.protocol === "https:" || x.protocol === "http:" ? x.href : null; } catch { return null; } }
export const link = (u, text) => { const s = safeUrl(u); return s ? h("a", { href: s, target: "_blank", rel: "noopener noreferrer" }, text || s) : null; };

/** "Alpha and Bravo have openssl 3.0.2 installed." One clause per software version. */
export function whoHas(g, live = true) {
  const by = new Map();
  for (const m of g.machines.filter((x) => !live || x.state !== "ignored")) { const k = `${m.base}\u0000${m.have}`; if (!by.has(k)) by.set(k, { sw: m.base, ver: m.have, who: [] }); by.get(k).who.push(m.name); }
  const parts = [...by.values()].slice(0, 3).map((x) => `${names(x.who.slice(0, 6))}${x.who.length > 6 ? ` and ${x.who.length - 6} more` : ""} ${x.who.length === 1 ? "has" : "have"} ${x.sw} ${x.ver} installed`);
  return parts.join("; ") + ".";
}
export function fixLine(g) {
  const fx = [...new Set(g.machines.map((m) => m.fixed).filter(Boolean))];
  return fx.length === 1 ? `Fixed in ${fx[0]}.` : fx.length ? "Fixes are available." : "No fix has been published yet.";
}
export function howText(m) {
  if (m.state === "ignored") return m.ignore && m.ignore.until ? `Set aside until ${new Date(m.ignore.until * 1000).toLocaleDateString()}` : "Set aside";
  if (m.state === "restart") return "Update installed. Waiting for a restart.";
  if (m.how === "apt") return m.fixed ? `Update to ${m.fixed}` : "Update available";
  if (m.how === "windows-update") return m.kb ? `Windows Update KB${m.kb}` : "Windows Update";
  if (m.how === "none") return "No fix published yet";
  return m.note || (m.fixed ? `Fixed in ${m.fixed}. Install it by hand.` : "Needs a manual update");
}
export function stateChip(m) {
  if (m.state === "ignored") return h("span", { class: "chip" }, icon("eyeoff", 13), "Set aside");
  if (m.state === "restart") return h("span", { class: "chip warn" }, icon("refresh", 13), "Restart needed");
  if (m.auto) return h("span", { class: "chip ok" }, icon("bolt", 13), "Can be patched");
  if (m.how === "none") return h("span", { class: "chip" }, "No fix yet");
  return h("span", { class: "chip warn" }, "Manual fix");
}
export function flags(g) {
  return [g.kev ? h("span", { class: "chip bad" }, icon("alert", 13), "Being exploited") : null, g.ransom ? h("span", { class: "chip bad" }, "Used by ransomware") : null,
    g.published_today ? h("span", { class: "chip lit" }, "New today") : g.new ? h("span", { class: "chip lit" }, "New") : null, g.component ? h("span", { class: "chip" }, g.component) : null,
    g.epss != null && g.epss >= 0.1 ? h("span", { class: "chip warn" }, `${Math.round(g.epss * 100)}% likely to be attacked`) : null];
}

/** The card for a running (or just finished) job. */
export function jobCard(job, { onCancel } = {}) {
  const run = job.state === "running";
  const steps = (job.steps || []).slice(-6);
  const live = steps.filter((s) => s.state === "running");                 // a disk and a download can both be running: the heading follows the newest of them
  const cur = live.length ? live[live.length - 1] : steps.length ? steps[steps.length - 1] : null;
  return h("div", { class: `card jobcard ${job.state}` }, h("div", { class: "row", style: { flexWrap: "nowrap" } },
    icon(run ? "refresh" : job.state === "done" ? "check" : "alert", 22, run ? "spin" : ""), h("div", { style: { flex: 1, minWidth: 0 } }, h("b", {}, job.title), h("div", { class: "hint" }, run ? (cur && cur.text) || (cur && cur.name) || "Starting…" : job.state === "done" ? "Finished." : job.state === "cancelled" ? "Cancelled." : job.error || "It stopped with a problem.")),
    run ? h("button", { class: "btn sm", onclick: onCancel }, "Cancel") : null),
    run ? h("div", { class: "meter", style: { margin: "12px 0 8px" } }, h("i", { style: { width: `${Math.max(4, job.pct || 0)}%` } })) : null,
    steps.length ? h("ol", { class: "jsteps" }, steps.map((s) => h("li", { class: s.state }, h("span", { class: "jd" }), h("span", {}, s.name, s.text && (s.state !== "running" || live.length > 1) ? h("span", { class: "hint" }, ` · ${s.text}`) : null)))) : null);
}

/** An update that a site lists as having a problem: what the problem is, where it is listed (a link) and what to do. installed: it is on the machine already, so skipping it is too late. */
export function kbNote(e, { installed = false } = {}) {
  const open = e.state === "open";
  return note(open ? "bad" : "info",
    h("div", { style: { display: "flex", gap: "8px", alignItems: "center", flexWrap: "wrap" } }, h("span", { class: `chip ${open ? "bad" : "ok"}` }, open ? "Problem KB" : "Problem fixed"), h("b", { class: "mono" }, `KB${e.kb}`), e.product ? h("span", { class: "hint" }, e.product) : null),
    h("div", { style: { margin: "4px 0" } }, e.problem),
    h("div", { class: "hint" }, "Listed on ", link(e.url, e.site) || e.site, e.listed ? ` · ${e.listed}` : "", e.status ? ` · ${e.status}` : ""),
    h("div", { style: { marginTop: "4px" } }, h("b", {}, "Recommendation: "), installed ? (open ? "This update is already installed. If the machine misbehaves, roll it back from Restore points." : e.advice) : e.advice));
}
/** The listed problems that are about these updates (KB numbers), the open ones first. */
export const kbIssuesFor = (all, kbs) => { const set = new Set((kbs || []).map((k) => String(k).replace(/^KB/i, ""))); return (all || []).filter((e) => set.has(e.kb)); };
/** Every listed problem. A failure to ask is not an error worth stopping for: nothing is flagged. */
export const loadKbIssues = () => api("/api/vuln/kbissues").then((r) => r.issues || []).catch(() => []);

export const coverChip = (m) => ({
  ok: h("span", { class: "chip ok" }, icon("check", 13), `Checked ${ago(m.scanned)}`),
  stale: h("span", { class: "chip warn" }, icon("clock", 13), `Last checked ${ago(m.scanned)}`),
  never: h("span", { class: "chip" }, "Not checked yet"),
  failed: h("span", { class: "chip bad" }, icon("alert", 13), "Could not be read"),
  private: h("span", { class: "chip" }, icon("lock", 13), "Belongs to one person"),
}[m.cover]);
export const empty = (icn, title, text, ...more) => h("div", { class: "card empty" }, icon(icn, 30, "faint"), h("b", {}, title), h("p", { class: "hint" }, text), ...more);
export { clear };
