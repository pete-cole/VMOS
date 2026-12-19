import { h, icon, toast, copyText, clear, ago } from "../dom.js";
import { api } from "../api.js";
import { S } from "../store.js";
import { startTour } from "../tour.js";

const ST = { ok: "check", warn: "alert", fail: "x" };
export function checkCard(c) {
  return h("div", { class: `check ${c.status}` }, h("div", { class: "st" }, icon(ST[c.status] || "info", 16)), h("div", { style: { flex: 1, minWidth: 0 } }, h("b", {}, c.title), h("div", { class: "d" }, c.detail),
    c.fix ? h("div", { class: "d", style: { marginTop: "6px", color: "var(--text)" } }, c.fix) : null,
    c.command ? h("div", { class: "codebox" }, c.command, h("button", { class: "btn sm ghost", "aria-label": "Copy command", onclick: () => copyText(c.command) }, icon("copy", 15))) : null));
}
export async function loadChecks() { return api("/api/system/check"); }

const SI = { pending: "clock", running: null, ok: "check", fail: "x", skipped: "more" };
/** Live self-test: boots a tiny machine from the user's own vault and checks each link of the chain. */
export function selfTestPanel({ onDone, autoStart = false } = {}) {
  const list = h("div", { class: "stack", style: { gap: "8px" } }), summary = h("div"), btn = h("button", { class: "btn primary", onclick: run }, icon("play", 17), "Run the self-test");
  let timer = null;
  function paint(job) {
    clear(list).append(...job.steps.map((s) => h("div", { class: `check ${s.status === "ok" ? "ok" : s.status === "fail" ? "fail" : ""}`, style: s.status === "skipped" ? { opacity: 0.5 } : {} },
      h("div", { class: "st" }, s.status === "running" ? h("span", { class: "spin" }) : icon(SI[s.status] || "clock", 15)),
      h("div", { style: { flex: 1, minWidth: 0 } }, h("b", {}, s.title), h("div", { class: "d" }, s.detail || s.why),
        s.fix ? h("div", { class: "codebox", style: { marginTop: "8px" } }, s.fix, h("button", { class: "btn sm ghost", onclick: () => copyText(s.fix) }, icon("copy", 15))) : null))));
    clear(summary);
    if (job.done) summary.append(h("div", { class: `chip ${job.ok ? "ok" : "bad"}`, style: { marginTop: "12px", fontSize: "14px", padding: "8px 14px" } }, icon(job.ok ? "check" : "alert", 16), job.ok ? `Everything works (${job.elapsed} s)` : job.summary), job.finished ? h("span", { class: "hint", style: { marginLeft: "10px" } }, `Last run ${ago(job.finished)}`) : null);
  }
  async function run() {
    btn.disabled = true; btn.replaceChildren(h("span", { class: "spin" }), "Testing…");
    try { await api("/api/selftest", {}); } catch (e) { toast(e.message, "error"); btn.disabled = false; btn.replaceChildren(icon("play", 17), "Run the self-test"); return; }
    clearInterval(timer);
    timer = setInterval(async () => {
      try { const job = await api("/api/selftest"); paint(job); if (job.done) { clearInterval(timer); btn.disabled = false; btn.replaceChildren(icon("refresh", 17), "Run it again"); onDone && onDone(job); } } catch { /* keep polling */ }
    }, 600);
  }
  api("/api/selftest").then((j) => { if (j.steps && j.steps.length) paint(j); }).catch(() => {});
  if (autoStart) setTimeout(run, 200);
  return { el: h("div", {}, list, summary, h("div", { style: { marginTop: "14px" } }, btn)), run, stop: () => clearInterval(timer) };
}

export function mount() {
  const checks = h("div", { class: "stack", style: { gap: "10px" } });
  let last = null;
  const test = selfTestPanel();
  async function load() { clear(checks).append(h("div", { class: "row muted" }, h("span", { class: "spin" }), "Checking…")); try { last = await loadChecks(); clear(checks).append(...last.checks.map(checkCard)); } catch (e) { toast(e.message, "error"); } }
  const el = h("div", { class: "stack", style: { gap: "22px" } },
    h("div", { class: "page-head" }, h("div", { style: { flex: 1 } }, h("h1", {}, "System"), h("p", {}, "Is this server ready to run your machines? Anything that needs attention shows what to do about it.")), h("button", { class: "btn", onclick: load }, icon("refresh", 17), "Check again")),
    h("div", {}, checks),
    h("div", { class: "card" }, h("h3", {}, "Self-test"), h("p", { class: "lead" }, "Boots a tiny machine from your own encrypted vault and proves each step works: encrypted disk, boot, display, freeze, resume. Takes about 10 seconds and leaves nothing behind."), S.active ? h("div", { class: "chip warn", style: { marginBottom: "12px", whiteSpace: "normal" } }, icon("alert", 14), "A machine is running. Suspend it first; the test needs the memory bay to itself.") : null, test.el),
    h("div", { class: "card" }, h("h3", {}, "About"), h("p", { class: "muted", style: { margin: "6px 0 12px" } }, `Yado One version ${S.overview ? S.overview.version : ""}`),
      h("div", { class: "row" }, h("button", { class: "btn sm", onclick: () => startTour() }, icon("spark", 16), "Replay the tour"), h("button", { class: "btn sm", onclick: () => { const blob = JSON.stringify({ when: new Date().toISOString(), version: S.overview && S.overview.version, overview: S.overview && { ...S.overview }, checks: last && last.checks }, null, 2); copyText(blob); toast("Diagnostics copied. They contain no passwords or file names.", "ok"); } }, icon("copy", 16), "Copy diagnostics"))));
  load();
  return { el, destroy: test.stop };
}
