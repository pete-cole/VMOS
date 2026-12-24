// Security and Vulnerabilities: what is installed where, what is known to be wrong with it, the daily check, one-click patching with proof, and the vault's own passwords, backups and log.
import { h, icon, toast, clear, ago } from "../dom.js";
import { api, bus, prefetch } from "../api.js";
import { setTabHowto } from "../guide.js";
import { S } from "../store.js";
import { tourNudge } from "../tour.js";
import { note } from "./netkit.js";
import { jobCard, plural, when } from "./vkit.js";
import { patchDialog, resultsDialog } from "./vpatch.js";
import * as vulns from "./vulns.js";
import * as machines from "./vmachines.js";
import * as history from "./vhistory.js";
import * as sources from "./vsettings.js";
import * as account from "./account.js";

const TABS = [["vulns", "Vulnerabilities"], ["machines", "Machines & software"], ["history", "Alerts & history"], ["sources", "Sources & alerts"], ["account", "System Password Admin"], ["log", "Activity log"]];
let lastTab = "vulns";

/** Called when the pointer reaches the menu item: the page's data is asked for now, so it is there when the screen opens. */
export function warm() { prefetch("/api/vuln"); prefetch("/api/vuln/job"); }

export function mount() {
  const app = { d: null, tab: lastTab, go: (t) => show(t), reload, watch, badge: () => {} };
  const banner = h("div", { class: "stack", style: { gap: "12px", marginBottom: "16px" } }), jobBox = h("div"), body = h("div");
  const strip = h("div", { class: "ntabs", role: "tablist", "aria-label": "Security sections" }, TABS.map(([id, label]) => h("button", { role: "tab", id: `vtab-${id}`, "aria-selected": String(id === app.tab), onclick: () => show(id), onpointerenter: () => id === "account" && prefetch("/api/backups") }, label)));
  let view = null, dead = false, soft = null, watching = false;

  async function load() {
    app.d = await api("/api/vuln");
    S.vuln = app.d.summary; bus.dispatchEvent(new Event("state"));
  }
  /** Arrived from the pop-up on Home: open the patch list that is already worked out for the machines it named. */
  function fromAlert() {
    const w = S.patchOnArrival; S.patchOnArrival = null;
    if (w && w.vids && w.vids.length && app.tab === "vulns") patchDialog(app, { vids: w.vids, title: "Patch" });
  }
  async function reload() { try { await load(); paintBanner(); } catch (e) { toast(e.message, "error"); } await paint(); }
  async function paint() {
    setTabHowto("sec", app.tab, TABS);                                    // the how-to link follows the tab
    view && view.destroy && view.destroy(); view = null; clear(body);
    if (!app.d && !["account", "log"].includes(app.tab)) { try { await load(); } catch (e) { body.append(note("bad", e.message)); return; } paintBanner(); }
    if (dead) return;
    view = TABVIEW[app.tab](app); body.append(view.el);
  }
  async function show(tab) {
    app.tab = lastTab = tab;
    [...strip.children].forEach((b) => b.setAttribute("aria-selected", String(b.id === `vtab-${tab}`)));
    await paint();
  }

  /* ---------------- the status band ---------------- */
  function fixNote(d) {                                          // a weakness that had no fix until now has one: say so, with the way to apply it
    const n = (d.notes || []).find((x) => x.kind === "fix" && !x.read && x.vids && x.vids.length);
    return n ? note("info", h("b", {}, "A fix is now available. "), `${n.title}. `, h("button", { class: "linkbtn", onclick: () => patchDialog(app, { vids: n.vids, cves: n.cves, title: "Apply the fix" }) }, "See the fix and apply it…")) : null;
  }
  function catchNote(d) {                                       // the advisories a check did not get to are read on in the background: say so, so that the numbers are not taken for final
    const c = d.catchup;
    if (!c) return null;
    if (c.state === "running") return note("info", h("b", {}, `Still reading the details of ${plural(c.left || 0, "advisory", "advisories")} in the background. `), "What has been read is already matched and listed, and more appears as it arrives. You can check, read or patch machines meanwhile.");
    if (c.state === "error" && c.error) return note("warn", h("b", {}, "Reading the advisory details is paused. "), `${c.error} It tries again later.`);
    return null;
  }
  function paintBanner() {
    const d = app.d; if (!d) return;
    const s = d.summary, bad = d.machines.filter((m) => m.open).length, ready = s.level !== "none";
    const head = !ready ? ["shield", "Nothing has been checked yet", "Yado One has not read what is installed on your machines. Start a check: it takes a minute and changes nothing."]
      : s.level === "act" ? ["alert", `${plural(s.exploited || s.sev.critical, "weakness", "weaknesses")} need${(s.exploited || s.sev.critical) === 1 ? "s" : ""} action now`, `${s.exploited ? `${s.exploited} being exploited by attackers right now. ` : ""}${s.cves} known on ${plural(bad, "machine")} in all.`]
      : s.level === "watch" ? ["info", `${plural(s.cves, "known weakness", "known weaknesses")} on ${plural(bad, "machine")}`, "None are being exploited right now, but they should be patched."]
      : ["check", "All clear", `Nothing known is wrong with the ${plural(s.scanned, "machine")} Yado One has read.`];
    const kind = !ready ? "" : s.level === "act" ? "bad" : s.level === "watch" ? "warn" : "ok";
    const tile = (n, t, k = "") => h("div", { class: `vtile ${k}` }, h("div", { class: "big" }, String(n)), h("div", { class: "hint" }, t));
    clear(banner).append(
      h("div", { class: `card vhead ${kind}` }, h("div", { class: "row", style: { flexWrap: "nowrap", alignItems: "flex-start", gap: "16px" } }, h("span", { class: `vicon ${kind}` }, icon(head[0], 26)),
        h("div", { style: { flex: 1, minWidth: 0 } }, h("h2", {}, head[1]), h("p", { class: "muted", style: { marginTop: "4px" } }, head[2]),
          h("p", { class: "hint", style: { marginTop: "6px" } }, `Last check ${s.last_check ? ago(s.last_check) : "never"}${s.next_check ? ` · next ${when(s.next_check)}` : " · daily check is off"}`))),
        h("div", { class: "row", style: { gap: "10px", marginTop: "16px" } },
          s.fixable ? h("button", { class: "btn primary", id: "v-patch-all", onclick: () => patchDialog(app, { title: "Patch everything" }) }, icon("bolt", 17), `Patch everything (${s.fixable})`) : null,
          h("button", { class: `btn ${s.fixable ? "" : "primary"}`, id: "v-check", onclick: checkNow }, icon("search", 17), "Check now"))),
      ready ? h("div", { class: "vtiles" }, tile(s.cves, "known weaknesses", s.cves ? "warn" : "ok"), tile(s.exploited, "being exploited", s.exploited ? "bad" : "ok"), tile(s.fixable, "can be patched now", s.fixable ? "lit" : ""), tile(`${s.scanned}/${s.machines}`, "machines read", s.uncovered ? "warn" : "")) : null,
      fixNote(d),
      catchNote(d),
      s.restart ? note("warn", h("b", {}, `${plural(s.restart, "machine")} ${s.restart === 1 ? "needs" : "need"} a restart. `), "Updates are installed but only protect the machine once it has restarted. ", h("button", { class: "linkbtn", onclick: () => show("machines") }, "Restart from Machines")) : null,
      s.uncovered || s.private || s.stale ? note("info", h("b", {}, "Not everything is covered. "), [s.uncovered ? `${plural(s.uncovered, "machine")} could not be read or have not been read yet.` : "", s.stale ? `${plural(s.stale, "reading")} older than a day and a half.` : "", s.private ? `${plural(s.private, "machine")} belong${s.private === 1 ? "s" : ""} to one person and cannot be read from here (patch their template instead).` : ""].filter(Boolean).join(" "), " ", h("button", { class: "linkbtn", onclick: () => show("machines") }, "See machines")) : null,
      s.data_age_h != null && s.data_age_h > 48 ? note("warn", h("b", {}, "The vulnerability sources have not been reachable for two days. "), "Known weaknesses are still matched from what was stored, but nothing new can be learned. Check Sources & alerts and the server's Internet access.") : null);
  }
  async function checkNow() {
    try { await api("/api/vuln/check", { scope: "awake" }); watch(); } catch (e) { toast(e.message, "error"); }
  }

  /* ---------------- a running job ---------------- */
  function paintJob(j) {
    clear(jobBox);
    if (j) jobBox.append(h("div", { style: { marginBottom: "16px" } }, jobCard(j, { onCancel: async () => { try { await api("/api/vuln/cancel", {}); toast("Stopping after the step in progress…", "info"); } catch (e) { toast(e.message, "error"); } } })));
  }
  async function watch() {
    if (watching) return;
    watching = true; let sawRunning = false, j = null, rev = 0;
    try {
      while (!dead) {
        j = (await api("/api/vuln/job")).job;
        paintJob(j && (j.state === "running" || sawRunning) ? j : null);
        if (j && j.state === "running" && (j.data_rev || 0) > rev) { rev = j.data_rev; await early(); }      // what has been worked out so far shows without waiting for the rest
        if (j && j.state === "running") sawRunning = true;
        if (!j || j.state !== "running") break;
        await new Promise((r) => setTimeout(r, 1500));
      }
    } catch { /* the page was left or the vault was locked */ } finally { watching = false; }
    if (dead || !j || !sawRunning) return;
    await reload();
    finished(j);
  }
  /** A check that is still downloading has already matched what it read with what was known: show that now, unless someone is in the middle of something. */
  async function early() {
    if (document.querySelector("dialog[open]")) return;
    const tag = document.activeElement && document.activeElement.tagName;
    try { await load(); paintBanner(); if (tag !== "INPUT" && tag !== "SELECT" && tag !== "TEXTAREA") await paint(); } catch { /* the finished check reloads it anyway */ }
  }
  function finished(j) {
    if (j.state === "cancelled") return toast("Stopped.", "info");
    if (j.state === "error") return toast(j.error || "It stopped with a problem.", "error");
    if (j.kind === "patch" && j.result) { setTimeout(() => resultsDialog(app, j), 150); return; }
    if (j.kind === "check") { const r = j.result || {}; toast(r.new ? `Check finished: ${plural(r.new, "new weakness", "new weaknesses")}.` : "Check finished. Nothing new.", r.new ? "info" : "ok"); }
    else if (j.kind === "restart") toast("Restarted and read again.", "ok");
    else if (j.kind === "scan") toast("Read again.", "ok");
  }

  const TABVIEW = { vulns: (a) => vulns.mount(a), machines: (a) => machines.mount(a), history: (a) => history.mount(a), sources: (a) => sources.mount(a), account: () => account.mount("account"), log: () => account.mount("log") };
  const el = h("div", {}, h("div", { class: "page-head" }, h("div", { style: { flex: 1 } }, h("h1", {}, "Security and Vulnerabilities"),
    h("p", {}, "Yado One keeps a list of what is installed on every machine and checks it each day against public vulnerability databases. When something is wrong it tells you which machines are affected, patches them with one click, and then proves the patch worked."))),
  tourNudge("security"), banner, jobBox, strip, body);
  app.badge = () => paintBanner();
  reload().then(() => { fromAlert(); return api("/api/vuln/job").then((r) => { if (r.job && r.job.state === "running") watch(); }).catch(() => {}); });
  const sig = (s) => JSON.stringify([s.cves, s.exploited, s.fixable, s.scanned, s.last_check, s.unread, s.restart]);
  soft = setInterval(() => {                                       // pick up what the daily check or a quiet reading found, without disturbing someone who is typing or reading a dialog
    if (document.hidden || document.querySelector("dialog[open]") || watching || !app.d) return;
    const before = sig(app.d.summary);
    load().then(() => { paintBanner(); const t = document.activeElement && document.activeElement.tagName; if (sig(app.d.summary) !== before && t !== "INPUT" && t !== "SELECT" && t !== "TEXTAREA" && ["vulns", "machines", "history"].includes(app.tab)) paint(); }).catch(() => {});
  }, 20000);
  return { el, update() {}, destroy() { dead = true; clearInterval(soft); view && view.destroy && view.destroy(); } };
}
