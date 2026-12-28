// VM Care: agentless health monitoring, auto-repair, and a live activity feed. One on/off switch, an auto-restart sub-switch, and a scrollable
// feed of what was checked and what happened - today in full, past quiet days collapsed to one green line, eventful days kept and downloadable.
import { h, icon, clear, toast, askAdmin, ago, confirmDialog } from "../dom.js";
import { api } from "../api.js";

const SEV = { critical: ["#ff5d5d", "Critical"], high: ["#ff9f45", "High"], medium: ["#ffd166", "Medium"], info: ["#8ab4ff", "Info"] };
const GREEN = "#39d98a";

export function mount() {
  let data = { on: false, machines: [], counts: {}, feed: [], days: [], today: "", checked: [] }, poll = null, sig = "";
  let liveLabel = null, rangeStart = "", rangeEnd = "", showChecked = false;
  const feedEl = h("div", { class: "vc-feed" });              // one persistent node so its scroll position survives refreshes
  const body = h("div", {});
  const el = h("div", {},
    h("div", { class: "pagehead" }, h("h1", {}, "VM Care"),
      h("p", { class: "muted" }, "Keeps your Linux and Windows machines healthy, agentlessly. Yado One watches each machine from the outside, tells you the condition and the fix, and can bring a crashed machine back on its own. No app or helper runs inside your machines.")),
    body);

  function signature(d) {
    return JSON.stringify([d.on, d.auto, (d.machines || []).map((m) => [m.vid, m.worst, (m.alerts || []).length, m.last_fix && m.last_fix.at]),
      (d.days || []).map((x) => [x.day, x.entries, x.eventful])]);
  }

  async function load() {
    try { data = await api("/api/vmcare"); } catch (e) { toast(e.message, "error"); return; }
    const ns = signature(data);
    if (ns === sig && body.firstChild) {                       // nothing structural changed: just move the live feed on, no full repaint (keeps scroll, focus and typed dates)
      fillFeed(data.feed);
      if (liveLabel) liveLabel.textContent = data.ran ? "live \u00b7 last check " + ago(data.ran) : "waiting\u2026";
    } else { sig = ns; paint(); }
    if (data.on && !poll) poll = setInterval(load, 15000);
    if (!data.on && poll) { clearInterval(poll); poll = null; }
  }

  async function toggle(on) {
    const pw = await askAdmin(on ? "Turn VM Care on?" : "Turn VM Care off?");
    if (pw == null) return;
    try { data = await api("/api/vmcare", { on, admin_password: pw }); toast(on ? "VM Care is on." : "VM Care is off.", "ok"); sig = ""; paint(); }
    catch (e) { toast(e.message, "error"); return; }
    load();
  }

  async function setAuto(on) {
    const pw = await askAdmin(on
      ? "Let VM Care restart a crashed machine on its own? It only ever restarts (a restore point is taken first); rolling back always stays a button you press."
      : "Stop VM Care restarting machines on its own?");
    if (pw == null) return;
    try { data = await api("/api/vmcare/auto", { on, admin_password: pw }); toast(on ? "Auto-restart is on." : "Auto-restart is off.", "ok"); sig = ""; paint(); }
    catch (e) { toast(e.message, "error"); return; }
    load();
  }

  const FIX_ASK = { restart: "Start this machine again? A restore point is taken first.", rollback: "Roll this machine back to its last restore point? The current state is saved first, so this can be undone." };

  async function doFix(vid, a) {
    const pw = await askAdmin(FIX_ASK[a.action] || "Apply this fix? A restore point is taken first.");
    if (pw == null) return;
    let r;
    try { r = await api("/api/vmcare/fix", { vid, condition: a.id, admin_password: pw }); }
    catch (e) { toast(e.message, "error"); return; }
    toast(r.result && r.result.ok ? "Done." : (r.result && r.result.detail) || "That did not work.", r.result && r.result.ok ? "ok" : "error", 6000);
    sig = ""; load();
  }

  function sevChip(sev) {
    const [c, label] = SEV[sev] || SEV.info;
    return h("span", { style: { background: c + "22", color: c, border: `1px solid ${c}55`, borderRadius: "10px", padding: "1px 9px", fontSize: "12px", fontWeight: "600" } }, label);
  }

  // ---- the live feed ----
  function feedRow(e, expandable) {
    const tm = new Date(e.t * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
    const green = e.kind === "clean" || e.sev === "ok";
    const col = green ? GREEN : (SEV[e.sev] || SEV.info)[0];
    const tag = { issue: "Issue", cleared: "Cleared", repair: "Auto-fix", held: "Held" }[e.kind] || "";
    const tx = h("span", { class: "vc-tx", style: green ? { color: GREEN } : {} },
      tag ? h("b", { style: { color: col } }, tag + ": ") : null,
      (e.text || "") + (e.n > 1 ? ` \u00b7 \u00d7${e.n}` : ""),
      expandable && (data.checked || []).length
        ? h("button", { class: "vc-exp", type: "button", title: "What was checked", onclick: () => { showChecked = !showChecked; fillFeed(data.feed); } }, showChecked ? " \u25be what was checked" : " \u25b8 what was checked")
        : null);
    return h("div", { class: "vc-line" }, h("span", { class: "vc-tm" }, tm), h("span", { class: "vc-dot", style: { background: col } }), tx);
  }

  function checkedBlock() {
    const pill = (txt, cls) => h("span", { class: "vc-pill " + cls }, txt);
    return h("div", { class: "vc-checked" }, (data.checked || []).map((c) => h("div", { class: "vc-crow" },
      h("b", {}, c.name),
      pill(c.state, c.state === "running" ? "ok" : c.state === "crashed" ? "bad" : ""),
      pill((c.os || "unknown os"), ""),
      pill(`patches: ${c.exploited} exploited / ${c.critical} critical`, c.exploited ? "bad" : c.critical ? "warn" : "ok"),
      pill(c.quarantined ? "SmartSecurity: quarantined" : "SmartSecurity: clear", c.quarantined ? "bad" : "ok"),
      pill(c.host_mem ? "host memory: tight" : "host memory: ok", c.host_mem ? "warn" : "ok"))));
  }

  function fillFeed(entries) {
    const nearBottom = feedEl.scrollHeight - feedEl.scrollTop - feedEl.clientHeight < 20;
    const keep = feedEl.scrollTop;
    clear(feedEl);
    if (!entries || !entries.length) { feedEl.append(h("div", { class: "vc-line muted" }, "Waiting for the first check\u2026")); return; }
    let lastScan = -1;
    entries.forEach((e, i) => { if (e.kind === "scan") lastScan = i; });
    let day = "";
    entries.forEach((e, i) => {
      if (e.day && e.day !== day) { day = e.day; feedEl.append(h("div", { class: "vc-fday" }, day)); }
      feedEl.append(feedRow(e, i === lastScan));
      if (i === lastScan && showChecked) feedEl.append(checkedBlock());
    });
    feedEl.scrollTop = nearBottom ? feedEl.scrollHeight : keep;   // follow the newest while the viewer is at the bottom; leave them be if they scrolled up to read
  }

  async function doDownload(start, end) {
    const s = start || data.today, e = end || s;
    try {
      const r = await fetch(`/api/vmcare/log/download?start=${encodeURIComponent(s)}&end=${encodeURIComponent(e)}`, { credentials: "same-origin" });
      if (!r.ok) throw new Error("Could not build the log file.");
      const blob = await r.blob(), a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = s === e ? `vmcare-log-${s}.txt` : `vmcare-log-${s}_to_${e}.txt`;
      document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 2000);
    } catch (err) { toast(err.message, "error"); }
  }

  async function deleteDay(day) {
    if (!(await confirmDialog({ title: `Delete the log for ${day}?`, message: "That day's activity log is removed for good. Your machines are not affected.", confirm: "Delete", danger: true }))) return;
    try { await api("/api/vmcare/log/delete", { day }); toast("Log deleted.", "ok"); }
    catch (e) { toast(e.message, "error"); return; }
    sig = ""; load();
  }

  function machineCard(m) {
    return h("div", { class: "card", style: { marginBottom: "12px" } },
      h("div", { class: "row", style: { justifyContent: "space-between", alignItems: "center" } }, h("b", {}, m.name), sevChip(m.worst)),
      ...m.alerts.map((a) => h("div", { style: { marginTop: "12px", paddingLeft: "12px", borderLeft: `3px solid ${(SEV[a.severity] || SEV.info)[0]}` } },
        h("div", { class: "row", style: { gap: "8px", alignItems: "center" } }, h("b", {}, a.title), sevChip(a.severity)),
        a.detail ? h("p", { class: "hint", style: { margin: "4px 0" } }, a.detail) : null,
        h("p", { class: "muted", style: { margin: "4px 0" } }, a.why),
        h("p", { style: { margin: "6px 0 0" } }, h("b", {}, "Fix: "), a.fix),
        a.action ? h("button", { class: "btn sm", type: "button", style: { marginTop: "8px" }, onclick: () => doFix(m.vid, a) },
          icon("bolt", 14), a.action === "restart" ? "Start it again" : a.action === "rollback" ? "Roll back" : "Fix now") : null)),
      m.last_fix ? h("p", { class: "hint", style: { marginTop: "12px" } }, (m.last_fix.ok ? "\u2713 " : "\u26a0 ") + (m.last_fix.auto ? (m.last_fix.held ? "Auto-repair held off: " : "Auto-repair: ") : "") + (m.last_fix.detail || "")) : null);
  }

  function activityCard() {
    const startInp = h("input", { class: "input vc-date", type: "date", value: rangeStart || data.today, "aria-label": "From date", oninput: () => { rangeStart = startInp.value; } });
    const endInp = h("input", { class: "input vc-date", type: "date", value: rangeEnd || data.today, "aria-label": "To date", oninput: () => { rangeEnd = endInp.value; } });
    liveLabel = h("span", { class: "hint" }, data.ran ? "live \u00b7 last check " + ago(data.ran) : "waiting\u2026");
    const days = (data.days || []).length ? h("div", { class: "vc-days" }, h("b", { class: "hint" }, "Saved days"),
      ...data.days.map((d) => h("div", { class: "vc-dayrow" },
        h("span", { class: "vc-ddate" }, d.day),
        d.eventful ? sevChip(d.worst === "ok" ? "info" : d.worst) : h("span", { style: { color: GREEN, fontSize: "12px", fontWeight: 600 } }, icon("check", 12), " Clear"),
        h("span", { class: "muted", style: { fontSize: "12px" } }, `${d.entries} line${d.entries === 1 ? "" : "s"}`),
        h("span", { style: { flex: 1 } }),
        h("button", { class: "btn sm ghost", type: "button", onclick: () => doDownload(d.day, d.day) }, icon("download", 13), "Download"),
        h("button", { class: "btn sm ghost danger", type: "button", onclick: () => deleteDay(d.day) }, icon("trash", 13), "Delete")))) : null;
    return h("div", { class: "card", style: { marginBottom: "16px" } },
      h("div", { class: "row", style: { justifyContent: "space-between", alignItems: "center" } }, h("b", {}, "Activity"), liveLabel),
      feedEl,
      h("div", { class: "vc-dl" }, h("span", { class: "hint" }, "Download log"), startInp, h("span", { class: "muted" }, "to"), endInp,
        h("button", { class: "btn sm", type: "button", onclick: () => doDownload(startInp.value, endInp.value) }, icon("download", 14), "Download")),
      days);
  }

  function paint() {
    clear(body);
    const sw = h("button", { class: data.on ? "btn admin" : "btn", type: "button", onclick: () => toggle(!data.on) },
      icon(data.on ? "check" : "bolt", 16), data.on ? "VM Care is on \u2014 turn off" : "Turn VM Care on");
    body.append(h("div", { class: "card", style: { marginBottom: "16px" } },
      h("div", { class: "row", style: { justifyContent: "space-between", alignItems: "center", flexWrap: "nowrap", gap: "16px" } },
        h("div", {}, h("b", {}, data.on ? "Monitoring is on" : "Monitoring is off"),
          h("p", { class: "hint", style: { margin: "4px 0 0" } },
            data.on ? (data.ran ? "Last checked " + ago(data.ran) : "Checking shortly\u2026") : "Turn it on to watch your machines' health.")),
        sw)));
    if (!data.on) return;
    const asw = h("button", { class: data.auto ? "btn admin" : "btn", type: "button", onclick: () => setAuto(!data.auto) },
      icon(data.auto ? "check" : "bolt", 16), data.auto ? "Auto-restart is on \u2014 turn off" : "Turn auto-restart on");
    body.append(h("div", { class: "card", style: { marginBottom: "16px" } },
      h("div", { class: "row", style: { justifyContent: "space-between", alignItems: "center", flexWrap: "nowrap", gap: "16px" } },
        h("div", {}, h("b", {}, data.auto ? "Auto-restart is on" : "Auto-restart is off"),
          h("p", { class: "hint", style: { margin: "4px 0 0" } },
            data.auto ? "VM Care restarts a machine that has crashed, on its own, as soon as it sees it \u2014 a restore point is taken first. Rolling back, and every other fix, still waits for you."
                      : "Let VM Care bring a crashed machine back by itself. It only ever restarts (never rolls back automatically), and holds off if several machines go down at once.")),
        asw)));
    body.append(activityCard());
    fillFeed(data.feed);
    if (!data.machines.length) { body.append(h("p", { class: "muted" }, "All clear \u2014 no health conditions found on your machines right now.")); return; }
    for (const m of data.machines) body.append(machineCard(m));
  }

  load();
  return { el, stop() { if (poll) clearInterval(poll); } };
}
