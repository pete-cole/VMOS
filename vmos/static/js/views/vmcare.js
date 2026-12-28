// VM Care: agentless health monitoring + alerting (auto-repair coming). One on/off switch; for each machine the administrator sees the condition,
// what it means, and the best-practice fix. Nothing runs inside the machines.
import { h, icon, clear, toast, askAdmin, ago } from "../dom.js";
import { api } from "../api.js";

const SEV = { critical: ["#ff5d5d", "Critical"], high: ["#ff9f45", "High"], medium: ["#ffd166", "Medium"], info: ["#8ab4ff", "Info"] };

export function mount() {
  let data = { on: false, machines: [], counts: {} }, poll = null;
  const body = h("div", {});
  const el = h("div", {},
    h("div", { class: "pagehead" }, h("h1", {}, "VM Care"),
      h("p", { class: "muted" }, "Keeps your Linux and Windows machines healthy, agentlessly. Yado One watches each machine from the outside, tells you the condition and the fix, and (soon) applies the safe fixes on its own. No app or helper runs inside your machines.")),
    body);

  async function load() {
    try { data = await api("/api/vmcare"); } catch (e) { toast(e.message, "error"); return; }
    paint();
    if (data.on && !poll) poll = setInterval(load, 30000);
    if (!data.on && poll) { clearInterval(poll); poll = null; }
  }

  async function toggle(on) {
    const pw = await askAdmin(on ? "Turn VM Care on?" : "Turn VM Care off?");
    if (pw == null) return;
    try { data = await api("/api/vmcare", { on, admin_password: pw }); toast(on ? "VM Care is on." : "VM Care is off.", "ok"); paint(); }
    catch (e) { toast(e.message, "error"); return; }
    load();
  }

  async function setAuto(on) {
    const pw = await askAdmin(on
      ? "Let VM Care restart a crashed machine on its own? It only ever restarts (a restore point is taken first); rolling back always stays a button you press."
      : "Stop VM Care restarting machines on its own?");
    if (pw == null) return;
    try { data = await api("/api/vmcare/auto", { on, admin_password: pw }); toast(on ? "Auto-restart is on." : "Auto-restart is off.", "ok"); paint(); }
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
    toast(r.result && r.result.ok ? (r.result.detail || "Done.") : ("Could not fix it: " + ((r.result && r.result.detail) || "unknown")), r.result && r.result.ok ? "ok" : "error");
    load();
  }

  function sevChip(sev) {
    const [c, label] = SEV[sev] || SEV.info;
    return h("span", { style: { background: c + "22", color: c, border: `1px solid ${c}55`, borderRadius: "10px", padding: "1px 9px", fontSize: "12px", fontWeight: "600" } }, label);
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
    if (!data.machines.length) { body.append(h("p", { class: "muted" }, "All clear \u2014 no health conditions found on your machines.")); return; }
    for (const m of data.machines) body.append(machineCard(m));
  }

  load();
  return { el, stop() { if (poll) clearInterval(poll); } };
}
