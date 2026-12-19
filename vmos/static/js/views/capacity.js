/* Several machines at once: the switch, and how much of the server the awake machines take. Shown at the top of the Machines page. */
import { h, icon, toast, clear, fmtBytes, askAdmin } from "../dom.js";
import { api, bus } from "../api.js";
import { refreshCore } from "../store.js";
import { toggle } from "./netkit.js";

const gb = (n) => `${(n / 2 ** 30).toFixed(1)} GB`;

export function capacityPanel() {
  const el = h("div", { class: "card cap", style: { marginBottom: "16px" } });
  let d = null, timer = null, gone = false;

  async function setOn(want) {
    const pw = await askAdmin(want ? "Allowing several machines to be awake at once needs your admin password." : "Limiting Yado One to one awake machine needs your admin password.");
    if (pw == null) return false;
    try { d = await api("/api/multi", { enabled: want, admin_password: pw }); } catch (e) { toast(e.message, "error", 8000); return false; }
    toast(want ? "Several machines can be awake at once again." : "Only one machine will be awake at a time.", "ok");
    await refreshCore().catch(() => {});
    paint();
    return true;
  }
  function meter(label, text, pct, warn) {
    return h("div", { class: "capbar", style: { margin: "10px 0" } }, h("div", { class: "row", style: { justifyContent: "space-between", gap: "8px" } }, h("b", {}, label), h("span", { class: "hint" }, text)),
      h("div", { class: `meter ${warn ? "warn" : ""}`, role: "progressbar", "aria-label": label, "aria-valuemin": 0, "aria-valuemax": 100, "aria-valuenow": Math.round(pct) }, h("i", { style: { width: `${Math.max(2, Math.min(100, pct))}%` } })));
  }
  function paint() {
    if (!d) return;
    const on = d.enabled;
    const head = h("div", { class: "row", style: { gap: "14px", flexWrap: "nowrap" } }, h("span", { class: "appico" }, icon("chip", 24)),
      h("div", { style: { flex: 1, minWidth: 0 } }, h("div", { class: "row", style: { gap: "10px" } }, h("h3", { style: { margin: 0 } }, "Several machines at once"), h("span", { class: `chip ${on ? "ok" : ""}`, id: "cap-state" }, on ? "On" : "Off")),
        h("p", { class: "hint", style: { marginTop: "4px" } }, on
          ? "More than one machine can be awake together. Before each machine is turned on, Yado One checks that the server has the memory and processors for it, and tells you if it doesn't."
          : "Off, for lab testing: only one machine is awake at a time. Turning another on freezes the one that is awake.")),
      toggle(on, (want) => setOn(want), "Allow several machines to be awake at once"));
    const body = [head];
    if (!d.available) body.push(h("p", { class: "hint", style: { marginTop: "8px" } }, "This server runs one machine at a time."));
    else if (on) {
      const free = d.mem_free, taken = d.committed, memPct = taken + free ? (100 * taken) / (taken + free) : 0;
      const cpuPct = d.vcpu_limit ? (100 * d.vcpus) / d.vcpu_limit : 0;
      body.push(meter("Memory", `${d.awake ? `${d.awake} awake ${d.awake === 1 ? "machine takes" : "machines take"} ${gb(taken)} · ` : ""}${gb(free)} more can be given to machines`, memPct, memPct > 85),
        meter("Processors", `${d.vcpus} of ${d.vcpu_limit} in use (${d.cores} real ${d.cores === 1 ? "core" : "cores"}, two virtual ones for each at most)`, cpuPct, cpuPct > 85),
        h("p", { class: "hint", id: "cap-room", style: { marginTop: "4px" } }, d.blocked ? [icon("alert", 14), " ", d.blocked]
          : `There is room for another machine of up to ${gb(d.room_mb * 2 ** 20)} of memory and ${d.room_cpus} ${d.room_cpus === 1 ? "processor" : "processors"}. The server keeps ${gb(d.reserve)} for itself.`));
    }
    clear(el).append(...body);
  }
  async function load() {
    try { d = await api("/api/multi"); } catch { return; }
    if (!gone) paint();
  }
  load();
  timer = setInterval(load, 8000);
  const onState = () => load();
  bus.addEventListener("state", onState);
  return { el, refresh: load, destroy() { gone = true; clearInterval(timer); bus.removeEventListener("state", onState); } };
}
