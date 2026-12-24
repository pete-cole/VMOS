import { h, icon, toast, modal, confirmDialog, clear, ago } from "../dom.js";
import { api } from "../api.js";
import { S, refreshCore, refreshExtra } from "../store.js";
import { emptyState } from "./common.js";
import { withAdmin, suspendActive, openMachine } from "../actions.js";

const KIND = { auto: "Automatic", manual: "Yours", "pre-restore": "Before a rollback" };
/** "3 min 12 s", "1 h 5 min": how long a rollback has been going. */
export function span(s) {
  s = Math.max(0, Math.round(s));
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min ${s % 60} s`;
  return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
}
/** "about 4 minutes": how long a rollback still has to go (the estimate is rough, so it is never shown to the second). */
export function left(s) {
  if (s == null) return "Working out how long this takes…";
  if (s < 20) return "A few more seconds";
  if (s < 90) return "About a minute left";
  if (s < 5400) return `About ${Math.round(s / 60)} minutes left`;
  const m = Math.round(s / 300) * 5;
  return `About ${Math.floor(m / 60)} h ${m % 60 ? `${m % 60} min ` : ""}left`;
}
export function mount() {
  let dead = false, timer = 0, job = null;
  let vmId = S.restoreVm && S.shared.find((v) => v.id === S.restoreVm) ? S.restoreVm : (S.shared.find((v) => v.id === S.active)?.id || S.shared[0]?.id), snaps = [];
  delete S.restoreVm;
  const chips = h("div", { class: "seg" }), film = h("div", { class: "film" }), head = h("div"), roll = h("div", { "aria-live": "polite" });
  const el = h("div", {}, h("div", { class: "page-head" }, h("div", { style: { flex: 1 } }, h("h1", {}, "Restore points"), h("p", {}, "A rewind button for each machine. Yado One keeps the four most recent, and you can lock any of them so it is never thrown away.")),
    h("div", { class: "row", style: { gap: "8px" } },
      h("button", { class: "btn sm ghost", id: "check-points", onclick: check }, icon("shield", 16), "Check restore points"),
      h("button", { class: "btn primary", id: "take-point", onclick: take }, icon("plus", 18), "Make a restore point"))), chips, h("div", { style: { height: "16px" } }), roll, film,
    h("div", { class: "card", style: { marginTop: "10px" } }, h("h3", {}, "How this works"), h("p", { class: "muted", style: { marginTop: "6px" } }, "Restoring puts the machine's disk back exactly as it was at that moment. Before it does, Yado One makes a “Before a rollback” point, so you can undo the undo. A machine restored this way starts fresh (it boots from its disk) rather than continuing from frozen memory.")));
  async function load() {
    if (!vmId) { clear(film).append(emptyState("rewind", "No machines yet", "Create a machine first.")); return; }
    try { snaps = (await api(`/api/vms/${vmId}/snapshots`)).snapshots; } catch (e) { toast(e.message, "error"); snaps = []; }
    draw();
    watch();                                                           // a rollback that was started earlier (or before this page was left) is picked up again
  }
  /** Asks how far the rollback of this machine has got, once a second while it runs. */
  async function watch() {
    clearTimeout(timer);
    const id = vmId;
    if (dead || !id) return;
    if (job && job.vm !== id) { job = null; drawJob(); }                  // another machine was picked: what is shown is not about it
    let again = 1500;
    try {
      const j = (await api(`/api/vms/${id}/rollback`)).job;
      if (dead || id !== vmId) return;
      const was = !!(job && job.status === "running");
      job = j;
      drawJob();
      if (j && j.status === "running") { again = 1000; if (!was) draw(); }              // the Restore buttons are off while it runs
      else { again = 0; if (was) { await refreshCore(); snaps = (await api(`/api/vms/${id}/snapshots`)).snapshots; draw(); } }
    } catch { /* it asks again in a moment */ }
    if (again && !dead) timer = setTimeout(watch, again);
  }
  function drawJob() {
    clear(roll);
    if (!job || job.vm !== vmId) return;
    const run = job.status === "running", vm = S.shared.find((v) => v.id === vmId) || { name: job.vm_name };
    const at = Math.max(0, job.steps.findIndex((x) => x.id === job.step));
    const close = h("button", { class: "btn sm ghost", onclick: async () => { try { await api(`/api/vms/${vmId}/rollback/clear`, {}); } catch { /* it is only a note */ } job = null; drawJob(); } }, "Close");
    if (job.status === "error") { roll.append(h("div", { class: "card dl error roll", style: { marginBottom: "14px" } }, h("div", { class: "row" }, icon("alert", 18), h("h3", { style: { flex: 1 } }, `Rolling back ${vm.name} did not finish`), close), h("p", { class: "muted", style: { marginTop: "6px" } }, job.error))); return; }
    if (job.status === "done") {
      roll.append(h("div", { class: "card dl done roll", style: { marginBottom: "14px" } }, h("div", { class: "row" }, icon("check", 18), h("h3", { style: { flex: 1 } }, `${vm.name} is back at that moment`), close),
        h("p", { class: "muted", style: { margin: "6px 0 10px" } }, `The rollback took ${span(job.elapsed)}. The machine is switched off and can be started now; it boots from its disk.`),
        h("button", { class: "btn sm primary", onclick: () => { api(`/api/vms/${vmId}/rollback/clear`, {}).catch(() => {}); job = null; drawJob(); const v = S.shared.find((x) => x.id === vmId); if (v) openMachine(v); } }, icon("play", 15), `Start ${vm.name}`)));
      return;
    }
    roll.append(h("div", { class: "card dl roll", style: { marginBottom: "14px" } }, h("div", { class: "row" }, icon("rewind", 18), h("h3", { style: { flex: 1 } }, `Rolling back ${vm.name}`), h("span", { class: "chip ice" }, `${job.pct}%`)),
      h("div", { class: "meter", role: "progressbar", "aria-valuemin": 0, "aria-valuemax": 100, "aria-valuenow": job.pct, "aria-label": "Rollback progress" }, h("i", { style: { width: `${Math.max(2, job.pct)}%` } })),
      h("div", { class: "row", style: { gap: "12px", marginTop: "8px", flexWrap: "wrap" } }, h("b", { class: "eta" }, left(job.eta)), h("span", { class: "hint" }, `${span(job.elapsed)} so far`)),
      h("ol", { class: "steps" }, job.steps.map((x, i) => h("li", { class: i < at ? "done" : i === at ? "now" : "", "aria-current": i === at ? "step" : null }, icon(i < at ? "check" : i === at ? "clock" : "more", 14), h("span", {}, x.label),
        i === at ? h("span", { class: "hint" }, x.about) : null))),
      h("p", { class: "hint", style: { marginTop: "10px" } }, `${vm.name} cannot be started until this is finished. You can leave this page; it carries on, and you will see it here when you come back. Please do not switch the server off.`)));
  }
  function draw() {
    clear(chips).append(...S.shared.map((v) => h("button", { "aria-pressed": String(v.id === vmId), onclick: () => { vmId = v.id; load(); } }, v.name)));
    clear(film);
    for (let i = 0; i < 4; i++) {
      const s = snaps[i];
      if (!s) { film.append(h("div", { class: "slot empty" }, h("div", {}, icon("clock", 22), h("div", { style: { marginTop: "6px" } }, "Empty slot")))); continue; }
      film.append(h("div", { class: `slot ${s.damaged ? "" : s.protected ? "prot" : i === 0 ? "new" : ""}` }, h("div", { class: "row", style: { gap: "8px" } }, h("span", { class: `chip ${i === 0 ? "ice" : ""}` }, i === 0 ? "Newest" : `${i + 1} back`),
        s.damaged ? h("span", { class: "chip warn", title: "This restore point's saved data was lost (most likely when the disk filled up); it can't be rolled back to. It falls off the list on its own as newer points are made." }, icon("alert", 13), "Damaged") : s.protected ? h("span", { class: "chip admin" }, icon("lock", 13), "Locked") : null),
        h("div", { class: "t" }, ago(s.created)), h("div", { class: "hint" }, s.damaged ? "Damaged \u2014 cannot be used" : KIND[s.kind] || s.kind),
        s.damaged
          ? h("div", { class: "row", style: { gap: "8px" } }, h("button", { class: "btn sm ghost danger", onclick: () => removePoint(s) }, icon("trash", 15), "Delete"))
          : h("div", { class: "row", style: { gap: "8px" } }, h("button", { class: "btn sm primary", disabled: !!(job && job.status === "running"), onclick: () => restore(s, i) }, icon("rewind", 15), "Restore"), h("button", { class: "btn sm admin", title: s.protected ? "Allow this point to be replaced" : "Never discard this point", onclick: () => lock(s) }, icon(s.protected ? "unlock" : "lock", 15), s.protected ? "Unlock" : "Lock"))));
    }
  }
  async function check() {
    if (!vmId) return;
    const btn = el.querySelector("#check-points");
    if (btn) { btn.disabled = true; }
    try {
      snaps = (await api(`/api/vms/${vmId}/snapshots/check`, {})).snapshots;
      draw();
      const bad = snaps.filter((s) => s.damaged).length;
      toast(bad ? `${bad} damaged restore point${bad === 1 ? "" : "s"} found — delete ${bad === 1 ? "it" : "them"} to clear ${bad === 1 ? "it" : "them"}.` : "All restore points are healthy.", bad ? "info" : "ok", bad ? 7000 : 4000);
    } catch (e) { toast(e.message, "error"); }
    if (btn) { btn.disabled = false; }
  }
  async function removePoint(s) {
    if (!(await confirmDialog({ title: "Delete this damaged restore point?", danger: true, confirm: "Delete",
      message: "Its saved data was already lost, so it can't be rolled back to. Deleting it just clears it from the list. This cannot be undone." }))) return;
    try {
      await withAdmin("Deleting a restore point needs your admin password.", async (pw) => {
        await api(`/api/vms/${vmId}/snapshots/${s.id}/delete`, { admin_password: pw });
      });
      toast("Damaged restore point deleted.", "ok");
    } catch (e) { if (e && e.message) toast(e.message, "error"); return; }
    await load(); refreshExtra();
  }
  async function take() {
    if (!vmId) return;
    try { await api(`/api/vms/${vmId}/snapshots`, {}); await load(); refreshExtra(); toast("Restore point made.", "ok"); }
    catch (e) {
      if (!/protected/i.test(e.message)) return toast(e.message, "error");
      const m = modal({ title: "All four slots are full", kind: "admin", body: h("p", { class: "muted" }, "The oldest restore point is locked, so Yado One won't replace it by itself. You can unlock it, or let an admin override and discard that oldest point to make room."),
        actions: [{ label: "Cancel", kind: "ghost" }, { label: "Override…", kind: "admin", icon: "key", close: false, onclick: async () => { m.close(); try { await withAdmin("Discard the oldest locked restore point to make room.", async (pw) => { await api(`/api/vms/${vmId}/snapshots/override`, { admin_password: pw }); await load(); toast("Made room and saved a new restore point.", "ok"); }); } catch { /* shown */ } } }] });
    }
  }
  async function lock(s) {
    try { await withAdmin(s.protected ? "Allow this restore point to be replaced." : "Lock this restore point so it is never thrown away.", async (pw) => { await api(`/api/vms/${vmId}/snapshots/${s.id}/${s.protected ? "unprotect" : "protect"}`, { admin_password: pw }); await load(); }); } catch { /* shown */ }
  }
  async function restore(s, i) {
    const vm = S.vms.find((v) => v.id === vmId), running = S.active === vmId;
    if (!(await confirmDialog({ title: `Restore ${vm.name}?`, message: `Its disk goes back to ${ago(s.created)}${i ? ` (${i + 1} points back)` : ""}. Anything done since then is rolled back, but Yado One first saves a “Before a rollback” point so you can undo this. The page shows how far it has got and how long is left; a disk with many changes since then can take a while.${running ? " The machine will be suspended first." : ""}`, confirm: "Restore" }))) return;
    try {
      if (running) await suspendActive();
      job = (await api(`/api/vms/${vmId}/snapshots/${s.id}/rollback`, {})).job;
      await refreshCore();
      drawJob(); draw(); watch();
    } catch (e) { toast(e.message, "error"); }
  }
  load();
  return { el, update: () => { if (!vmId && S.shared.length) { vmId = S.shared[0].id; load(); } }, destroy() { dead = true; clearTimeout(timer); } };
}
