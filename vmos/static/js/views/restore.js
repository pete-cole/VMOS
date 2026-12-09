import { h, icon, toast, modal, confirmDialog, clear, ago } from "../dom.js";
import { api } from "../api.js";
import { S, refreshCore, refreshExtra } from "../store.js";
import { emptyState } from "./common.js";
import { withAdmin, suspendActive } from "../actions.js";

const KIND = { auto: "Automatic", manual: "Yours", "pre-restore": "Before a rollback" };
export function mount() {
  let vmId = S.restoreVm && S.shared.find((v) => v.id === S.restoreVm) ? S.restoreVm : (S.shared.find((v) => v.id === S.active)?.id || S.shared[0]?.id), snaps = [];
  delete S.restoreVm;
  const chips = h("div", { class: "seg" }), film = h("div", { class: "film" }), head = h("div");
  const el = h("div", {}, h("div", { class: "page-head" }, h("div", { style: { flex: 1 } }, h("h1", {}, "Restore points"), h("p", {}, "A rewind button for each machine. VMOS keeps the four most recent, and you can lock any of them so it is never thrown away.")),
    h("button", { class: "btn primary", id: "take-point", onclick: take }, icon("plus", 18), "Make a restore point")), chips, h("div", { style: { height: "16px" } }), film,
    h("div", { class: "card", style: { marginTop: "10px" } }, h("h3", {}, "How this works"), h("p", { class: "muted", style: { marginTop: "6px" } }, "Restoring puts the machine's disk back exactly as it was at that moment. Before it does, VMOS makes a “Before a rollback” point, so you can undo the undo. A machine restored this way starts fresh (it boots from its disk) rather than continuing from frozen memory.")));
  async function load() {
    if (!vmId) { clear(film).append(emptyState("rewind", "No machines yet", "Create a machine first.")); return; }
    try { snaps = (await api(`/api/vms/${vmId}/snapshots`)).snapshots; } catch (e) { toast(e.message, "error"); snaps = []; }
    draw();
  }
  function draw() {
    clear(chips).append(...S.shared.map((v) => h("button", { "aria-pressed": String(v.id === vmId), onclick: () => { vmId = v.id; load(); } }, v.name)));
    clear(film);
    for (let i = 0; i < 4; i++) {
      const s = snaps[i];
      if (!s) { film.append(h("div", { class: "slot empty" }, h("div", {}, icon("clock", 22), h("div", { style: { marginTop: "6px" } }, "Empty slot")))); continue; }
      film.append(h("div", { class: `slot ${s.protected ? "prot" : i === 0 ? "new" : ""}` }, h("div", { class: "row", style: { gap: "8px" } }, h("span", { class: `chip ${i === 0 ? "ice" : ""}` }, i === 0 ? "Newest" : `${i + 1} back`), s.protected ? h("span", { class: "chip admin" }, icon("lock", 13), "Locked") : null),
        h("div", { class: "t" }, ago(s.created)), h("div", { class: "hint" }, KIND[s.kind] || s.kind),
        h("div", { class: "row", style: { gap: "8px" } }, h("button", { class: "btn sm primary", onclick: () => restore(s, i) }, icon("rewind", 15), "Restore"), h("button", { class: "btn sm admin", title: s.protected ? "Allow this point to be replaced" : "Never discard this point", onclick: () => lock(s) }, icon(s.protected ? "unlock" : "lock", 15), s.protected ? "Unlock" : "Lock"))));
    }
  }
  async function take() {
    if (!vmId) return;
    try { await api(`/api/vms/${vmId}/snapshots`, {}); await load(); refreshExtra(); toast("Restore point made.", "ok"); }
    catch (e) {
      if (!/protected/i.test(e.message)) return toast(e.message, "error");
      const m = modal({ title: "All four slots are full", kind: "admin", body: h("p", { class: "muted" }, "The oldest restore point is locked, so VMOS won't replace it by itself. You can unlock it, or let an admin override and discard that oldest point to make room."),
        actions: [{ label: "Cancel", kind: "ghost" }, { label: "Override…", kind: "admin", icon: "key", close: false, onclick: async () => { m.close(); try { await withAdmin("Discard the oldest locked restore point to make room.", async (pw) => { await api(`/api/vms/${vmId}/snapshots/override`, { admin_password: pw }); await load(); toast("Made room and saved a new restore point.", "ok"); }); } catch { /* shown */ } } }] });
    }
  }
  async function lock(s) {
    try { await withAdmin(s.protected ? "Allow this restore point to be replaced." : "Lock this restore point so it is never thrown away.", async (pw) => { await api(`/api/vms/${vmId}/snapshots/${s.id}/${s.protected ? "unprotect" : "protect"}`, { admin_password: pw }); await load(); }); } catch { /* shown */ }
  }
  async function restore(s, i) {
    const vm = S.vms.find((v) => v.id === vmId), running = S.active === vmId;
    if (!(await confirmDialog({ title: `Restore ${vm.name}?`, message: `Its disk goes back to ${ago(s.created)}${i ? ` (${i + 1} points back)` : ""}. Anything done since then is rolled back, but VMOS first saves a “Before a rollback” point so you can undo this.${running ? " The machine will be suspended first." : ""}`, confirm: "Restore" }))) return;
    try { if (running) await suspendActive(); const r = await api(`/api/vms/${vmId}/snapshots/${s.id}/restore`, {}); await refreshCore(); await load(); toast(`Restored in ${r.seconds} s. Start the machine to continue from that moment.`, "ok", 6500); }
    catch (e) { toast(e.message, "error"); }
  }
  load();
  return { el, update: () => { if (!vmId && S.shared.length) { vmId = S.shared[0].id; load(); } }, destroy() {} };
}
