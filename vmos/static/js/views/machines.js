import { h, icon, fmtBytes, clear, modal } from "../dom.js";
import { S, refreshCore } from "../store.js";
import { toast } from "../dom.js";
import { downloadsPanel } from "../osPicker.js";
import { go } from "../nav.js";
import { thumb, menuButton, stateInfo, emptyState } from "./common.js";
import { api } from "../api.js";
import { askAdmin } from "../dom.js";
import { createMachineDialog, libraryDialog, openMachine, suspendActive, deleteMachine, machineSettingsDialog, installDoneDialog, OS_NAME } from "../actions.js";

export function mount() {
  const grid = h("div", { class: "grid gauto" });
  const cards = new Map();
  const empty = h("div", { class: "card" });
  const dl = downloadsPanel({ onDone: (j) => { refreshCore().catch(() => {}); toast(`${j.name} is ready. Press Start to run the installer.`, "info", 7000); } });
  const el = h("div", {}, h("div", { class: "page-head" }, h("div", { style: { flex: 1 } }, h("h1", {}, "Machines"), h("p", {}, "Each machine is a complete computer, sealed in an encrypted file. Only one is awake at a time.")),
    h("button", { class: "btn", onclick: libraryDialog }, icon("disc", 18), "Image library"), h("button", { class: "btn primary", id: "new-machine-btn", onclick: createMachineDialog }, icon("plus", 18), "New machine")), dl.el, grid, empty);

  function build(vm) {
    const t = thumb(vm), state = h("span", { class: "chip state" }), title = h("h3"), specs = h("div", { class: "specs" }), actions = h("div", { class: "row", style: { gap: "8px" } });
    const veil = h("div", { class: "veil" }, h("div", { class: "ring" }, icon("lock", 22)));
    const menu = menuButton([{ icon: "sliders", label: "Settings", onclick: () => machineSettingsDialog(cur) }, { icon: "rewind", label: "Restore points", onclick: () => { S.restoreVm = cur.id; go("restore"); } }, { icon: "folder", label: "File transfer", onclick: () => { S.transferVm = cur.id; go("transfer"); } },
      { icon: "key", label: "Recover with a code…", onclick: () => recoverDialog(cur) }, { icon: "trash", label: "Delete…", danger: true, onclick: () => deleteMachine(cur) }], "Machine menu");
    const disc = h("div", { class: "discbar" });
    const root = h("div", { class: "mcard" }, h("div", { class: "thumb" }, t.img, veil, h("div", { class: "state" }, state)), h("div", { class: "mbody" }, h("div", { class: "row", style: { flexWrap: "nowrap" } }, title, h("span", { class: "spacer" }), menu), specs, disc, actions));
    let cur = vm;
    function update(v) {
      cur = v; const si = stateInfo(v, S.active);
      menu.querySelectorAll("[role=menuitem]").forEach((b) => { if (b.textContent === "File transfer") b.style.display = v.private ? "none" : ""; });   // a person's private machine is not browsed by the operator
      root.classList.toggle("lit", v.id === S.active);
      state.className = `chip ${si.cls}`; clear(state).append(h("span", { class: `dot ${si.dot}` }), si.t);
      title.textContent = v.name; t.img.alt = `Screen of ${v.name}`;
      clear(specs).append(h("span", {}, `${v.cpus} CPU${v.cpus > 1 ? "s" : ""}`), h("span", {}, `${(v.mem / 1024).toFixed(1)} GB memory`), h("span", {}, fmtBytes(v.size)), h("span", {}, OS_NAME[v.profile || "virtio"].split(" &")[0]), v.template ? h("span", { class: "chip ice", title: "New people get a copy of this machine" }, icon("box", 13), `Template: ${v.template_label}`) : null);
      clear(disc);
      if (v.has_cdrom) disc.append(icon("disc", 15), h("span", { style: { flex: 1 } }, "Install disc attached"), h("button", { class: "btn sm", title: "Press this when the new system has finished installing", onclick: () => installDoneDialog(cur) }, "Installation finished…"));
      disc.style.display = v.has_cdrom ? "" : "none";
      clear(actions);
      if (v.private) {
        state.className = `chip ${v.id === S.active ? "lit" : "ice"}`; clear(state).append(icon("lock", 13), v.id === S.active ? "In use" : "Private");
        actions.append(h("span", { class: "hint", style: { display: "flex", gap: "6px", alignItems: "center" } }, icon("lock", 14), `Private to ${v.owners.join(", ")}. They open it by signing in at the portal.`));
      } else if (v.id === S.active) actions.append(h("button", { class: "btn lit", onclick: () => go("console") }, icon("monitor", 17), "Open screen"), h("button", { class: "btn", onclick: suspendActive }, icon("pause", 16), "Suspend"));
      else actions.append(h("button", { class: "btn primary", onclick: () => openMachine(v) }, icon("play", 16), v.state === "suspended" ? "Resume" : "Start"));
      t.reload();
    }
    update(vm);
    return { root, update, destroy: () => { t.stop(); menu.destroy(); } };
  }
  async function recoverDialog(vm) {
    if (!vm.private) return toast("This machine isn't private, so there is nothing to recover.", "info");
    if (!vm.recovery) return toast("This machine was made without a recovery code, so only its owner can open it.", "error", 7000);
    let people = []; try { people = (await api("/api/users")).users.filter((u) => !u.disabled); } catch (e) { return toast(e.message, "error"); }
    if (!people.length) return toast("Add a person first, then give the machine to them.", "info");
    const code = h("input", { class: "input", placeholder: "XXXXXXXX-XXXXXXXX-…", autocomplete: "off", style: { fontFamily: "var(--mono)" } });
    const who = h("select", { class: "input" }, people.map((u) => h("option", { value: u.id }, u.name)));
    const m = modal({ title: `Recover “${vm.name}”`, kind: "admin", body: [h("p", { class: "muted", style: { marginBottom: "12px" } }, "The recovery code opens the machine's key, and you choose who it is given to. This is recorded in the audit log."),
      h("div", { class: "field" }, h("label", {}, "Recovery code"), code), h("div", { class: "field" }, h("label", {}, "Give access to"), who)],
      actions: [{ label: "Cancel", kind: "ghost" }, { label: "Recover", kind: "admin", icon: "key", close: false, onclick: async () => {
        const pw = await askAdmin("Giving someone access to a private machine needs your admin password."); if (!pw) return;
        try { await api(`/api/vms/${vm.id}/recover`, { code: code.value, user: who.value, admin_password: pw }); m.close("ok"); toast("Done. They can open it by signing in.", "ok"); await refreshCore(); } catch (e) { toast(e.message, "error"); } } }] });
  }
  function draw() {
    const ids = new Set(S.vms.map((v) => v.id));
    for (const [id, c] of cards) if (!ids.has(id)) { c.root.remove(); c.destroy(); cards.delete(id); }
    for (const v of S.vms) { let c = cards.get(v.id); if (!c) { c = build(v); cards.set(v.id, c); } else c.update(v); grid.append(c.root); }   // append keeps order, DOM nodes persist so CSS transitions play
    empty.style.display = S.vms.length ? "none" : "";
    if (!S.vms.length && !empty.firstChild) empty.append(emptyState("cube", "No machines yet", "Create one from an installer (ISO) or import a disk you already have.", h("button", { class: "btn primary", onclick: createMachineDialog }, icon("plus", 18), "Create your first machine")));
  }
  draw();
  return { el, update: draw, destroy: () => { dl.destroy(); cards.forEach((c) => c.destroy()); } };
}
