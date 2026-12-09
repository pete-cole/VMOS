import { h, icon, fmtBytes, clear } from "../dom.js";
import { S, refreshCore } from "../store.js";
import { toast } from "../dom.js";
import { downloadsPanel } from "../osPicker.js";
import { go } from "../nav.js";
import { thumb, menuButton, stateInfo, emptyState } from "./common.js";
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
    const menu = menuButton([{ icon: "sliders", label: "Settings", onclick: () => machineSettingsDialog(cur) }, { icon: "rewind", label: "Restore points", onclick: () => { S.restoreVm = cur.id; go("restore"); } }, { icon: "trash", label: "Delete…", danger: true, onclick: () => deleteMachine(cur) }], "Machine menu");
    const disc = h("div", { class: "discbar" });
    const root = h("div", { class: "mcard" }, h("div", { class: "thumb" }, t.img, veil, h("div", { class: "state" }, state)), h("div", { class: "mbody" }, h("div", { class: "row", style: { flexWrap: "nowrap" } }, title, h("span", { class: "spacer" }), menu), specs, disc, actions));
    let cur = vm;
    function update(v) {
      cur = v; const si = stateInfo(v, S.active);
      root.classList.toggle("lit", v.id === S.active);
      state.className = `chip ${si.cls}`; clear(state).append(h("span", { class: `dot ${si.dot}` }), si.t);
      title.textContent = v.name; t.img.alt = `Screen of ${v.name}`;
      clear(specs).append(h("span", {}, `${v.cpus} CPU${v.cpus > 1 ? "s" : ""}`), h("span", {}, `${(v.mem / 1024).toFixed(1)} GB memory`), h("span", {}, fmtBytes(v.size)), h("span", {}, OS_NAME[v.profile || "virtio"].split(" &")[0]));
      clear(disc);
      if (v.has_cdrom) disc.append(icon("disc", 15), h("span", { style: { flex: 1 } }, "Install disc attached"), h("button", { class: "btn sm", title: "Press this when the new system has finished installing", onclick: () => installDoneDialog(cur) }, "Installation finished…"));
      disc.style.display = v.has_cdrom ? "" : "none";
      clear(actions);
      if (v.id === S.active) actions.append(h("button", { class: "btn lit", onclick: () => go("console") }, icon("monitor", 17), "Open screen"), h("button", { class: "btn", onclick: suspendActive }, icon("pause", 16), "Suspend"));
      else actions.append(h("button", { class: "btn primary", onclick: () => openMachine(v) }, icon("play", 16), v.state === "suspended" ? "Resume" : "Start"));
      t.reload();
    }
    update(vm);
    return { root, update, destroy: () => { t.stop(); menu.destroy(); } };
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
