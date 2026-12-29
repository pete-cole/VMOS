import { h, icon, fmtBytes, clear, modal } from "../dom.js";
import { S, refreshCore } from "../store.js";
import { toast } from "../dom.js";
import { downloadsPanel } from "../osPicker.js";
import { go } from "../nav.js";
import { thumb, menuButton, stateInfo, emptyState, recoveryBox } from "./common.js";
import { api, mode } from "../api.js";
import { askAdmin, confirmDialog } from "../dom.js";
import { capacityPanel } from "./capacity.js";
import { madeNote, countdown } from "../previewnote.js";
import { createMachineDialog, libraryDialog, openMachine, suspendActive, shutdownActive, deleteMachine, machineSettingsDialog, improvedDisplayDialog, addDriversDiskDialog, installDoneDialog, OS_NAME } from "../actions.js";

export function mount() {
  const grid = h("div", { class: "grid gauto" });
  const cards = new Map();
  const empty = h("div", { class: "card" });
  const cap = capacityPanel();
  const dl = downloadsPanel({ onDone: (j) => { refreshCore().catch(() => {}); toast(`${j.name} is ready. Press Start to run the installer.`, "info", 7000); } });
  const introText = () => `Each machine is a complete computer, sealed in an encrypted file. ${S.several ? "Several can be awake at once, as long as the server has room for them." : "Only one is awake at a time."}`;
  const intro = h("p", {}, introText());
  const el = h("div", {}, h("div", { class: "page-head" }, h("div", { style: { flex: 1 } }, h("h1", {}, "Machines"), intro),
    mode.preview ? null : h("button", { class: "btn", onclick: libraryDialog }, icon("disc", 18), "Image library"), h("button", { class: "btn primary", id: "new-machine-btn", onclick: createMachineDialog }, icon("plus", 18), "New machine")), mode.preview ? madeNote(S.madeMinutes) : null, cap.el, dl.el, grid, empty);

  function build(vm) {
    const t = thumb(vm), state = h("span", { class: "chip state" }), title = h("h3"), specs = h("div", { class: "specs" }), actions = h("div", { class: "row", style: { gap: "8px" } });
    const veil = h("div", { class: "veil" }, h("div", { class: "ring" }, icon("lock", 22)));
    const menu = menuButton([{ icon: "sliders", label: "Settings", onclick: () => machineSettingsDialog(cur) }, { icon: "rewind", label: "Restore points", onclick: () => { S.restoreVm = cur.id; go("restore"); } }, { icon: "folder", label: "File transfer", onclick: () => { S.transferVm = cur.id; go("transfer"); } },
      { icon: "user", label: "Assign to a person…", onclick: () => assignDialog(cur) }, { icon: "share", label: "Assign to Preview…", onclick: () => givePreviewDialog(cur) }, { icon: "rewind", label: "Take back from Preview", onclick: () => takePreviewDialog(cur) },
      { icon: "terminal", label: "What QEMU said…", onclick: () => qemuLogDialog(cur) },
      { icon: "key", label: "Recover with a code…", onclick: () => recoverDialog(cur) }, { icon: "trash", label: "Delete…", danger: true, onclick: () => deleteMachine(cur) }], "Machine menu");
    const disc = h("div", { class: "discbar" }), drv = h("div", { class: "discbar" });
    const root = h("div", { class: "mcard" }, h("div", { class: "thumb" }, t.img, veil, h("div", { class: "state" }, state)), h("div", { class: "mbody" }, h("div", { class: "row", style: { flexWrap: "nowrap" } }, title, h("span", { class: "spacer" }), menu), specs, disc, drv, actions));
    let cur = vm;
    function update(v) {
      cur = v; const si = stateInfo(v, S.active);
      menu.pop.querySelectorAll("[role=menuitem]").forEach((b) => {
        if (b.textContent === "File transfer") b.style.display = v.private ? "none" : "";
        if (b.textContent === "Assign to a person…") b.style.display = v.private || v.template || mode.preview || v.preview_until ? "none" : "";          // already someone's, or shared on purpose
        if (b.textContent === "Assign to Preview…") b.style.display = v.private || v.template || v.domain || v.given_to_preview || v.preview_until || mode.preview || !S.previewPerson.exists ? "none" : "";
        if (b.textContent === "Take back from Preview") b.style.display = v.given_to_preview && !mode.preview ? "" : "none";
        if (b.textContent === "Recover with a code…") b.style.display = v.private ? "" : "none";
      });   // a person's private machine is not browsed by the operator
      const up = S.awake.includes(v.id);
      root.classList.toggle("lit", up);
      state.className = `chip ${si.cls}`; clear(state).append(h("span", { class: `dot ${si.dot}` }), si.t);
      title.textContent = v.name; t.img.alt = `Screen of ${v.name}`;
      clear(specs).append(h("span", {}, `${v.cpus} CPU${v.cpus > 1 ? "s" : ""}`), h("span", {}, `${(v.mem / 1024).toFixed(1)} GB memory`), h("span", {}, fmtBytes(v.size)), h("span", {}, OS_NAME[v.profile || "virtio"].split(" &")[0]), v.template ? h("span", { class: "chip ice", title: "New people get a copy of this machine" }, icon("box", 13), `Template: ${v.template_label}`) : null, v.made_from ? h("span", { class: "chip ice", title: "This machine was made from a template on the Templates page" }, icon("box", 13), `Made from ${v.made_from}`) : null);
      if (v.given_to_preview) specs.append(h("span", { class: "chip ice", title: "Visitors who sign in as Preview can use this machine. It is still yours: you can open, back up and restore it. Take it back from the machine menu." }, "Given to Preview"));
      if (v.preview_until) specs.append(countdown(v.preview_until, S.clock));
      if (v.preview_until && !mode.preview) specs.append(h("span", { class: "chip ice", title: "A Public Preview visitor made this machine for themselves. No other visitor can see it." }, `Made by ${v.preview_by || "a visitor"}`));
      if (v.preview_held) specs.append(h("span", { class: "chip warn", title: v.preview_held }, mode.preview ? "Being cleaned" : "Closed to visitors"));
      if (v.offline) specs.append(h("span", { class: "chip warn", title: "This machine has no network at all. Change it in the machine's settings." }, "No network"));
      if (v.db_maint) {                                          // a database that belongs to this machine is being looked after (Databases page): quick leaves the app running, full closes the database to it
        const m = v.db_maint, full = m.level === "full";
        specs.append(h("a", { class: `chip ${m.state === "stuck" ? "bad" : "warn"}`, href: "#/databases", title: m.state === "stuck" ? `The database “${m.db}” could not be opened again after its maintenance. Open the Databases page.` : full ? `The database “${m.db}” is closed to this machine while it is looked after. Its program should be in its own maintenance mode until this chip goes away.` : `The database “${m.db}” is being looked after. This machine keeps working.` },
          m.state === "stuck" ? "Database still closed" : full ? "Database in maintenance" : "Database check"));
      }
      clear(disc);
      if (v.has_cdrom) disc.append(icon("disc", 15), h("span", { style: { flex: 1 } }, "Install disc attached"), mode.preview && !v.preview_until ? null : h("button", { class: "btn sm", title: "Press this when the new system has finished installing", onclick: () => installDoneDialog(cur) }, "Installation finished…"));
      disc.style.display = v.has_cdrom ? "" : "none";
      clear(drv);                                                 // Windows: the Drivers Disk is an extra CD drive that installs itself; once it has run the display can be switched to one that resizes
      if (v.drivers) {
        drv.append(icon("disc", 15), h("span", { style: { flex: 1 } }, v.display === "virtio" ? "Drivers Disk attached · improved display on" : v.has_cdrom ? "Drivers Disk attached: Yado One adds the drivers while Windows sets up" : "Drivers Disk attached"));
        if (v.display !== "virtio" && !v.has_cdrom) drv.append(h("button", { class: "btn sm", title: "Lets Windows change the screen size. Needs the drivers from the Drivers Disk.", onclick: () => improvedDisplayDialog(cur) }, "Improved display…"));
        drv.style.display = "";
      } else if (v.profile === "compat" && !v.has_cdrom && !mode.preview) {
        drv.append(icon("disc", 15), h("span", { style: { flex: 1 } }, "No Drivers Disk attached"),
          h("button", { class: "btn sm", title: "One disc with every Windows driver (display, storage, network) and a one-click installer. The machine needs to be off for a moment to attach it.", onclick: () => addDriversDiskDialog(cur) }, "Add Drivers Disk"));
        drv.style.display = "";
      } else {
        drv.style.display = "none";
      }
      clear(actions);
      if (v.assigning) {
        state.className = "chip ice"; clear(state).append(icon("lock", 13), "Handing over");
        actions.append(h("span", { class: "hint", style: { display: "flex", gap: "6px", alignItems: "center" } }, icon("lock", 14), `Being sealed for ${v.assigning.to}: ${v.assigning.pct}%. It cannot be started until this finishes.`));
      } else if (v.private) {
        state.className = `chip ${up ? "lit" : "ice"}`; clear(state).append(icon("lock", 13), up ? "In use" : "Private");
        actions.append(h("span", { class: "hint", style: { display: "flex", gap: "6px", alignItems: "center" } }, icon("lock", 14), `Private to ${v.owners.join(", ")}. They open it by signing in at the portal.`));
      } else if (up) actions.append(h("button", { class: "btn lit", onclick: () => (v.id === S.active ? go("console") : openMachine(cur)) }, icon("monitor", 17), "Open screen"), h("button", { class: "btn", onclick: () => suspendActive(cur) }, icon("pause", 16), "Suspend"),
        ...(S.awake.length > 1 ? [h("button", { class: "btn", title: "Press its power button: it closes its programs and switches off cleanly", onclick: () => shutdownActive(cur) }, icon("power", 16), "Shut down")] : []));
      else actions.append(h("button", { class: "btn primary", onclick: () => openMachine(v) }, icon("play", 16), v.state === "suspended" ? "Resume" : "Start"));
      t.reload();
    }
    update(vm);
    return { root, update, destroy: () => { t.stop(); menu.destroy(); } };
  }
  async function recoverDialog(vm) {
    if (!vm.private) return toast("This machine isn't private, so there is nothing to recover.", "info");
    if (!vm.recovery) return toast("This machine was made without a recovery code, so only its owner can open it.", "error", 7000);
    let people = []; try { people = (mode.preview ? { users: [mode.self] } : await api("/api/users")).users.filter((u) => !u.disabled); } catch (e) { return toast(e.message, "error"); }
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
    if (!S.vms.length && !empty.firstChild) empty.append(emptyState("cube", "No machines yet", mode.preview ? "Create one from an installer in the library, or start empty." : "Create one from an installer (ISO) or import a disk you already have.", h("button", { class: "btn primary", onclick: createMachineDialog }, icon("plus", 18), "Create your first machine")));
  }
  draw();
  return { el, update: () => { intro.textContent = introText(); draw(); }, destroy: () => { cap.destroy(); dl.destroy(); cards.forEach((c) => c.destroy()); } };
}

/** Share one of your machines with the Public Preview person. It stays yours (not sealed): Preview opens it from the portal, and cannot delete it. */
export async function givePreviewDialog(vm) {
  if (!S.previewPerson.exists) return toast("Turn the Public Preview on first (Developers page), then give it a machine.", "info", 7000);
  const ok = await confirmDialog({ title: `Assign “${vm.name}” to Preview?`, confirm: "Assign to Preview",
    message: "Visitors who sign in as Preview will see this machine, start it and use it, and anything they do inside it stays in it. It is still yours: you can open, back up and restore it, and take it back at any time. They cannot delete it, give it away or remove its restore points. Revert all Previewer changes leaves it alone, so roll it back from Restore points when you want it as it was." });
  if (!ok) return;
  const pw = await askAdmin("Giving a machine to Preview needs your admin password."); if (!pw) return;
  try { await api(`/api/vms/${vm.id}/preview`, { admin_password: pw }); toast(`“${vm.name}” is now Preview's machine. Visitors find it when they sign in at the portal.`, "ok", 7000); await refreshCore(); } catch (e) { toast(e.message, "error", 8000); }
}

export async function takePreviewDialog(vm) {
  const ok = await confirmDialog({ title: `Take “${vm.name}” back from Preview?`, confirm: "Take it back", danger: true,
    message: "Whoever is signed in as Preview is signed out, and the machine goes to sleep if it was awake. Nothing inside the machine changes." });
  if (!ok) return;
  const pw = await askAdmin("Taking a machine back from Preview needs your admin password."); if (!pw) return;
  try { const r = await api(`/api/vms/${vm.id}/preview/take`, { admin_password: pw }); toast(r.signed_out ? `“${vm.name}” is yours again. ${r.signed_out} visitor${r.signed_out === 1 ? " was" : "s were"} signed out.` : `“${vm.name}” is yours again.`, "ok", 7000); await refreshCore(); } catch (e) { toast(e.message, "error", 8000); }
}

/** What QEMU itself said when this machine last started -- useful when the machine runs fine overall but something it was given (a disc, a volume) never
 * actually showed up inside it: that device's own complaint lands here, not anywhere else the console shows. */
export async function qemuLogDialog(vm) {
  let log; try { log = (await api(`/api/vms/${vm.id}/qemu-log`)).log; } catch (e) { return toast(e.message, "error"); }
  modal({ title: `“${vm.name}”: what QEMU itself said`, wide: true, body: h("pre", { class: "dv-log" }, log || "(nothing yet -- this machine has never started)"), actions: [{ label: "Close", kind: "primary", value: "ok" }] });
}

/** Give a machine to a local account: seals it under a key only that person holds. (A machine of the domain goes to a domain user instead, from the Directory page.) */
export async function assignDialog(vm, preselect) {
  if (vm.domain) { toast(`This machine is the domain computer ${vm.domain}. Only domain users are given it: choose Users and groups in Directory Services and assign one there.`, "info", 9000); return go("directory"); }
  if (vm.private) return toast("This machine already belongs to a person. Only they can open it.", "info", 6000);
  if (vm.template) return toast("This machine is a template, shared on purpose. Take it off the template list first.", "info", 6000);
  if (S.awake.includes(vm.id)) return toast("Switch the machine off first: shut it down from inside, or use Power off. Then assign it.", "error", 8000);
  if (vm.state === "suspended") return toast("The machine is frozen, and a frozen machine keeps its memory. Start it, shut it down completely, then assign it.", "error", 9000);
  let people = []; try { people = (mode.preview ? { users: [mode.self] } : await api("/api/users")).users.filter((u) => !u.disabled); } catch (e) { return toast(e.message, "error"); }
  if (!people.length) return toast("Add a local account first (Directory, then Users and groups), then come back and assign the machine to them.", "info", 7000);
  const who = h("select", { class: "input", id: "assign-who" }, people.map((u) => h("option", { value: u.id }, u.display && u.display !== u.name ? `${u.display} (${u.name})` : u.name)));
  if (preselect) who.value = preselect;
  const rec = h("input", { type: "checkbox", id: "assign-rec", checked: !mode.preview });          // the Public Preview is given no recovery code
  const bar = h("div", { class: "meter", role: "progressbar", "aria-valuemin": 0, "aria-valuemax": 100, style: { display: "none", margin: "12px 0" } }, h("i", { style: { width: "0%" } }));
  const status = h("p", { class: "muted", style: { display: "none" } });
  const out = h("div");
  const m = modal({ title: `Assign “${vm.name}” to a person`, kind: "admin", body: [
    h("p", { class: "muted", style: { marginBottom: "10px" } }, "Set the machine up first, as you like. When you assign it, Yado One seals its disk and restore points under a new key that only this person holds."),
    h("div", { class: "field" }, h("label", { for: "assign-who" }, "Assign to"), who),
    mode.preview ? null : h("label", { class: "check", style: { display: "flex", gap: "8px", alignItems: "center", margin: "6px 0 12px" } }, rec, "Also make a one-time recovery code"),
    h("div", { class: "chip warn", style: { whiteSpace: "normal", borderRadius: "14px", padding: "10px 12px", display: "block" } }, icon("alert", 15),
      " After this you cannot open, watch, search, copy files to or from, or back up the machine, and Yado One cannot take it back. Only the person can open it, by signing in at the portal. Without a recovery code, it is lost for good if they forget their password. Take any backup you want first."),
    status, bar, out], closable: false, actions: [{ label: "Cancel", kind: "ghost" }, { label: "Assign", kind: "admin", icon: "lock", close: false, onclick: async (e, mm) => {
      const pw = await askAdmin("Handing a machine to a person needs your admin password."); if (!pw) return false;
      let j; try { j = await api(`/api/vms/${vm.id}/assign`, { user: who.value, recovery: rec.checked, admin_password: pw }); } catch (er) { toast(er.message, "error", 8000); return false; }
      const name = who.options[who.selectedIndex].textContent;
      mm.setActions([]); who.disabled = rec.disabled = true;
      status.style.display = bar.style.display = ""; status.textContent = `Sealing “${vm.name}” for ${name}. This can take a few minutes for a large disk. Keep this window open.`;
      for (;;) {
        await new Promise((r) => setTimeout(r, 1200));
        try { j = await api(`/api/vms/${vm.id}/assign`); } catch (er) { if (er.status === 401) return; continue; }
        bar.firstChild.style.width = `${j.pct}%`; bar.setAttribute("aria-valuenow", j.pct);
        if (j.status !== "copying") break;
      }
      bar.style.display = "none";
      if (j.status === "error") { status.textContent = ""; out.append(h("p", { class: "chip bad", style: { whiteSpace: "normal", borderRadius: "14px", padding: "10px 12px" } }, icon("alert", 15), " " + j.error)); mm.setActions([{ label: "Close", kind: "ghost" }]); return false; }
      status.textContent = `Done. “${vm.name}” now belongs to ${name}. They open it by signing in at the portal.`;
      if (j.recovery_code) out.append(recoveryBox(j.recovery_code));
      mm.setActions([{ label: "Done", kind: "primary" }]); await refreshCore().catch(() => {}); return false;
    } }] });
  m.done.then(() => { api(`/api/vms/${vm.id}/assign`, undefined, "DELETE").catch(() => {}); refreshCore().catch(() => {}); });
}
