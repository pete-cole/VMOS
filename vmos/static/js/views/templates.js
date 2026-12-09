import { h, icon, toast, modal, clear, askAdmin, confirmDialog, fmtBytes } from "../dom.js";
import { api } from "../api.js";
import { S, refreshCore } from "../store.js";
import { go } from "../nav.js";
import { createMachineDialog } from "../actions.js";
import { emptyState } from "./common.js";

export function mount() {
  const list = h("div", { class: "grid gauto" });
  let tpls = [];
  const how = h("ol", { class: "steps", style: { paddingLeft: "20px", display: "grid", gap: "6px" } },
    h("li", {}, "Create an OS: ", h("b", {}, "Machines → New machine"), ", pick the system and start it (the OS list downloads the installer for you)."),
    h("li", {}, "Install it, then install the software and settings everyone in a role should start with. Remove anything personal."),
    h("li", {}, "Press ", h("b", {}, "Installation finished"), " on the machine, then shut it down from inside (a template must be switched off)."),
    h("li", {}, "Come back here and ", h("b", {}, "Make a template"), " from it."),
    h("li", {}, "On ", h("b", {}, "Roles"), ", choose it as the machine to build. New people get their own sealed copy when they first sign in."));
  const el = h("div", {}, h("div", { class: "page-head" }, h("div", { style: { flex: 1 } }, h("h1", {}, "Templates"),
      h("p", {}, "A template is a finished, switched-off machine: the operating system installed and the software ready. Each new person gets a full copy, re-encrypted under a key only they hold. Changing a template later does not change copies that were already made.")),
    h("button", { class: "btn", onclick: createMachineDialog }, icon("disc", 18), "New OS machine"), h("button", { class: "btn primary", onclick: makeDialog }, icon("plus", 18), "Make a template")),
    h("div", { class: "card", style: { marginBottom: "16px" } }, h("b", {}, "Making an operating system a template"), how), list);

  async function makeDialog() {
    await refreshCore().catch(() => {});
    const ok = S.vms.filter((v) => !v.private && !v.template && !v.has_cdrom && v.id !== S.active && v.state !== "suspended");
    if (!ok.length) return toast("No machine is ready. It must be switched off, finished installing, and not private. Create one from New OS machine.", "info", 8000);
    const vm = h("select", { class: "input" }, ok.map((v) => h("option", { value: v.id }, `${v.name} · ${fmtBytes(v.size)}`))), label = h("input", { class: "input", maxlength: 60, "aria-label": "Template name" }), note = h("input", { class: "input", maxlength: 200, "aria-label": "Note" });
    const fill = () => { label.value = S.vms.find((v) => v.id === vm.value)?.name || ""; }; vm.onchange = fill; fill();
    const m = modal({ title: "Make a template", kind: "admin", body: [
      h("div", { class: "field" }, h("label", {}, "Machine"), vm), h("div", { class: "field" }, h("label", {}, "Template name"), label), h("div", { class: "field" }, h("label", {}, "Note (optional)"), note, h("span", { class: "hint" }, "For example: Mint 22 with browser and office suite.")),
      h("div", { class: "chip warn", style: { whiteSpace: "normal", borderRadius: "14px", padding: "10px 12px" } }, icon("alert", 15), "Everything on this machine's disk is copied to every person who gets it: files, saved passwords, browser history. Remove anything personal first.")],
      actions: [{ label: "Cancel", kind: "ghost" }, { label: "Make template", kind: "admin", icon: "check", close: false, onclick: async () => {
        const apw = await askAdmin("Making a template needs your admin password."); if (!apw) return;
        try { await api("/api/templates", { vm: vm.value, label: label.value, note: note.value, admin_password: apw }); m.close("ok"); toast("Template made. Choose it on the Roles screen.", "ok", 6000); await refreshCore().catch(() => {}); load(); } catch (e) { toast(e.message, "error"); } } }] });
  }
  async function drop(t) {
    if (!(await confirmDialog({ title: `Stop using ${t.label} as a template?`, message: "The machine itself stays on the Machines screen. People who already have a copy keep theirs.", confirm: "Remove template", danger: true }))) return;
    const apw = await askAdmin("Removing a template needs your admin password."); if (!apw) return;
    try { await api(`/api/templates/${t.vm_id}/delete`, { admin_password: apw }); toast("Template removed.", "ok"); await refreshCore().catch(() => {}); load(); } catch (e) { toast(e.message, "error"); }
  }
  async function load() {
    try { tpls = (await api("/api/templates")).templates; } catch { return; }
    clear(list);
    if (!tpls.length) return list.append(h("div", { class: "card", style: { gridColumn: "1 / -1" } }, emptyState("box", "No templates yet", "Follow the steps above, then make your first template.", h("button", { class: "btn primary", onclick: makeDialog }, icon("plus", 18), "Make a template"))));
    for (const t of tpls) list.append(h("div", { class: "card" }, h("div", { class: "row", style: { flexWrap: "nowrap" } }, icon("box", 22), h("h3", { style: { flex: 1 } }, t.label), t.busy ? h("span", { class: "chip warn" }, "In use") : null),
      h("div", { class: "hint" }, `${t.vm_name} · ${fmtBytes(t.size)} disk · ${(t.mem / 1024).toFixed(1)} GB memory · ${t.cpus} CPU${t.cpus > 1 ? "s" : ""}`),
      t.note ? h("p", { class: "muted", style: { margin: "8px 0 0" } }, t.note) : null,
      h("div", { class: "hint", style: { marginTop: "8px" } }, h("b", {}, "Used by: "), t.roles.length ? t.roles.join(", ") : "no role yet"),
      h("div", { class: "row", style: { marginTop: "14px", justifyContent: "flex-end" } }, h("button", { class: "btn sm", onclick: () => go("roles") }, "Roles"), h("button", { class: "btn sm danger", onclick: () => drop(t) }, "Remove template"))));
  }
  load(); const t = setInterval(() => !document.hidden && load(), 5000);
  return { el, update() {}, destroy: () => clearInterval(t) };
}
