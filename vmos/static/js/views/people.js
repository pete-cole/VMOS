import { h, icon, toast, modal, clear, askAdmin, confirmDialog, copyText } from "../dom.js";
import { api } from "../api.js";
import { emptyState } from "./common.js";

const ROLE = { user: ["Person", "Reaches only the machines made for them."], auditor: ["Auditor", "Recorded now; will read the audit trail in a later release."], admin: ["Administrator", "Recorded now; will manage people from the portal in a later release."] };

export function mount() {
  const url = `${location.origin}/portal`;
  const sess = h("div", { class: "stack", style: { gap: "8px" } }), tbl = h("div", { class: "stack", style: { gap: "10px" } });
  const el = h("div", {}, h("div", { class: "page-head" }, h("div", { style: { flex: 1 } }, h("h1", {}, "People"),
      h("p", {}, "Each person signs in with their own password and gets only their own machine. A private machine has its own key that only that person can open: you can create it, freeze or delete it, but not open or watch it.")),
    h("button", { class: "btn primary", onclick: addDialog }, icon("plus", 18), "Add a person")),
    h("div", { class: "card", style: { marginBottom: "16px" } }, h("div", { class: "row" }, icon("share", 20), h("div", { style: { flex: 1, minWidth: 0 } }, h("b", {}, "Where people sign in"), h("div", { class: "mono hint", style: { wordBreak: "break-all" } }, url)),
      h("button", { class: "btn sm", onclick: async () => { await copyText(url); toast("Address copied.", "ok"); } }, icon("copy", 15), "Copy")),
      h("p", { class: "hint", style: { marginTop: "10px" } }, "This system holds one awake machine at a time. When someone else wants theirs, they wait in line and get it the moment the first person locks, signs out or goes idle. After a restart, you need to unlock the vault once before anyone can sign in.")),
    h("h3", { style: { margin: "6px 0 10px" } }, "Signed in now"), sess, h("h3", { style: { margin: "22px 0 10px" } }, "Everyone"), tbl);

  async function addDialog() {
    const name = h("input", { class: "input", autocomplete: "off", "aria-label": "User name", maxlength: 40 }), pw = h("input", { class: "input", type: "text", autocomplete: "off", "aria-label": "First password", spellcheck: false });
    const role = h("select", { class: "input" }, Object.entries(ROLE).map(([k, [t]]) => h("option", { value: k }, t)));
    const gen = () => { const a = "ABCDEFGHJKLMNPQRSTUVWXYZ", b = "abcdefghijkmnpqrstuvwxyz", d = "23456789", s = "!@#$%^&*?"; const r = (set, n) => Array.from(crypto.getRandomValues(new Uint32Array(n)), (x) => set[x % set.length]).join(""); pw.value = [r(a, 4), r(b, 5), r(d, 3), r(s, 2)].join("").split("").sort(() => 0.5 - Math.random()).join(""); };
    const m = modal({ title: "Add a person", kind: "admin", body: [h("div", { class: "field" }, h("label", {}, "User name"), name, h("span", { class: "hint" }, "3 to 40 letters, digits, dots, dashes. Names are not case sensitive.")),
      h("div", { class: "field" }, h("label", {}, "First password"), h("div", { class: "row", style: { flexWrap: "nowrap" } }, pw, h("button", { class: "btn", type: "button", onclick: gen }, "Make one")),
        h("span", { class: "hint" }, "Give it to them privately. They can change it after signing in. If they forget it and nobody holds a recovery code, their machine can't be opened again.")),
      h("div", { class: "field" }, h("label", {}, "Role"), role, h("span", { class: "hint", id: "rolehint" }, ROLE.user[1]))],
      actions: [{ label: "Cancel", kind: "ghost" }, { label: "Add person", kind: "admin", icon: "plus", close: false, onclick: async () => {
        const apw = await askAdmin("Adding a person needs your admin password."); if (!apw) return;
        try { await api("/api/users", { name: name.value, password: pw.value, role: role.value, admin_password: apw }); m.close("ok"); toast(`${name.value} can now sign in. Make them a machine from New machine.`, "ok", 6500); load(); } catch (e) { toast(e.message, "error"); } } }] });
    role.onchange = () => { const x = m.el.querySelector("#rolehint"); if (x) x.textContent = ROLE[role.value][1]; };
    setTimeout(() => name.focus(), 30);
  }
  async function toggle(u) {
    const apw = await askAdmin(u.disabled ? `Let ${u.name} sign in again.` : `${u.name} will be signed out now and their machine frozen. They can't sign in until you turn this back on.`); if (!apw) return;
    try { await api(`/api/users/${u.id}`, { disabled: !u.disabled, admin_password: apw }, "PATCH"); toast(u.disabled ? `${u.name} can sign in again.` : `${u.name} is signed out.`, "ok"); load(); } catch (e) { toast(e.message, "error"); }
  }
  async function remove(u) {
    if (!(await confirmDialog({ title: `Remove ${u.name}?`, message: "They are signed out and can't sign in again. Machines that only they could open must be deleted or recovered first. VMOS will refuse if any would be lost.", confirm: "Remove", danger: true }))) return;
    const apw = await askAdmin(`Removing ${u.name} needs your admin password.`); if (!apw) return;
    try { await api(`/api/users/${u.id}/delete`, { admin_password: apw }); toast(`${u.name} was removed.`, "ok"); load(); } catch (e) { toast(e.message, "error"); }
  }
  async function endSession(s) {
    const apw = await askAdmin(`${s.user} is signed out and their machine is frozen.`); if (!apw) return;
    try { await api(`/api/users/sessions/${s.sid}/end`, { admin_password: apw }); load(); } catch (e) { toast(e.message, "error"); }
  }
  async function load() {
    let r; try { r = await api("/api/users"); } catch { return; }
    clear(sess).append(...(r.sessions.length ? r.sessions.map((s) => h("div", { class: "card", style: { padding: "12px 16px" } }, h("div", { class: "row", style: { flexWrap: "nowrap" } }, h("span", { class: `dot ${s.awake ? "lit" : s.locked ? "ice" : "ok"}` }, ""), h("b", {}, s.user),
        h("span", { class: "hint", style: { flex: 1 } }, s.awake ? `${s.awake} is awake` : s.waiting ? "waiting in line" : s.locked ? "locked" : "signed in, nothing awake", s.locked ? "" : ` · idle ${Math.floor(s.idle / 60)}m ${s.idle % 60}s`),
        h("button", { class: "btn sm danger", onclick: () => endSession(s) }, "Sign out")))) : [h("p", { class: "muted" }, "Nobody is signed in.")]));
    clear(tbl);
    if (!r.users.length) return tbl.append(h("div", { class: "card" }, emptyState("user", "No people yet", "Add a person, then make them a private machine from New machine.", h("button", { class: "btn primary", onclick: addDialog }, icon("plus", 18), "Add a person"))));
    for (const u of r.users) tbl.append(h("div", { class: "card" }, h("div", { class: "row", style: { flexWrap: "nowrap" } }, icon("user", 22), h("div", { style: { flex: 1, minWidth: 0 } }, h("b", {}, u.name), " ", h("span", { class: `chip ${u.disabled ? "bad" : "ok"}` }, u.disabled ? "Turned off" : "Active"), " ", h("span", { class: "chip" }, ROLE[u.role]?.[0] || u.role),
      h("div", { class: "hint", style: { marginTop: "4px" } }, u.machines.length ? "Machines: " + u.machines.map((m) => m.name).join(", ") : "No machine yet")),
      h("button", { class: "btn sm", onclick: () => toggle(u) }, u.disabled ? "Turn on" : "Turn off"), h("button", { class: "btn sm danger", onclick: () => remove(u) }, "Remove"))));
  }
  load(); const t = setInterval(() => !document.hidden && load(), 4000);
  return { el, update() {}, destroy: () => clearInterval(t) };
}
