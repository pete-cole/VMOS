import { h, icon, toast, modal, clear, askAdmin, confirmDialog, copyText } from "../dom.js";
import { api } from "../api.js";
import { emptyState } from "./common.js";
import { parseSites, showSites } from "./roles.js";
import { assignDialog } from "./machines.js";
import { tip } from "./directory.js";

const fmtMem = (mb) => `${(mb / 1024).toFixed(mb % 1024 ? 1 : 0)} GB`;
const KIND = { user: "Uses their own machine", admin: "Runs the system", auditor: "Reads the audit log" };

/** The local accounts: people who sign in to the Yado One portal with a password that only Yado One knows, and who get a machine of their own. (Domain users are the ones in the directory above.) */
export function mountLocal(host) {
  const url = `${location.origin}/portal`;
  let roles = [];
  const roleOf = (n) => roles.find((r) => r.name === n);
  const sess = h("div", { class: "stack", style: { gap: "8px" } }), tbl = h("div", { class: "stack", style: { gap: "10px" } });
  const el = h("div", { class: "stack", style: { gap: "14px" } },
    h("div", { class: "card", style: { marginBottom: "0" } }, h("div", { class: "row" }, icon("share", 20), h("div", { style: { flex: 1, minWidth: 0 } }, h("b", {}, "Where everyone signs in"), h("div", { class: "mono hint", style: { wordBreak: "break-all" } }, url)),
      h("button", { class: "btn sm", onclick: async () => { await copyText(url); } }, icon("copy", 15), "Copy")),
      h("p", { class: "hint", style: { marginTop: "10px" } }, "One address for everyone. Local accounts land on their own machine, domain users on the computer they were given, administrators on this console, auditors on the audit log. After a restart, unlock the vault once here before anyone can sign in.")),
    h("h3", { style: { margin: "6px 0 0" } }, "Signed in to the portal now"), sess,
    h("div", { class: "row", style: { margin: "14px 0 0" } }, h("h2", { style: { margin: 0 } }, "Local accounts"),
      tip("People who sign in to the Yado One portal with a password that only Yado One knows. Give them a role and their own machine is built; the machine is sealed with a key only they hold, so nobody, including you, can open or watch it. They can be given a Windows or Linux machine that is not a computer of the domain. People who sign in with a domain account are the domain users above.", "Local accounts"),
      h("span", { class: "spacer" }), h("button", { class: "btn primary", onclick: addDialog }, icon("plus", 18), "Add a local account")),
    h("p", { class: "muted", style: { marginTop: "-6px" } }, "Add a person, give them a role, and they sign in with their own password. The role decides their machine and what they can reach."), tbl);
  host.append(el);

  function roleSummary(r) {
    if (!r) return "";
    const bits = [KIND[r.kind]];
    if (r.machine === "kiosk") bits.push(`machine: browser only${r.mem ? ` · ${fmtMem(r.mem)}` : ""}${r.restrict ? " · only the listed sites" : ""}`);
    else if (r.template_label) bits.push(`machine: ${r.template_label}${r.mem ? ` · ${fmtMem(r.mem)}` : ""}`);
    else if (r.kind === "user") bits.push("no machine is built for this role");
    return bits.join(" · ");
  }

  /** Shown once after Add a person or New first password: everything the administrator has to hand over. */
  function givenDialog(r, title) {
    const row = (label, value, secret) => h("div", { class: "kv" }, h("b", {}, label), h("code", {}, value), h("button", { class: "btn sm", onclick: () => copyText(value) }, icon("copy", 14), "Copy"));
    const msg = `Sign in at ${url}\nUser name: ${r.user.name}\nFirst password: ${r.initial_password}\nYou will be asked to choose your own password straight away. This first password only works for ${r.days || 7} days.`;
    modal({ title, kind: "admin", wide: true, body: [
      h("p", { class: "muted", style: { marginBottom: "14px" } }, `Give ${r.user.display || r.user.name} the first three lines privately. This is the only time Yado One shows them: it keeps none of it.`),
      h("div", { class: "given" }, row("Sign in at", url), row("User name", r.user.name), row("First password", r.initial_password)),
      r.recovery_code ? h("div", { class: "given", style: { marginTop: "18px" } }, h("div", { class: "chip warn", style: { whiteSpace: "normal", borderRadius: "14px", padding: "10px 12px" } }, icon("alert", 15), "Recovery code: keep it offline, and do NOT give it to the person. It lets you give someone access to their machine if they can never open it themselves. It is not shown again."), row("Recovery code", r.recovery_code)) : null,
      h("p", { class: "hint", style: { marginTop: "16px" } }, "Their key is made when they choose their own password, so nothing you typed here can ever open their machine.")],
      actions: [{ label: "Copy the message for them", kind: "", icon: "copy", close: false, onclick: () => copyText(msg) }, { label: "Done", kind: "primary" }] });
  }

  function invitedDialog(r) {
    modal({ title: `Invitation sent to ${r.email}`, kind: "admin", wide: true, body: [
      h("p", { class: "muted", style: { marginBottom: "14px" } }, `${r.name} will get a one-time link by e-mail. It works once and for one hour, and they choose their own password \u2014 which you never see or set. If it expires before they use it, add them again or use Resend on their row.`),
      r.recovery_code ? h("div", { class: "given" }, h("div", { class: "chip warn", style: { whiteSpace: "normal", borderRadius: "14px", padding: "10px 12px" } }, icon("alert", 15), "Recovery code: keep it offline, and do NOT give it to the person. It is not shown again."),
        h("div", { class: "kv" }, h("b", {}, "Recovery code"), h("code", {}, r.recovery_code), h("button", { class: "btn sm", onclick: () => copyText(r.recovery_code) }, icon("copy", 14), "Copy"))) : null],
      actions: [{ label: "Done", kind: "primary" }] });
  }

  async function addDialog() {
    try { roles = (await api("/api/roles")).roles; } catch (e) { return toast(e.message, "error"); }
    const name = h("input", { class: "input", autocomplete: "off", "aria-label": "User name", maxlength: 40 }), disp = h("input", { class: "input", autocomplete: "off", "aria-label": "Full name", maxlength: 60 });
    const pw = h("input", { class: "input", type: "text", autocomplete: "off", spellcheck: false, placeholder: "Leave empty and Yado One makes one", "aria-label": "First password" });
    const role = h("select", { class: "input", "aria-label": "Role" }, roles.map((r) => h("option", { value: r.name }, r.label)));
    role.value = roles.some((r) => r.name === "user") ? "user" : roles[0].name;
    const info = h("div", { class: "hint", style: { whiteSpace: "pre-line" } });
    const rec = h("input", { type: "checkbox", id: "rec" });
    const email = h("input", { class: "input", type: "email", autocomplete: "off", spellcheck: false, placeholder: "name@example.com", "aria-label": "E-mail address" });
    const byEmail = h("input", { type: "checkbox", id: "byemail" });
    const pwField = h("div", { class: "field" }, h("label", {}, "First password"), pw, h("span", { class: "hint" }, "Only gets them as far as choosing their own. It expires in 7 days."));
    const emailField = h("div", { class: "field" }, h("label", {}, "E-mail address"), email, h("span", { class: "hint" }, "A one-time link (valid one hour) is e-mailed; they choose their own password, which you never see."));
    const paintInvite = () => { const on = byEmail.checked; emailField.style.display = on ? "" : "none"; pwField.style.display = on ? "none" : ""; };
    byEmail.addEventListener("change", paintInvite);
    const poolBox = h("div", { class: "stack", style: { gap: "6px" } }), extra = h("textarea", { class: "input", rows: 3, placeholder: "Payroll | https://payroll.example.com", "aria-label": "More web sites" });
    const sitesField = h("div", { class: "field" }, h("label", {}, "Web sites for this person"), poolBox, h("label", { class: "hint", style: { marginTop: "8px" } }, "More, just for them (one per line: Name | address)"), extra,
      h("span", { class: "hint" }, "These become the bookmarks in their browser. You can change them later with Sites on this page."));
    let checks = [];
    const kioskOn = () => roleOf(role.value)?.machine === "kiosk";
    const paintSites = () => {
      const r = roleOf(role.value); sitesField.style.display = kioskOn() ? "" : "none"; clear(poolBox); checks = []; if (!kioskOn()) return;
      if (!r.sites.length) poolBox.append(h("p", { class: "hint" }, "This role's pool of sites is empty. Add some below, or put them in the role on the Roles screen."));
      for (const x of r.sites) { const c = h("input", { type: "checkbox" }); c.checked = true; checks.push([c, x]); poolBox.append(h("label", { class: "row", style: { gap: "8px", flexWrap: "nowrap" } }, c, h("span", {}, h("b", {}, x.name), " ", h("span", { class: "hint" }, x.url)))); }
    };
    const paint = () => { const r = roleOf(role.value); info.textContent = roleSummary(r) + (r && r.software.length ? `\nSoftware: ${r.software.join(", ")}` : "") + (r && r.folders.length ? `\nFolders: ${r.folders.map((f) => `${f.name} (${f.access === "write" ? "read and write" : "read"})`).join(", ")}` : ""); };
    const m = modal({ title: "Add a local account", kind: "admin", body: [
      h("div", { class: "field" }, h("label", {}, "User name"), name, h("span", { class: "hint" }, "What they type to sign in. 3 to 40 letters, digits, dots or dashes; not case sensitive.")),
      h("div", { class: "field" }, h("label", {}, "Full name (optional)"), disp),
      h("div", { class: "field" }, h("label", {}, "Role"), role, info, h("span", { class: "hint" }, "Change what a role gives on the Roles screen.")), sitesField,
      h("label", { class: "row", style: { gap: "10px", alignItems: "flex-start", flexWrap: "nowrap" } }, byEmail, h("span", {}, h("b", {}, "E-mail them a one-time set-up link"), h("div", { class: "hint" }, "They choose their own password from the link (valid one hour), so you never see or set it. Recommended for administrators. Needs the public address and mail server set up (Developers page)."))),
      emailField, pwField,
      h("label", { class: "row", style: { gap: "10px", alignItems: "flex-start", flexWrap: "nowrap" } }, rec, h("span", {}, h("b", {}, "Also make a recovery code for their machine"), h("div", { class: "hint" }, "Shown once, to you. Without one, a forgotten password means the machine can never be opened again.")))],
      actions: [{ label: "Cancel", kind: "ghost" }, { label: "Add account", kind: "admin", icon: "plus", close: false, onclick: async () => {
        const apw = await askAdmin("Adding a local account needs your admin password."); if (!apw) return;
        try {
          if (byEmail.checked) {
            const r = await api("/api/people/invite-email", { name: name.value, display: disp.value, role: role.value, email: email.value.trim(), recovery: rec.checked, admin_password: apw });
            m.close("ok"); invitedDialog(r); load();
          } else {
            const r = await api("/api/people", { name: name.value, display: disp.value, role: role.value, password: pw.value, recovery: rec.checked, ...(kioskOn() ? { sites: [...checks.filter(([c]) => c.checked).map(([, x]) => x), ...parseSites(extra.value)] } : {}), admin_password: apw }); m.close("ok"); givenDialog(r, `${r.user.name} is added`); load();
          }
        } catch (e) { toast(e.message, "error"); } } }] });
    role.onchange = () => { paint(); paintSites(); }; paint(); paintSites(); paintInvite(); setTimeout(() => name.focus(), 30);
  }
  async function editSites(u) {
    const box = h("textarea", { class: "input", rows: 8, placeholder: "Intranet | https://intranet.example.com", "aria-label": "Web sites" }); box.value = showSites(u.sites || []);
    const m = modal({ title: `Web sites for ${u.display || u.name}`, kind: "admin", wide: true, body: [h("p", { class: "muted" }, "One per line: Name | address. These are the bookmarks in their browser. A change applies the next time they open their machine; if it was frozen, it starts fresh."), box],
      actions: [{ label: "Cancel", kind: "ghost" }, { label: "Save", kind: "admin", icon: "check", close: false, onclick: async () => {
        const apw = await askAdmin(`Changing ${u.name}'s web sites needs your admin password.`); if (!apw) return;
        try { await api(`/api/people/${u.id}/sites`, { sites: parseSites(box.value), admin_password: apw }); m.close("ok"); toast("Saved. It applies the next time they open their machine.", "ok"); load(); } catch (e) { toast(e.message, "error"); } } }] });
    setTimeout(() => box.focus(), 30);
  }
  async function renew(u) {
    const apw = await askAdmin(`Make a new first password for ${u.name}. The old one stops working.`); if (!apw) return;
    try { const r = await api(`/api/people/${u.id}/reinvite`, { admin_password: apw }); givenDialog(r, `New first password for ${u.name}`); load(); } catch (e) { toast(e.message, "error"); }
  }
  async function build(u) {
    const apw = await askAdmin(`Build ${u.name}'s machine from their role's template.`); if (!apw) return;
    try { await api(`/api/people/${u.id}/provision`, { admin_password: apw }); toast("Building it now. This takes a while for a large template.", "ok"); load(); } catch (e) { toast(e.message, "error"); }
  }
  async function toggle(u) {
    const apw = await askAdmin(u.disabled ? `Let ${u.name} sign in again.` : `${u.name} will be signed out now and their machine frozen. They can't sign in until you turn this back on.`); if (!apw) return;
    try { await api(`/api/users/${u.id}`, { disabled: !u.disabled, admin_password: apw }, "PATCH"); toast(u.disabled ? `${u.name} can sign in again.` : `${u.name} is signed out.`, "ok"); load(); } catch (e) { toast(e.message, "error"); }
  }
  async function remove(u) {
    if (!(await confirmDialog({ title: `Remove ${u.name}?`, message: "They are signed out and can't sign in again. Machines that only they could open must be deleted or recovered first. Yado One will refuse if any would be lost.", confirm: "Remove", danger: true }))) return;
    const apw = await askAdmin(`Removing ${u.name} needs your admin password.`); if (!apw) return;
    try { await api(`/api/users/${u.id}/delete`, { admin_password: apw }); toast(`${u.name} was removed.`, "ok"); load(); } catch (e) { toast(e.message, "error"); }
  }
  /** An existing Windows or Linux machine that is not a computer of the domain becomes this person's private machine. */
  async function giveMachine(u) {
    let vms; try { vms = (await api("/api/vms")).vms; } catch (e) { return toast(e.message, "error"); }
    const ok = vms.filter((v) => !v.private && !v.template && !v.domain);
    if (!ok.length) return toast("There is no machine to give. Every machine is private already, a template, or a computer of the domain (those go to domain users). Make a new machine on the Machines page.", "info", 9000);
    const pick = h("select", { class: "input", "aria-label": "Machine" }, ok.map((v) => h("option", { value: v.id }, v.name)));
    modal({ title: `Give a machine to ${u.display || u.name}`, body: [h("p", { class: "muted" }, "Pick one of the machines that belongs to nobody yet. It must be switched off completely. Next you confirm, and Yado One seals it under a key only this person holds."), h("div", { class: "field" }, h("label", {}, "Machine"), pick)],
      actions: [{ label: "Cancel", kind: "ghost" }, { label: "Next", kind: "primary", onclick: () => { const vm = ok.find((v) => v.id === pick.value); setTimeout(() => assignDialog(vm, u.id), 60); } }] });
  }
  async function endSession(s) {
    const apw = await askAdmin(`${s.user} is signed out and their machine is frozen.`); if (!apw) return;
    try { await api(`/api/users/sessions/${s.sid}/end`, { admin_password: apw }); load(); } catch (e) { toast(e.message, "error"); }
  }

  function machineLine(u, r) {
    const p = u.provision;
    if (p && (p.status === "queued" || p.status === "copying") && !u.machines.length)
      return h("div", { style: { marginTop: "8px" } }, h("div", { class: "hint" }, p.status === "queued" ? "Waiting for the copy before this one…" : `Building their machine from ${r?.machine === "kiosk" ? "the kiosk disc" : r?.template_label || "the template"}… ${p.pct}%`), h("div", { class: "meter", style: { marginTop: "6px" } }, h("i", { style: { width: `${p.pct || 3}%` } })));
    if (u.machines.length) return h("div", { class: "hint", style: { marginTop: "4px" } }, "Machines: " + u.machines.map((m) => m.name).join(", "));
    if (u.invited) return h("div", { class: "hint", style: { marginTop: "4px" } }, r?.template || r?.machine === "kiosk" ? `Hasn't signed in yet. Their machine is built from ${r.machine === "kiosk" ? "the kiosk disc" : r.template_label} right after they choose their own password.` : "Hasn't signed in yet.");
    if (p && p.status === "error") return h("div", { class: "hint", style: { marginTop: "4px", color: "var(--bad)" } }, p.error);
    return h("div", { class: "hint", style: { marginTop: "4px" } }, r?.template || r?.machine === "kiosk" ? "No machine yet." : r?.kind === "user" ? "No machine yet: this role has no template." : "No machine of their own.");
  }
  async function load() {
    let r; try { [r] = await Promise.all([api("/api/users"), api("/api/roles").then((x) => { roles = x.roles; })]); } catch { return; }
    clear(sess).append(...(r.sessions.length ? r.sessions.map((s) => h("div", { class: "card", style: { padding: "12px 16px" } }, h("div", { class: "row", style: { flexWrap: "nowrap" } }, h("span", { class: `dot ${s.awake ? "lit" : s.locked ? "ice" : "ok"}` }, ""), h("b", {}, s.user), s.domain ? h("span", { class: "chip" }, "domain") : null,
        h("span", { class: "hint", style: { flex: 1 } }, s.pending ? "choosing their own password" : s.awake ? `${s.awake} is awake` : s.waiting ? "waiting in line" : s.locked ? "locked" : s.kind === "admin" ? "signed in as an administrator" : "signed in, nothing awake", s.locked || s.pending ? "" : ` · idle ${Math.floor(s.idle / 60)}m ${s.idle % 60}s`),
        h("button", { class: "btn sm danger", onclick: () => endSession(s) }, "Sign out")))) : [h("p", { class: "muted" }, "Nobody is signed in.")]));
    clear(tbl);
    if (!r.users.length) return tbl.append(h("div", { class: "card" }, emptyState("user", "No local accounts yet", "Add one: pick a role, and their machine is built when they first sign in.", h("button", { class: "btn primary", onclick: addDialog }, icon("plus", 18), "Add a local account"))));
    for (const u of r.users) {
      const ro = roleOf(u.role), building = u.provision && ["queued", "copying"].includes(u.provision.status);
      tbl.append(h("div", { class: "card" }, h("div", { class: "row", style: { flexWrap: "nowrap" } }, icon("user", 22), h("div", { style: { flex: 1, minWidth: 0 } },
        h("b", {}, u.display || u.name), u.display ? h("span", { class: "hint" }, ` ${u.name}`) : null, " ",
        h("span", { class: `chip ${u.disabled ? "bad" : u.invited ? "warn" : "ok"}` }, u.disabled ? "Turned off" : u.invited ? "Invited" : "Active"), " ",
        h("span", { class: `chip ${u.kind === "admin" ? "admin" : ""}` }, ro?.label || u.role), machineLine(u, ro)),
        u.invited && !u.disabled ? h("button", { class: "btn sm", onclick: () => renew(u) }, "New first password") : null,
        ro?.machine === "kiosk" ? h("button", { class: "btn sm", onclick: () => editSites(u) }, icon("share", 14), `Sites (${(u.sites || []).length})`) : null,
        !u.invited && !u.disabled && !u.machines.length && (ro?.template || ro?.machine === "kiosk") && !building ? h("button", { class: "btn sm", onclick: () => build(u) }, icon("cube", 14), u.provision?.status === "error" ? "Try again" : "Build machine") : null,
        !u.invited && !u.disabled && u.kind === "user" ? h("button", { class: "btn sm", onclick: () => giveMachine(u) }, icon("cube", 14), "Give a machine…") : null,
        h("button", { class: "btn sm", onclick: () => toggle(u) }, u.disabled ? "Turn on" : "Turn off"), h("button", { class: "btn sm danger", onclick: () => remove(u) }, "Remove"))));
    }
  }
  load(); const t = setInterval(() => !document.hidden && load(), 2500);
  return { el, destroy: () => clearInterval(t) };
}
