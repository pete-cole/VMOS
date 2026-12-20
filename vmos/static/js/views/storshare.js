// Storage → Shares: folders on this server that other computers (and machines) can open over the network. SMB is for Windows, macOS and most NAS-style use; NFS is for Linux and Unix.
// Everything is in plain words, and the exact commands for opening a share from each kind of computer are one click away.
import { h, icon, clear, toast, modal } from "../dom.js";
import { api } from "../api.js";
import { field, note, chip, copyLine, needsNote, tabRow, stepList, OSES } from "./storui.js";

const GUEST = { no: "Only people I choose", ro: "Anyone on the network can look, nobody can change", rw: "Anyone on the network can look and change" };

const accessChip = (s) => (s.guest === "no" ? chip("Only chosen people", "ok") : s.guest === "ro" ? chip("Anyone can read", "warn") : chip("Anyone can read and change", "bad"));

/** The Shares tab. `ctx` is the page's own set of helpers: { o (getter), changing, reload, setTab, install, waitJob }. */
export function sharesTab(ctx) {
  const o = ctx.o;
  const sv = o.net.services;
  const svc = (key, pkg, label) => { const have = o.net.packages[pkg]; return chip(`${label}: ${!have ? "not installed" : sv[key] === "active" ? "running" : "not running yet"}`, !have ? "" : sv[key] === "active" ? "ok" : "warn"); };
  const head = h("div", { class: "row", style: { gap: "8px", flexWrap: "wrap" } },
    h("button", { class: "btn primary", type: "button", onclick: () => shareDialog(ctx) }, icon("plus", 16), "New share"),
    h("button", { class: "btn", type: "button", onclick: () => usersDialog(ctx) }, icon("user", 16), `Sharing users (${o.susers.length})`),
    h("button", { class: "btn", type: "button", title: "Writes the sharing settings again, so the server matches this list. Use it after an update, or after a share was switched off.", onclick: () => apply(ctx) }, icon("refresh", 16), "Apply sharing again"),
    h("span", { style: { flex: 1 } }), svc("smb", "samba", "Windows sharing (Samba)"), svc("nfs", "nfs-kernel-server", "NFS"));
  return h("div", { class: "stack", style: { gap: "12px" } }, head,
    o.shares.length ? o.shares.map((s) => shareCard(ctx, s)) : h("div", { class: "card stack", style: { gap: "8px" } }, h("b", {}, "No shared folders yet"),
      h("p", { class: "muted", style: { margin: 0 } }, "A share is a folder on this server that other computers open like a drive: Windows through “Map network drive”, macOS and Linux through “Connect to server”. Make one, choose who may open it, and Yado One shows you exactly what to type on each kind of computer."),
      h("div", {}, h("button", { class: "btn primary", type: "button", onclick: () => shareDialog(ctx) }, icon("plus", 16), "Make the first share"))));
}

async function apply(ctx) {
  const r = await ctx.changing("Write the file sharing settings again so the server matches this list.", (pw) => api("/api/stor/shares/apply", { admin_password: pw }));
  if (r) { toast(r.job ? "Applying the sharing settings…" : "Nothing to apply yet.", "info"); ctx.reload(); }
}

function shareCard(ctx, s) {
  const urls = Object.entries({ "Windows": s.urls.smb_windows, "Mac and Linux (link)": s.urls.smb_url, "NFS": s.urls.nfs, "NFS (link)": s.urls.nfs_url }).filter(([, v]) => v);
  return h("div", { class: "card stack st-share", style: { gap: "10px" } },
    h("div", { class: "row", style: { gap: "10px", flexWrap: "wrap" } }, icon("share", 22), h("b", { style: { fontSize: "17px" } }, s.name), s.smb ? chip("SMB", "lit", "Windows file sharing: Windows, macOS, Linux") : null, s.nfs ? chip("NFS", "lit", "Linux and Unix") : null,
      accessChip(s), s.ro ? chip("Read only", "") : null, s.hidden ? chip("Hidden from browsing") : null, s.available ? null : chip("Switched off: storage is away", "bad", s.why)),
    h("small", { class: "muted" }, `${s.where_label}${s.where.sub ? ` → ${s.where.sub}` : ""} · ${s.path}${s.comment ? ` · ${s.comment}` : ""}`),
    h("div", { class: "st-urls" }, urls.map(([k, v]) => copyLine(k, v))),
    s.guest === "no" ? h("div", { class: "row", style: { gap: "6px", flexWrap: "wrap" } }, s.smb && s.users.length ? [h("span", { class: "muted" }, "Who can sign in:"), ...s.users.map((u) => chip(`${u.name} · ${u.rw && !s.ro ? "read and write" : "read only"}`))] : s.smb ? h("span", { class: "st-warn" }, "Nobody can sign in yet. Open “Settings” and choose people.") : null) : null,
    s.nfs ? h("small", { class: "muted" }, `NFS is open to: ${s.nfs_clients.length ? s.nfs_clients.join(", ") : "nobody yet (add the computers' addresses in Settings)"} · files are seen as ${s.nfs_squash === "root" ? "their own owner (only root is changed)" : "one shared account"}`) : null,
    s.machine_list.length ? h("div", { class: "row", style: { gap: "6px", flexWrap: "wrap", alignItems: "center" } }, h("span", { class: "muted" }, "Machines that can reach it:"), ...s.machine_list.map((m) => h("span", { class: "chip lit st-att" }, icon("cube", 13), m.name))) : null,
    h("div", { class: "row", style: { gap: "8px", flexWrap: "wrap" } }, h("button", { class: "btn sm", type: "button", onclick: () => guideDialog(ctx, s) }, icon("terminal", 14), "How to open it on a computer"), h("span", { style: { flex: 1 } }),
      h("button", { class: "btn sm ghost", type: "button", onclick: () => shareDialog(ctx, s) }, icon("sliders", 14), "Settings"), h("button", { class: "btn sm ghost", type: "button", onclick: () => deleteDialog(ctx, s) }, icon("trash", 14), "Stop sharing…")));
}

// ---- make or change a share ---------------------------------------------------------------------------------------------------------------------------
export function shareDialog(ctx, sh = null, pre = {}) {
  const o = ctx.o;
  const places = [{ v: "system", t: "This server's main drive (no extra protection)", type: "system" },
    ...o.pools.filter((p) => p.id !== "system" && p.kind !== "network" && p.available).map((p) => ({ v: `pool:${p.id}`, t: `Pool: ${p.name}`, type: "pool", ref: p.id })),
    ...o.conns.filter((c) => c.kind !== "iscsi" && c.state === "ok").map((c) => ({ v: `conn:${c.id}`, t: `${c.platform_name === c.name ? "" : c.platform_name + ": "}${c.name} (connected)`, type: "conn", ref: c.id }))];
  const w0 = sh ? sh.where : pre.where || { type: "pool", pool: (places.find((p) => p.type === "pool") || {}).ref };
  const cur = sh || pre.where ? (w0.type === "system" ? "system" : w0.type === "pool" ? `pool:${w0.pool}` : `conn:${w0.conn}`) : (places.find((p) => p.type === "pool") || places[0]).v;
  const name = h("input", { class: "input", type: "text", maxlength: 32, value: sh ? sh.name : pre.name || "", placeholder: "e.g. documents, photos", "aria-label": "Share name" });
  const where = h("select", { class: "input", "aria-label": "Where the folder is", disabled: !!sh }, places.map((p) => h("option", { value: p.v, selected: p.v === cur }, p.t)));
  const sub = h("input", { class: "input", type: "text", maxlength: 200, list: "st-sub-list", value: w0.sub || pre.sub || "", placeholder: "folder name, e.g. documents", "aria-label": "Folder", disabled: !!sh });
  const subList = h("datalist", { id: "st-sub-list" });
  const subHint = h("div", { class: "hint" });
  const loadFolders = async () => {
    const p = places.find((x) => x.v === where.value);
    clear(subList);
    if (!p || sh) return;
    try { const r = await api(`/api/stor/folders?type=${p.type}${p.ref ? `&ref=${p.ref}` : ""}`); subList.append(...r.folders.map((f) => h("option", { value: f }))); subHint.textContent = r.folders.length ? `Folders already there: ${r.folders.slice(0, 8).join(", ")}${r.folders.length > 8 ? "…" : ""}. Type one to share it, or a new name to make a new folder.` : "Type a name. The folder is made if it is not there yet."; } catch { subHint.textContent = ""; }
    if (p.type === "conn") subHint.textContent += " Leave it empty to share the whole connection.";
  };
  const smb = h("input", { type: "checkbox", checked: sh ? sh.smb : true, id: "sh-smb" }), nfs = h("input", { type: "checkbox", checked: sh ? sh.nfs : !!pre.nfs, id: "sh-nfs" });
  const guest = h("select", { class: "input", "aria-label": "Who can open it" }, Object.entries(GUEST).map(([k, t]) => h("option", { value: k, selected: (sh ? sh.guest : "no") === k }, t)));
  const ro = h("input", { type: "checkbox", checked: sh ? sh.ro : false }), hidden = h("input", { type: "checkbox", checked: sh ? sh.hidden : false }), fix = h("input", { type: "checkbox" });
  const comment = h("input", { class: "input", type: "text", maxlength: 80, value: sh ? sh.comment : "", "aria-label": "Comment" });
  const ips = (o.net.addresses.ips || []).map((i) => i.network);
  const clients = h("textarea", { class: "input", rows: 3, "aria-label": "Computers that may use NFS", placeholder: ips.length ? ips.join("\n") : "192.168.1.0/24" }, sh ? sh.nfs_clients.join("\n") : "");
  const squash = h("select", { class: "input", "aria-label": "NFS user mapping" }, h("option", { value: "all", selected: !sh || sh.nfs_squash === "all" }, "Everyone is one shared account (simple, recommended)"), h("option", { value: "root", selected: sh && sh.nfs_squash === "root" }, "Keep each person's own user number (only root is changed)"));
  const userBox = h("div", { class: "stack", style: { gap: "6px" } });
  const chosen = new Map((sh ? sh.users : []).map((u) => [u.name, u.rw]));
  const paintUsers = () => {
    clear(userBox);
    if (!o.susers.length) userBox.append(h("p", { class: "muted", style: { margin: 0 } }, "Nobody can sign in yet. Add the people who should open this share (a name and a password, only for sharing)."));
    for (const u of o.susers) {
      const cb = h("input", { type: "checkbox", checked: chosen.has(u.name), "aria-label": `Let ${u.name} in`, onchange: () => { cb.checked ? chosen.set(u.name, chosen.get(u.name) ?? true) : chosen.delete(u.name); } });
      const acc = h("select", { class: "input", style: { width: "auto" }, "aria-label": `Access for ${u.name}`, onchange: () => { if (chosen.has(u.name)) chosen.set(u.name, acc.value === "rw"); } }, h("option", { value: "rw", selected: chosen.get(u.name) !== false }, "Read and write"), h("option", { value: "ro", selected: chosen.get(u.name) === false }, "Read only"));
      userBox.append(h("div", { class: "st-mach" }, h("label", { class: "dir-check" }, cb, h("span", {}, h("b", {}, u.name), u.note ? h("small", { class: "muted" }, ` ${u.note}`) : null)), acc));
    }
    userBox.append(h("div", {}, h("button", { class: "btn sm", type: "button", onclick: () => addUserDialog(ctx, (n) => { chosen.set(n, true); paintUsers(); }) }, icon("plus", 14), "Add a person")));
  };
  const mach = o.machines.map((m) => { const cb = h("input", { type: "checkbox", checked: !!(sh && sh.machines.includes(m.id)) || (pre.machine === m.id), "aria-label": `Let ${m.name} reach it` }); return { m, cb }; });
  const packages = h("div");
  const updatePkgs = () => { clear(packages).append(needsNote(o, [...(smb.checked ? ["share_smb"] : []), ...(nfs.checked ? ["share_nfs"] : [])], ctx.install)); };
  const sections = { users: h("div", { class: "stack", style: { gap: "6px" } }, field("Who may sign in", userBox, { help: "Each person has a name and a password that work only for sharing: they are not machine or console accounts. Choose what each may do." })), nfs: h("div", { class: "stack", style: { gap: "10px" } }) };
  sections.nfs.append(field("Computers that may use NFS", clients, { help: "NFS has no passwords: it trusts the computer's address. List the addresses (192.168.1.50) or whole networks (192.168.1.0/24), one per line. Nobody else can open it.", hint: "Never put 0.0.0.0/0 or a whole public network here." }), field("How people's files are owned", squash, { help: "With the simple choice every file belongs to one shared account on the server, so it works the same for every computer. Choose the other if the computers have matching user numbers and you want each person's own ownership." }));
  const sync = () => {
    sections.users.style.display = guest.value === "no" && smb.checked ? "" : "none";
    sections.nfs.style.display = nfs.checked ? "" : "none";
    const p = places.find((x) => x.v === where.value);
    nfs.disabled = !!(p && p.type === "conn");
    if (nfs.disabled && nfs.checked) nfs.checked = false;
    updatePkgs();
  };
  [guest, smb, nfs].forEach((e) => e.addEventListener("change", sync));
  where.addEventListener("change", () => { loadFolders(); sync(); });
  const machBox = h("div", { class: "stack", style: { gap: "6px" } }, mach.length ? mach.map(({ m, cb }) => h("label", { class: "dir-check" }, cb, h("span", {}, h("b", {}, m.name), h("small", { class: "muted" }, ` ${m.os}`)))) : h("p", { class: "muted", style: { margin: 0 } }, "There are no machines yet."));
  const body = [!places.length ? note("warn", "There is nowhere to put a shared folder yet.") : null, packages,
    field("Name of the share", name, { help: "What people type to open it, and see when they browse to this server. Letters, numbers, dots, dashes and underscores: no spaces, up to 32." }),
    h("div", { class: "dir-two" }, field("Where", where, { help: "A folder on a storage pool, on the server's main drive, or on a connected NAS or cloud storage. Pick a pool made with RAID if the files matter." }), field("Folder", h("div", {}, sub, subList), { hint: "", help: "A folder name inside that place. Type the name of one that exists to share what is in it, or a new name to make a new folder." })),
    subHint,
    field("How can it be opened?", h("div", { class: "row", style: { gap: "16px", flexWrap: "wrap" } }, h("label", { class: "dir-check" }, smb, h("span", {}, h("b", {}, "Windows file sharing (SMB)"), h("small", { class: "muted" }, " Windows, macOS, Linux, phones"))), h("label", { class: "dir-check" }, nfs, h("span", {}, h("b", {}, "NFS"), h("small", { class: "muted" }, " Linux and Unix servers")))), { help: "SMB is what almost everyone needs. NFS is for Linux and Unix computers that expect it. You can switch on both." }),
    field("Who can open it?", guest, { help: "“Only people I choose” asks for a name and password. “Anyone on the network” has no password at all: use it only on a network you trust, and prefer “look, nobody can change”." }), sections.users, sections.nfs,
    o.machines.length ? field("Let these machines reach it", machBox, { help: "A machine can only reach this server through a firewall rule. Ticking a machine adds the rule for just that machine and this kind of sharing. Open the machine's own steps afterwards to connect." }) : null,
    h("details", { class: "st-na" }, h("summary", {}, "More options"), h("div", { class: "stack", style: { gap: "10px", padding: "8px 0" } },
      h("label", { class: "dir-check" }, ro, h("span", {}, h("b", {}, "Read only for everyone"), h("small", { class: "muted" }, " Nobody can change or delete anything, whoever they are."))),
      h("label", { class: "dir-check" }, hidden, h("span", {}, h("b", {}, "Hide it when people browse the server"), h("small", { class: "muted" }, " They can still open it if they know its name."))),
      field("Comment", comment, { help: "A line shown next to the share when people browse the server." }),
      sh ? null : h("label", { class: "dir-check" }, fix, h("span", {}, h("b", {}, "Let sharing change what is already in the folder"), h("small", { class: "muted" }, " Only if you chose a folder that already holds files: it gives the sharing group rights to them. New folders need nothing."))))) ];
  const m = modal({ title: sh ? `Settings for “${sh.name}”` : "New share", wide: true, body, actions: [{ label: "Cancel", kind: "ghost", close: true }, { label: sh ? "Save" : "Make the share", kind: "primary", close: false, onclick: async () => {
    const p = places.find((x) => x.v === where.value);
    if (!sh && !p) return toast("There is nowhere to put a shared folder yet.", "error");
    if (!smb.checked && !nfs.checked) return toast("Choose how it is opened: SMB, NFS, or both.", "error");
    const spec = { name: name.value, where: sh ? sh.where : { type: p.type, pool: p.type === "pool" ? p.ref : "", conn: p.type === "conn" ? p.ref : "", sub: sub.value }, smb: smb.checked, nfs: nfs.checked, guest: smb.checked ? guest.value : "no", ro: ro.checked, hidden: hidden.checked,
      comment: comment.value, users: guest.value === "no" && smb.checked ? [...chosen].map(([n, rw]) => ({ name: n, rw })) : [], nfs_clients: nfs.checked ? clients.value.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean) : [], nfs_squash: squash.value, machines: mach.filter((x) => x.cb.checked).map((x) => x.m.id), fix: fix.checked };
    const r = await ctx.changing(`${sh ? "Change" : "Make"} the share “${spec.name}”.`, (pw) => api(sh ? `/api/stor/shares/${sh.id}` : "/api/stor/shares", { admin_password: pw, ...spec }));
    if (r) { m.close(); toast(sh ? "Saved. Applying it…" : "The share is being made…", "ok"); ctx.setTab("shares"); ctx.reload(); if (!sh) { const j = await ctx.waitJob(r.job); if (j && j.state === "done") { await ctx.refresh(); const made = ctx.o.shares.find((x) => x.id === r.id); if (made) guideDialog(ctx, made, true); } } }
  } }] });
  paintUsers(); sync(); loadFolders();
  setTimeout(() => name.focus(), 50);
  return m;
}

function deleteDialog(ctx, s) {
  const m = modal({ title: `Stop sharing “${s.name}”?`, kind: "danger", body: [h("p", {}, "Computers will no longer be able to open it. The folder and every file in it stay exactly where they are."), s.machine_list.length ? h("p", { class: "muted" }, "The firewall rules that let the machines reach it are removed too.") : null],
    actions: [{ label: "Cancel", kind: "ghost", close: true }, { label: "Stop sharing", kind: "danger", close: false, onclick: async () => {
      const r = await ctx.changing(`Stop sharing “${s.name}”.`, (pw) => api(`/api/stor/shares/${s.id}/delete`, { admin_password: pw }));
      if (r) { m.close(); toast("It is no longer shared.", "ok"); ctx.reload(); }
    } }] });
}

// ---- the people who sign in -----------------------------------------------------------------------------------------------------------------------------
const makePassword = () => { const a = new Uint8Array(12); crypto.getRandomValues(a); return btoa(String.fromCharCode(...a)).replace(/[+/=]/g, "x").slice(0, 14); };

function addUserDialog(ctx, done) {
  const name = h("input", { class: "input", type: "text", maxlength: 32, placeholder: "e.g. anna", autocomplete: "off", "aria-label": "Name" });
  const pw = h("input", { class: "input", type: "text", autocomplete: "off", maxlength: 100, "aria-label": "Password", value: makePassword() });
  const m = modal({ title: "Add a person for sharing", body: [note("info", "This name and password work only for opening shared folders. They cannot sign in to Yado One, and they are not an account on the server you can log in to."),
    field("Name", name, { help: "Lower case letters, numbers, dashes. It is what the person types when they are asked who they are." }), field("Password", pw, { help: "At least 8 characters. A strong one is suggested: write it down, because Yado One does not keep it and cannot show it again.", hint: "Shown here once. Give it to the person." })],
  actions: [{ label: "Cancel", kind: "ghost", close: true }, { label: "Add the person", kind: "primary", close: false, onclick: async () => {
    const r = await ctx.changing(`Add the sharing user “${name.value}”.`, (p) => api("/api/stor/susers", { admin_password: p, name: name.value, password: pw.value }));
    if (r) { m.close(); toast(`“${name.value}” can now sign in to shares. Password: ${pw.value}`, "ok", 15000); ctx.reload(); await ctx.waitJob(r.job); await ctx.refresh(); if (done) done(name.value); }
  } }] });
  setTimeout(() => name.focus(), 50);
}

export function usersDialog(ctx) {
  const o = ctx.o;
  const body = h("div", { class: "stack", style: { gap: "10px" } }, o.susers.length ? o.susers.map((u) => h("div", { class: "row card", style: { gap: "10px", flexWrap: "wrap", alignItems: "center" } }, icon("user", 18), h("b", {}, u.name), u.note ? h("span", { class: "muted" }, u.note) : null,
    u.shares.length ? chip(`${u.shares.length} share${u.shares.length > 1 ? "s" : ""}`) : chip("No share yet"), h("span", { style: { flex: 1 } }),
    h("button", { class: "btn sm", type: "button", onclick: () => { m.close(); resetDialog(ctx, u); } }, icon("key", 14), "New password"), h("button", { class: "btn sm ghost", type: "button", onclick: () => { m.close(); removeUserDialog(ctx, u); } }, icon("trash", 14), "Remove…")))
    : h("p", { class: "muted" }, "Nobody yet. These are the names and passwords people type to open shares. They work only for sharing."),
  h("div", {}, h("button", { class: "btn primary", type: "button", onclick: () => { m.close(); addUserDialog(ctx); } }, icon("plus", 16), "Add a person")));
  const m = modal({ title: "Sharing users", wide: true, body, actions: [{ label: "Close", kind: "primary", close: true }] });
}

function resetDialog(ctx, u) {
  const pw = h("input", { class: "input", type: "text", autocomplete: "off", maxlength: 100, value: makePassword(), "aria-label": "New password" });
  const m = modal({ title: `New password for ${u.name}`, body: [field("New password", pw, { help: "At least 8 characters. The old one stops working at once." })], actions: [{ label: "Cancel", kind: "ghost", close: true }, { label: "Change it", kind: "primary", close: false, onclick: async () => {
    const r = await ctx.changing(`Set a new sharing password for “${u.name}”.`, (p) => api(`/api/stor/susers/${encodeURIComponent(u.name)}/password`, { admin_password: p, name: u.name, password: pw.value }));
    if (r) { m.close(); toast(`The new password for “${u.name}” is ${pw.value}`, "ok", 15000); ctx.reload(); }
  } }] });
}

function removeUserDialog(ctx, u) {
  const m = modal({ title: `Remove ${u.name}?`, kind: "danger", body: [h("p", {}, `${u.name} can no longer open any share.`), u.shares.length ? h("p", { class: "muted" }, `They are taken off: ${u.shares.join(", ")}. Their files stay in the folders.`) : null],
    actions: [{ label: "Cancel", kind: "ghost", close: true }, { label: "Remove", kind: "danger", close: false, onclick: async () => {
      const r = await ctx.changing(`Remove the sharing user “${u.name}”.`, (p) => api(`/api/stor/susers/${encodeURIComponent(u.name)}/delete`, { admin_password: p }));
      if (r) { m.close(); ctx.reload(); }
    } }] });
}

// ---- how to open a share ---------------------------------------------------------------------------------------------------------------------------------
export function guideDialog(ctx, s, fresh = false, prefer = "") {
  const o = ctx.o;
  let osn = prefer || "windows", host = (o.net.hosts || [])[0] || "", user = (s.users[0] || {}).name || "";
  const out = h("div", { class: "stack", style: { gap: "10px" } });
  const hosts = [...new Set([...(o.net.hosts || []), ...s.machine_list.map((m) => m.host).filter(Boolean)])];
  const hostSel = h("select", { class: "input", style: { width: "auto" }, "aria-label": "Address of this server", onchange: () => { host = hostSel.value; show(); } }, hosts.map((x) => h("option", { value: x }, x)));
  const userSel = s.guest === "no" && s.users.length ? h("select", { class: "input", style: { width: "auto" }, "aria-label": "Which person", onchange: () => { user = userSel.value; show(); } }, s.users.map((u) => h("option", { value: u.name }, u.name))) : null;
  async function show() {
    clear(out).append(h("div", { class: "row muted" }, h("span", { class: "spin" }), "Loading…"));
    try {
      const g = await api(`/api/stor/shares/${s.id}/guide?os=${osn}&host=${encodeURIComponent(host)}&user=${encodeURIComponent(user)}`);
      clear(out).append(g.steps.length ? stepList(g.steps) : note("info", "This share is not opened in a way that has steps for this system."));
    } catch (e) { clear(out).append(note("bad", e.message)); }
  }
  const tabsEl = tabRow(OSES, osn, (k) => { osn = k; show(); }, "Kind of computer");
  const urls = Object.entries({ "Windows": s.urls.smb_windows, "Mac and Linux": s.urls.smb_url, "NFS": s.urls.nfs }).filter(([, v]) => v);
  modal({ wide: true, title: `Opening “${s.name}” from another computer`, body: [fresh ? note("ok", h("b", {}, "The share is ready. "), "Pick the kind of computer, and follow the steps.") : null,
    h("div", { class: "row", style: { gap: "10px", flexWrap: "wrap", alignItems: "center" } }, h("span", { class: "muted" }, "The server's address as that computer sees it:"), hostSel, userSel ? h("span", { class: "muted" }, "Signing in as") : null, userSel),
    s.machine_list.length ? h("small", { class: "muted" }, "A machine reaches this server at its own gateway address: choose it from the list when you are following the steps inside that machine.") : null,
    h("div", { class: "st-urls" }, urls.map(([k, v]) => copyLine(k, v))), tabsEl, out], actions: [{ label: "Close", kind: "primary", close: true }] });
  show();
}
