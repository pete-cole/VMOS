// Storage → Network and cloud: NAS boxes and file servers (SMB, NFS, iSCSI) and cloud storage that this server is connected to, what each is used for,
// and how to give one to a machine, share it again, or keep machines' volumes on it. The cloud wizard itself is in storcloud.js.
import { h, icon, clear, toast, modal } from "../dom.js";
import { api } from "../api.js";
import { field, note, chip, copyLine, needsNote, stepList, shareNameOf } from "./storui.js";
import { shareDialog } from "./storshare.js";

const KINDS = [["smb", "Windows file sharing (SMB)", "Synology, QNAP, TrueNAS, a Windows PC or server, a Linux Samba server, a router with a USB drive."], ["nfs", "NFS", "Linux and Unix servers, TrueNAS, Synology, QNAP, Proxmox, ESXi datastores."], ["iscsi", "iSCSI (a whole disk over the network)", "A disk on a NAS that appears here as a drive. For databases and big pools."]];

/** What to switch on at the NAS first, for the kinds and brands people ask about. */
const ON_THE_NAS = {
  smb: [["Synology", "Control Panel → File Services → SMB: switch SMB on. Control Panel → Shared Folder → Create (or Edit → Permissions) and give a user Read/Write. The share's name is the name you typed there."],
    ["QNAP", "Control Panel → Network & File Services → Win/Mac/NFS → Microsoft Networking: on. Control Panel → Privilege → Shared Folders → Edit Shared Folder Permissions."],
    ["TrueNAS", "Datasets → Add Dataset (share type SMB). Shares → Windows (SMB) Shares → Add → pick the dataset, then Services → SMB: start and tick Start Automatically. Make a user with a password (Credentials → Local Users)."],
    ["Windows PC or server", "Right-click the folder → Properties → Sharing → Advanced Sharing → Share this folder → Permissions. Use a normal Windows user and its password (a Microsoft account's email works too)."],
    ["Linux with Samba", "sudo apt install samba; add a [share] section in /etc/samba/smb.conf; sudo smbpasswd -a youruser; sudo systemctl restart smbd."]],
  nfs: [["Synology", "Control Panel → File Services → NFS: Enable NFS (and NFSv4.1). Shared Folder → Edit → NFS Permissions → Create: put this server's address in Hostname or IP, privilege Read/Write, squash “Map all users to admin” or “No mapping”, tick Allow connections from non-privileged ports."],
    ["QNAP", "Control Panel → Network & File Services → Win/Mac/NFS → NFS Service: enable. Shared Folders → Edit Shared Folder Permissions → NFS host access: add this server's address."],
    ["TrueNAS", "Shares → Unix (NFS) Shares → Add → pick the dataset, then under Networks / Hosts add this server's address. Services → NFS: start. Set Maproot/Mapall user to the dataset's owner."],
    ["Linux", "sudo apt install nfs-kernel-server; add “/srv/share  SERVER_IP(rw,sync,no_subtree_check)” to /etc/exports; sudo exportfs -ra."]],
  iscsi: [["TrueNAS", "Sharing → Block Shares (iSCSI) → Wizard: make a Zvol, a Portal, an Initiator group that allows this server's address, then a Target. The IQN is the Base Name plus the Target name."],
    ["Synology", "SAN Manager (or iSCSI Manager) → iSCSI → Target → Create; add a LUN. Under CHAP set a user and a password of at least 12 characters if you want a login."],
    ["QNAP", "iSCSI & Fibre Channel → Create Target and LUN. The IQN is shown beside the target."],
    ["Linux", "sudo apt install targetcli-fb; make a backstore, a target and a LUN, then allow this server's initiator name (see /etc/iscsi/initiatorname.iscsi on this server)."]]
};

const placeOf = (c) => (c.kind === "cloud" ? "Cloud storage" : c.kind === "iscsi" ? "iSCSI disk" : c.kind === "smb" ? "SMB share" : "NFS export");

/** The Network and cloud tab. `ctx` has { o (getter), changing, reload, setTab, install, waitJob, refresh, openCloud }. */
export function netTab(ctx) {
  const o = ctx.o;
  const head = h("div", { class: "row", style: { gap: "8px", flexWrap: "wrap" } },
    h("button", { class: "btn primary", type: "button", onclick: () => ctx.openCloud() }, icon("globe", 16), "Connect cloud storage"),
    h("button", { class: "btn", type: "button", onclick: () => nasDialog(ctx) }, icon("net", 16), "Connect a NAS or file server"),
    h("button", { class: "btn", type: "button", onclick: () => discoverDialog(ctx) }, icon("search", 16), "Find NAS devices on my network"));
  return h("div", { class: "stack", style: { gap: "12px" } }, head,
    o.conns.length ? o.conns.map((c) => connCard(ctx, c)) : h("div", { class: "card stack", style: { gap: "8px" } }, h("b", {}, "Nothing connected yet"),
      h("p", { class: "muted", style: { margin: 0 } }, "Connect a NAS on your network, or cloud storage such as Amazon S3, Microsoft Azure, Google Cloud, Backblaze, Wasabi, or one of fifty others. A connected folder can be shared again from this server, given to a machine, or (for a NAS) used to keep machines' volumes."),
      h("div", { class: "row", style: { gap: "8px", flexWrap: "wrap" } }, h("button", { class: "btn primary", type: "button", onclick: () => ctx.openCloud() }, icon("globe", 16), "Choose a cloud service"), h("button", { class: "btn", type: "button", onclick: () => nasDialog(ctx) }, icon("net", 16), "Connect a NAS"))));
}

function connCard(ctx, c) {
  const ok = c.state === "ok";
  const urls = Object.entries(c.urls || {}).filter(([, v]) => v);
  return h("div", { class: "card stack st-conn", style: { gap: "10px" } },
    h("div", { class: "row", style: { gap: "10px", flexWrap: "wrap" } }, icon(c.kind === "cloud" ? "globe" : c.kind === "iscsi" ? "drive" : "net", 22), h("b", { style: { fontSize: "17px" } }, c.name), chip(c.kind === "cloud" ? c.platform_name : placeOf(c), "lit"),
      ok ? chip(c.kind === "iscsi" ? "Logged in" : "Connected", "ok") : chip("Not connected", "bad", c.why), c.ro ? chip("Read only") : null, c.pool ? chip("Holds machines' volumes", "lit") : null, c.shares ? chip(`${c.shares} share${c.shares > 1 ? "s" : ""}`) : null),
    ok ? null : note("warn", c.why),
    c.kind === "cloud" ? h("small", { class: "muted" }, `Seen in this server at ${c.mount} · files are kept ${c.cache === "full" ? "in full on this server's drive while in use" : c.cache === "off" ? "nowhere on this server (slow, but uses no space)" : "briefly on this server while they upload"} · up to ${c.cache_gb} GB of room used for that`) : c.kind === "iscsi" ? h("small", { class: "muted" }, "The disk appears under Drives. Make it a pool there, or give it its own filesystem.") : h("small", { class: "muted" }, `Seen in this server at ${c.mount}`),
    urls.length ? h("div", { class: "st-urls" }, urls.map(([k, v]) => copyLine(k, v))) : null,
    h("div", { class: "row", style: { gap: "8px", flexWrap: "wrap" } },
      c.kind !== "iscsi" ? h("button", { class: "btn sm", type: "button", disabled: !ok, onclick: () => shareDialog(ctx, null, { where: { type: "conn", conn: c.id, sub: "" }, name: shareNameOf(c.name) }) }, icon("share", 14), "Share it from this server") : null,
      c.kind !== "iscsi" ? h("button", { class: "btn sm", type: "button", disabled: !ok, onclick: () => attachDialog(ctx, c) }, icon("cube", 14), "Give it to a machine") : null,
      c.kind === "cloud" && c.platform ? h("button", { class: "btn sm", type: "button", onclick: () => ctx.openCloud({ pid: c.platform, connId: c.id, name: c.name, tab: "use" }) }, icon("terminal", 14), "How to use it") : null,
      c.can_pool ? h("button", { class: "btn sm", type: "button", disabled: !ok && !c.pool, onclick: () => poolToggle(ctx, c) }, icon("drive", 14), c.pool ? "Stop keeping volumes here" : "Keep machines' volumes here") : null,
      h("span", { style: { flex: 1 } }),
      h("button", { class: ok ? "btn sm ghost" : "btn sm primary", type: "button", disabled: ok, title: ok ? "The connection is good, so there is nothing to reconnect." : "Connect it again with the login that is kept.", onclick: () => reconnect(ctx, c) }, icon("refresh", 14), "Reconnect"),
      h("button", { class: "btn sm ghost", type: "button", onclick: () => settingsDialog(ctx, c) }, icon("sliders", 14), "Settings"),
      h("button", { class: "btn sm ghost", type: "button", onclick: () => disconnectDialog(ctx, c) }, icon("trash", 14), "Disconnect…")));
}

async function reconnect(ctx, c) {
  const r = await ctx.changing(`Connect “${c.name}” again with the login that is kept.`, (pw) => api(`/api/stor/conns/${c.id}/reconnect`, { admin_password: pw }));
  if (r) { toast("Connecting again…", "info"); ctx.reload(); }
}

async function poolToggle(ctx, c) {
  const on = !c.pool;
  const r = await ctx.changing(on ? `Let machines' volumes be kept on “${c.name}”.` : `Stop keeping machines' volumes on “${c.name}”.`, (pw) => api(`/api/stor/conns/${c.id}/pool`, { admin_password: pw, on }));
  if (r) { toast(on ? "Done. It now shows under Pools, and you can make a volume on it. Keep in mind it is only as fast and as safe as the network and the NAS." : "Done.", "ok", 8000); ctx.reload(); }
}

function disconnectDialog(ctx, c) {
  const conf = h("input", { class: "input", type: "text", autocomplete: "off", placeholder: c.name, "aria-label": "Type the connection's name" });
  const m = modal({ title: `Disconnect “${c.name}”?`, kind: "danger", body: [h("p", {}, c.kind === "cloud" ? "This server stops showing the cloud storage. Nothing in the cloud is deleted." : c.kind === "iscsi" ? "This server logs out of the iSCSI target. Nothing on the NAS is deleted." : "This server stops showing the NAS folder. Nothing on the NAS is deleted."),
    c.shares ? note("warn", "Folders from this connection are shared from this server. Stop sharing them first.") : null, h("p", { class: "muted" }, `Type “${c.name}” to confirm:`), conf],
  actions: [{ label: "Cancel", kind: "ghost", close: true }, { label: "Disconnect", kind: "danger", close: false, onclick: async () => {
    const r = await ctx.changing(`Disconnect “${c.name}”.`, (pw) => api(`/api/stor/conns/${c.id}/disconnect`, { admin_password: pw, confirm: conf.value }));
    if (r) { m.close(); toast("Disconnecting…", "info"); ctx.reload(); }
  } }] });
}

function settingsDialog(ctx, c) {
  const name = h("input", { class: "input", type: "text", maxlength: 40, value: c.name, "aria-label": "Name" });
  const ro = h("input", { type: "checkbox", checked: !!c.ro });
  const cache = h("select", { class: "input", "aria-label": "Local copy" }, [["writes", "Keep files being written until they are uploaded (recommended)"], ["full", "Keep every file that is read or written (fastest, uses room)"], ["off", "Keep nothing (slowest, no room used)"]].map(([k, t]) => h("option", { value: k, selected: c.cache === k }, t)));
  const gb = h("input", { class: "input", type: "number", min: 1, max: 2000, value: c.cache_gb || 10, style: { maxWidth: "120px" }, "aria-label": "Room in GB" });
  const body = [field("Name", name), h("label", { class: "dir-check" }, ro, h("span", {}, h("b", {}, "Read only"), h("small", { class: "muted" }, " This server and everything that uses it can look, never change."))),
    c.kind === "cloud" ? field("Local copy on this server", cache, { help: "Cloud storage is slower than a drive. Files being written are held here until they are uploaded, so programs do not wait. “Full” also keeps what was read, which makes repeated reads quick." }) : null,
    c.kind === "cloud" ? field("Room it may use (GB)", gb, { help: "At most this much of this server's drive is used for that local copy." }) : null,
    h("p", { class: "muted" }, c.kind === "cloud" ? "To change the keys or the folder, connect it again from the cloud wizard: it replaces this connection and keeps its name." : "To change the address, the share or the login, connect it again with “Replace”: it keeps this connection's name and its shares."),
    h("div", { class: "row", style: { gap: "8px" } }, c.kind === "cloud" ? h("button", { class: "btn", type: "button", onclick: () => { m.close(); ctx.openCloud({ pid: c.platform, replace: c.id, name: c.name, ro: c.ro, cache: c.cache, cache_gb: c.cache_gb, tab: "yado" }); } }, icon("key", 14), "Change keys or folder…") : h("button", { class: "btn", type: "button", onclick: () => { m.close(); nasDialog(ctx, c); } }, icon("key", 14), "Change address or login…"))];
  const m = modal({ title: `Settings for “${c.name}”`, body, actions: [{ label: "Cancel", kind: "ghost", close: true }, { label: "Save and reconnect", kind: "primary", close: false, onclick: async () => {
    const ch = { name: name.value, ro: ro.checked, ...(c.kind === "cloud" ? { cache: cache.value, cache_gb: +gb.value } : {}) };
    const r = await ctx.changing(`Change the settings of “${c.name}”.`, (pw) => api(`/api/stor/conns/${c.id}/reconnect`, { admin_password: pw, ...ch }));
    if (r) { m.close(); toast("Reconnecting with the new settings…", "info"); ctx.reload(); }
  } }] });
}

// ---- give a connected folder to a machine ---------------------------------------------------------------------------------------------------------------
export function attachDialog(ctx, c, pre = null) {
  const o = ctx.o;
  if (!o.machines.length) return toast("There are no machines yet.", "info");
  const sel = h("select", { class: "input", "aria-label": "Machine" }, o.machines.map((m) => h("option", { value: m.id, selected: pre === m.id }, `${m.name} (${m.os})`)));
  const ro = h("input", { type: "checkbox", checked: !!c.ro, disabled: !!c.ro });
  const m = modal({ title: `Give “${c.name}” to a machine`, body: [note("info", "Yado One shares it from this server with a new sign-in made only for that machine, opens the firewall for just that machine and just that kind of sharing, and shows you what to type inside the machine. The machine never gets the cloud or NAS login."),
    needsNote(o, ["share_smb"], ctx.install), field("Which machine", sel), h("label", { class: "dir-check" }, ro, h("span", {}, h("b", {}, "Read only"), h("small", { class: "muted" }, c.ro ? " This connection is read only already." : " The machine can look but not change.")))],
  actions: [{ label: "Cancel", kind: "ghost", close: true }, { label: "Give it", kind: "primary", close: false, onclick: async () => {
    const vm = o.machines.find((x) => x.id === sel.value);
    const r = await ctx.changing(`Give “${c.name}” to the machine “${vm ? vm.name : ""}”.`, (pw) => api(`/api/stor/conns/${c.id}/attach`, { admin_password: pw, vm: sel.value, ro: ro.checked }));
    if (r) { m.close(); attachedDialog(ctx, c, r); ctx.reload(); }
  } }] });
}

export function attachedDialog(ctx, c, r) {
  modal({ wide: true, title: `“${c.name}” is ready for ${r.machine}`, body: [note("warn", h("b", {}, "Write the password down now. "), "It is shown only here. Yado One does not keep it. If you lose it, give the folder to the machine again and a new one is made."),
    h("div", { class: "st-urls" }, copyLine("Address", r.urls.smb_windows || r.urls.smb_url), copyLine("Name", r.user), copyLine("Password", r.password)),
    h("p", { class: "muted" }, `These are the steps inside ${r.machine} (${r.os}). The server's address as that machine sees it is ${r.host}.`), stepList(r.steps.map((s) => ({ ...s, cmd: (s.cmd || "").replace(/<password>/g, r.password) })))], actions: [{ label: "Close", kind: "primary", close: true }] });
}

// ---- NAS ----------------------------------------------------------------------------------------------------------------------------------------------------
export function nasDialog(ctx, edit = null, pre = {}) {
  const o = ctx.o;
  let kind = edit ? edit.kind : pre.kind || "smb";
  const f = {
    name: h("input", { class: "input", type: "text", maxlength: 40, value: edit ? edit.name : pre.name || "", placeholder: "e.g. Office NAS", "aria-label": "Name" }),
    host: h("input", { class: "input", type: "text", maxlength: 253, value: edit ? edit.host : pre.host || "", placeholder: "192.168.1.20 or nas.local", "aria-label": "Address of the NAS", autocomplete: "off" }),
    share: h("input", { class: "input", type: "text", maxlength: 240, value: edit ? edit.share || "" : "", placeholder: "e.g. backup", "aria-label": "Share name", autocomplete: "off" }),
    user: h("input", { class: "input", type: "text", maxlength: 64, value: edit ? edit.user || "" : "", "aria-label": "User", autocomplete: "off" }),
    password: h("input", { class: "input", type: "password", maxlength: 200, "aria-label": "Password", autocomplete: "new-password", placeholder: edit ? "type it again" : "" }),
    domain: h("input", { class: "input", type: "text", maxlength: 64, value: edit ? edit.domain || "" : "", placeholder: "only for a company network", "aria-label": "Domain" }),
    vers: h("select", { class: "input", "aria-label": "Version" }),
    exportp: h("input", { class: "input", type: "text", maxlength: 240, list: "st-exp-list", value: edit ? edit.export || "" : "", placeholder: "e.g. /volume1/shared", "aria-label": "NFS folder", autocomplete: "off" }),
    iqn: h("input", { class: "input", type: "text", maxlength: 240, value: edit ? edit.iqn || "" : "", placeholder: "iqn.2005-10.org.freenas.ctl:backup", "aria-label": "Target name", autocomplete: "off" }),
    port: h("input", { class: "input", type: "number", min: 1, max: 65535, value: edit && edit.port ? edit.port : "", placeholder: "default", style: { maxWidth: "120px" }, "aria-label": "Port" }),
    chap_user: h("input", { class: "input", type: "text", maxlength: 64, value: edit ? edit.chap_user || "" : "", "aria-label": "CHAP user", autocomplete: "off" }),
    chap_password: h("input", { class: "input", type: "password", maxlength: 300, "aria-label": "CHAP password", autocomplete: "new-password" }),
    ro: h("input", { type: "checkbox", checked: edit ? !!edit.ro : false })
  };
  const expList = h("datalist", { id: "st-exp-list" });
  const urlLine = h("div", { class: "st-urls" }), probeOut = h("div"), pkgs = h("div"), onNas = h("div"), kindRow = h("div", { class: "st-opts" }), fields = h("div", { class: "stack", style: { gap: "4px" } });
  const paintVers = () => {
    clear(f.vers).append(...(kind === "nfs" ? [["", "Let it choose (recommended)"], ["4.2", "4.2"], ["4.1", "4.1"], ["4.0", "4.0"], ["3", "3 (older boxes)"]] : [["", "Let it choose (recommended)"], ["3.1.1", "3.1.1"], ["3.02", "3.0.2"], ["3.0", "3.0"], ["2.1", "2.1 (very old boxes)"], ["2.0", "2.0"]]).map(([v, t]) => h("option", { value: v, selected: edit && edit.vers === v }, t)));
  };
  const paintUrl = () => {
    clear(urlLine);
    const host = f.host.value.trim() || "nas";
    if (kind === "smb") urlLine.append(copyLine("Windows", `\\\\${host}\\${(f.share.value || "share").replace(/\//g, "\\")}`), copyLine("Mac and Linux", `smb://${host}/${f.share.value || "share"}`));
    else if (kind === "nfs") urlLine.append(copyLine("Linux and macOS", `${host}:${f.exportp.value || "/export"}`), copyLine("As a link", `nfs://${host}${f.exportp.value || "/export"}`));
    else urlLine.append(copyLine("Portal", `${host}:${f.port.value || 3260}`), copyLine("Target", f.iqn.value || "iqn.…"));
  };
  const paintFields = () => {
    clear(fields);
    const g = (label, el, opts) => field(label, el, opts);
    if (kind === "smb") fields.append(h("div", { class: "dir-two" }, g("Share name on the NAS", f.share, { help: "The name of the shared folder on the NAS, as it appears after the server's name: \\\\nas\\backup has the share name backup. A sub-folder can follow, like backup/photos." }), g("Version", f.vers, { help: "Leave on “Let it choose”. Only an old NAS or a very strict one needs a fixed version." })),
      h("div", { class: "dir-two" }, g("User", f.user, { help: "A user made on the NAS for this. Leave empty for a share that needs no login (guest)." }), g("Password", f.password)), g("Domain", f.domain, { help: "Only for a Windows domain (a company network). Home and small-office NAS boxes do not use one." }));
    else if (kind === "nfs") fields.append(h("div", { class: "dir-two" }, g("Folder on the NAS (export)", h("div", {}, f.exportp, expList, h("div", { class: "row", style: { marginTop: "6px", gap: "8px" } }, h("button", { class: "btn sm", type: "button", onclick: lookExports }, icon("search", 14), "Look up what the NAS offers"))), { help: "The folder the NAS allows this server to open. It starts with a slash." }), g("Version", f.vers, { help: "Leave on “Let it choose”." })));
    else fields.append(g("Target name (IQN)", f.iqn, { help: "The iSCSI target's name, as shown on the NAS. It looks like iqn.2005-10.org.freenas.ctl:backup." }), h("div", { class: "dir-two" }, g("CHAP user", f.chap_user, { help: "Optional. If the target asks for a login, this is its name." }), g("CHAP password", f.chap_password, { help: "At least 12 characters, as iSCSI requires. Yado One keeps it encrypted, and cannot show it again." })), g("Port", f.port, { help: "3260 unless the NAS says otherwise." }));
    paintVers(); paintUrl();
    clear(pkgs).append(needsNote(o, [kind], ctx.install));
    clear(onNas).append(h("details", { class: "st-na" }, h("summary", {}, "First, what to switch on at the NAS"), h("div", { class: "stack", style: { gap: "8px", padding: "6px 0" } }, ON_THE_NAS[kind].map(([b, t]) => h("div", {}, h("b", {}, b), h("p", { class: "muted", style: { margin: "2px 0 0" } }, t))),
      h("p", { class: "muted" }, "On any NAS: make a user just for Yado One and give it only the folder it needs, rather than using the NAS's own administrator."))));
  };
  const paintKinds = () => {
    clear(kindRow).append(...KINDS.map(([k, t, d]) => h("button", { type: "button", class: `st-opt ${kind === k ? "on" : ""}`, disabled: !!edit, "aria-pressed": String(kind === k), onclick: () => { kind = k; paintKinds(); paintFields(); } }, h("b", {}, t), h("small", { class: "muted" }, d))));
  };
  async function lookExports() {
    const hs = f.host.value.trim(); if (!hs) return toast("Type the NAS's address first.", "error");
    try { const r = await api("/api/stor/nas/exports", { kind: "nfs", host: hs }); clear(expList).append(...r.exports.map((e) => h("option", { value: e }))); toast(r.exports.length ? `The NAS offers: ${r.exports.join(", ")}. Click the field and pick one.` : "The NAS did not list anything. Type the folder by hand.", "info", 8000); } catch (e) { toast(e.message, "error"); }
  }
  async function probe() {
    const hs = f.host.value.trim(); if (!hs) return toast("Type the NAS's address first.", "error");
    clear(probeOut).append(h("div", { class: "row muted" }, h("span", { class: "spin" }), "Trying to reach it…"));
    try { const r = await api("/api/stor/nas/probe", { kind, host: hs, port: f.port.value ? +f.port.value : null }); clear(probeOut).append(note(r.ok ? "ok" : "bad", r.ok ? `This server can reach ${r.host} on port ${r.port}.` : r.why)); } catch (e) { clear(probeOut).append(note("bad", e.message)); }
  }
  [f.host, f.share, f.exportp, f.iqn, f.port].forEach((e) => e.addEventListener("input", paintUrl));
  const body = [edit ? note("info", "Connecting again replaces this connection. Its name and its shares are kept. Type the password again: Yado One does not show saved ones.") : null, h("p", { class: "muted", style: { marginTop: 0 } }, "How does the NAS or file server share its storage?"), kindRow, onNas, pkgs,
    h("div", { class: "dir-two" }, field("Name", f.name, { help: "Only for you: how this connection is shown on Yado One." }), field("Address of the NAS", h("div", {}, f.host, h("div", { class: "row", style: { marginTop: "6px", gap: "8px" } }, h("button", { class: "btn sm", type: "button", onclick: probe }, icon("wifi", 14), "Check that this server can reach it"), h("button", { class: "btn sm", type: "button", onclick: () => { m.close(); discoverDialog(ctx, kind); } }, icon("search", 14), "Find it for me"))), { help: "The NAS's name (nas.local) or its address (192.168.1.20). A fixed address is safer than a name." })),
    probeOut, fields, field("The address as other computers write it", urlLine, { hint: "Check it against what the NAS's own screen shows." }), h("label", { class: "dir-check" }, f.ro, h("span", {}, h("b", {}, "Read only"), h("small", { class: "muted" }, " This server can look but never change anything on it.")))];
  const m = modal({ title: edit ? `Change “${edit.name}”` : "Connect a NAS or file server", wide: true, body, actions: [{ label: "Cancel", kind: "ghost", close: true }, { label: edit ? "Replace the connection" : "Connect it", kind: "primary", close: false, onclick: async () => {
    const spec = { kind, name: f.name.value, host: f.host.value, share: f.share.value, export: f.exportp.value, user: f.user.value, domain: f.domain.value, password: f.password.value, vers: f.vers.value, port: f.port.value ? +f.port.value : null, iqn: f.iqn.value, chap_user: f.chap_user.value, chap_password: f.chap_password.value, ro: f.ro.checked, replace: edit ? edit.id : "" };
    const r = await ctx.changing(`${edit ? "Replace" : "Make"} the connection “${spec.name}” to ${spec.host}.`, (pw) => api("/api/stor/nas/connect", { admin_password: pw, ...spec }));
    if (r) { m.close(); toast("Connecting…", "info"); ctx.setTab("net"); ctx.reload(); }
  } }] });
  paintKinds(); paintFields();
  setTimeout(() => f.name.focus(), 50);
  return m;
}

// ---- finding NAS boxes ---------------------------------------------------------------------------------------------------------------------------------
export function discoverDialog(ctx, kind = "smb") {
  const out = h("div", { class: "stack", style: { gap: "8px" } }, h("div", { class: "row muted" }, h("span", { class: "spin" }), "Looking at your network. This takes up to a minute."));
  const m = modal({ title: "Find NAS devices on my network", wide: true, body: [h("p", { class: "muted", style: { marginTop: 0 } }, "Yado One tries each address on the networks this server is on, and notes which ones answer as a file server (SMB, NFS or iSCSI). Nothing is sent to the Internet and nothing is changed on any device."), out], actions: [{ label: "Close", kind: "primary", close: true }] });
  api("/api/stor/nas/discover", {}).then((r) => {
    clear(out);
    out.append(h("small", { class: "muted" }, `Looked on: ${r.networks.join(", ") || "no network found"}`));
    if (!r.found.length) { out.append(note("info", "Nothing answered as a file server. The NAS may be off, on another network, or have file sharing switched off. You can still connect to it if you know its address.")); return; }
    for (const f of r.found) {
      const ports = [["smb", "SMB"], ["nfs", "NFS"], ["iscsi", "iSCSI"]].filter(([k]) => f.ports[k]);
      out.append(h("div", { class: "row card", style: { gap: "10px", flexWrap: "wrap", alignItems: "center" } }, icon("net", 18), h("b", {}, f.name || f.host), f.name ? h("span", { class: "muted" }, f.host) : null, ...ports.map(([k, t]) => chip(t, "lit")), f.have ? chip("Already connected", "ok") : null, h("span", { style: { flex: 1 } }),
        ports.map(([k, t]) => h("button", { class: "btn sm", type: "button", onclick: () => { m.close(); nasDialog(ctx, null, { kind: k, host: f.host, name: f.name ? f.name.split(".")[0] : "" }); } }, `Connect with ${t}`))));
    }
  }).catch((e) => { clear(out).append(note("bad", e.message)); });
}
