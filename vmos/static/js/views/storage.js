// Storage: the server's drives, storage pools (one drive, or several joined with RAID), volumes (encrypted virtual disks) that machines are given, shared folders (SMB and NFS),
// and connections to a NAS or to cloud storage. The shares, the connections and the cloud wizard are in storshare.js, stornet.js and storcloud.js.
// The page starts from what the person wants to do ("I added new drives", "keep my data safe", "I need more space for a machine") and says everything in plain words. Nothing about a real
// drive changes until the administrator's password is given on the last step, after the exact commands have been shown. Every field has a "?" bubble that says what it is.
import { h, icon, clear, toast, modal, askAdmin, ago } from "../dom.js";
import { api } from "../api.js";
import { menuButton } from "./common.js";
import { GB, fmt, pct, field, note, code, chip, bar, OSES, jobBody } from "./storui.js";
import { sharesTab, shareDialog } from "./storshare.js";
import { netTab, nasDialog } from "./stornet.js";
import { cloudWizard } from "./storcloud.js";
import { vmBackupTab } from "./storvmbk.js";

const STATE = { system: ["System", "info"], pool: ["In a pool", "ok"], raid: ["Part of a RAID", "warn"], busy: ["In use", "warn"], data: ["Holds data", "warn"], free: ["Free", "ok"] };
const POOLST = { ok: "ok", offline: "bad", degraded: "bad", rebuilding: "warn", checking: "warn", inactive: "bad" };
const FLOW = [["drives", "Drives", "Pick what to use"], ["layout", "Layout", "How to join them"], ["name", "Name", "Name and format"], ["review", "Review", "Check, then create"], ["make", "Making it", "Watch it happen"]];

function health(d) {
  const x = d.health;
  if (!x) return null;
  if (x.ok === false) return chip("Failing", "bad", "The drive's own health check failed.");
  if ((x.realloc || 0) > 0 || (x.pending || 0) > 0) return chip("Bad sectors", "warn", `${x.realloc || 0} moved, ${x.pending || 0} waiting`);
  if (x.ok === null || x.ok === undefined) return chip("No health data", "", x.note || "");
  return chip(`Healthy${x.temp ? ` · ${x.temp}°C` : ""}`, "ok", x.hours ? `${x.hours} hours of use` : "");
}

function flow(at) {
  const i = FLOW.findIndex((f) => f[0] === at);
  return h("ol", { class: "dir-flow", style: { gridTemplateColumns: `repeat(${FLOW.length},1fr)` }, "aria-label": "Steps from start to finish" }, FLOW.map(([id, l, d], n) => h("li", { class: `${n < i ? "done" : ""} ${n === i ? "now" : ""}`, ...(n === i ? { "aria-current": "step" } : {}) },
    h("span", { class: "no" }, n < i ? icon("check", 14) : String(n + 1)), h("span", { class: "tx" }, h("b", {}, l), h("small", {}, d)))));
}

export function mount() {
  const el = h("div", { class: "stack dir stp", style: { gap: "20px" } });
  let o = null, vmbk = null, tab = "overview", wiz = null, cw = null, timer = null, dead = false, busy = false, again = false, sig = "", dismissed = "", planBusy = false;

  const changing = async (why, fn) => {
    const pw = await askAdmin(why);
    if (pw == null) return null;
    try { return await fn(pw); } catch (e) { toast(e.message, "error"); return null; }
  };

  // ---- loading -------------------------------------------------------------------------------------------------------------------------------------
  async function load(force) {
    if (dead) return;
    if (busy) { again = again || !!force; return; }                          // a change made while the last answer was on its way: ask once more when it arrives
    busy = true;
    try {
      const [s, vb] = await Promise.all([api("/api/stor"), api("/api/vmbackup").catch(() => null)]);   // VM Backups is its own subsystem; a failure there should not take the whole Storage page down
      const k = JSON.stringify({ ...s, at: 0, vb });
      o = s; vmbk = vb;
      if (force || k !== sig) { sig = k; if (!cw && (!wiz || wiz.step === "make")) draw(); }            // a wizard that is being filled in is left alone (a redraw would take the cursor out of a field)
    } catch (e) { if (!o) clear(el).append(note("bad", e.message)); } finally { busy = false; }
    clearTimeout(timer);
    if (again) { again = false; return load(true); }
    if (!dead) timer = setTimeout(() => load(), o && o.job && o.job.state === "running" ? 1500 : 5000);
  }
  const reload = () => load(true);

  // What the other screens (shares, network and cloud, the cloud wizard) use of this page.
  /** Wait for the helper's job with this id; calls on(job) at each look. Resolves with the finished job, or null when it cannot be followed. */
  async function waitJob(jid, on) {
    if (!jid) return null;
    for (let i = 0; i < 600 && !dead; i++) {
      let j = null;
      try { j = (await api("/api/stor/job")).job; } catch { /* try again */ }
      if (j && j.id === jid) { if (on) on(j); if (j.state !== "running") return j; }
      await new Promise((r) => setTimeout(r, 1000));
    }
    return null;
  }
  /** Install packages on the server (Samba, NFS, rclone ...) and wait for it. Resolves true when it worked. */
  async function install(pk) {
    const r = await changing(`Install ${pk.join(", ")} on this server.`, (pw) => api("/api/stor/packages", { admin_password: pw, packages: pk }));
    if (!r) return false;
    dismissed = ""; await load(true);
    const j = await waitJob(r.job);
    await load(true);
    return !!j && j.state === "done";
  }
  const ctx = { get o() { return o; }, get vmbk() { return vmbk; }, changing, reload, refresh: () => load(true), install, waitJob, setTab: (t) => { tab = t; }, openCloud: (pre) => openCloud(pre), openNas: () => nasDialog(ctx) };
  function openCloud(pre = {}) {
    if (!o) return;
    if (!o.helper.ok && !o.demo) return toast("The storage helper is not installed yet. See the note at the top of the page.", "error", 8000);
    cw = { ...pre }; wiz = null;
    clear(el).append(cloudWizard(ctx, cw, closeCloud));
    scrollTo(0, 0);
  }
  function closeCloud() { cw = null; tab = "net"; sig = ""; load(true); }

  function draw() {
    if (!o) return;
    if (cw) return;                                                                          // the cloud wizard fills the page by itself
    if (wiz) return drawWizard();
    const jobOn = o.job && (o.job.state === "running" || o.job.id !== dismissed);
    clear(el).append(head(), o.demo ? note("info", h("b", {}, "This is a preview. "), "The drives below are made up, so you can try everything: making pools, RAID, volumes. Nothing here touches a real drive.") : null,
      !o.helper.ok ? note("warn", h("b", {}, "The storage helper is not installed yet. "), `${o.helper.why} You can look at your drives, but not change them. On the server, run this once:`, code(o.helper.fix, "the update command")) : null,
      o.missing.length ? note("warn", h("b", {}, "Some storage tools are missing. "), "Run this on the server, then press “Search for new drives”:", code(`sudo apt install ${o.missing.join(" ")}`, "the install command")) : null,
      jobOn ? jobCard() : null, ...o.alerts.map((a) => note(a.level === "bad" ? "bad" : a.level === "warn" ? "warn" : "info", a.text)), tabs(),
      tab === "overview" ? overview() : tab === "drives" ? drives() : tab === "pools" ? pools() : tab === "volumes" ? volumes() : tab === "shares" ? sharesTab(ctx) : tab === "net" ? netTab(ctx) : vmBackupTab(ctx));
  }

  const addMenu = menuButton([
    { icon: "drive", label: "Drives or a RAID pool", desc: "Use new drives on this server, alone or joined with RAID.", onclick: () => startWizard() },
    { icon: "disc", label: "A volume for a machine", desc: "An extra encrypted disk that machines can use.", onclick: () => volumeDialog() },
    { icon: "share", label: "A shared folder", desc: "Let other computers open a folder from this server (SMB or NFS).", onclick: () => shareDialog(ctx) },
    { icon: "net", label: "A NAS or file server", desc: "Connect a Synology, QNAP, TrueNAS, Windows or Linux file server.", onclick: () => nasDialog(ctx) },
    { icon: "globe", label: "Cloud storage", desc: "A wizard for Azure, Amazon, Google and about fifty more.", onclick: () => openCloud() }], "Add storage", { text: "Add storage", icon: "plus", cls: "btn primary" });
  const head = () => h("div", { class: "dir-head" }, h("div", {}, h("h1", {}, "Storage"), h("p", { class: "muted" }, "Add drives, join them into a pool (with RAID if you want protection), make volumes your machines can use, share folders over the network, and connect a NAS or cloud storage. Each step says what it does in plain words, and shows the exact commands before anything is changed.")),
    h("div", { class: "row", style: { gap: "8px", flexWrap: "wrap" } }, h("button", { class: "btn", type: "button", onclick: rescan }, icon("refresh", 16), "Search for new drives"), addMenu));
  const tabs = () => h("div", { class: "dir-tabs", role: "tablist", "aria-label": "Storage sections" }, [["overview", "Start here"], ["drives", `Drives (${o.disks.length})`], ["pools", `Pools (${o.pools.filter((p) => p.id !== "system").length})`], ["volumes", `Volumes (${o.volumes.length})`], ["shares", `Shares (${o.shares.length})`], ["net", `Network and cloud (${o.conns.length})`],
    ["vmbk", `VM Backups${vmbk && vmbk.plan.machines.length ? ` (${vmbk.plan.machines.length})` : ""}`]].map(([k, t]) =>
    h("button", { class: `dir-tab ${tab === k ? "on" : ""}`, type: "button", role: "tab", "aria-selected": String(tab === k), onclick: () => { tab = k; draw(); } }, t)));

  async function rescan() {
    try { await api("/api/stor/rescan", {}); toast("Looking for new drives…", "info"); dismissed = ""; reload(); } catch (e) { toast(e.message, "error"); }
  }

  // ---- the job the helper is doing ------------------------------------------------------------------------------------------------------------------------
  function jobCard() {
    const j = o.job;
    return h("div", { class: "card stack", style: { gap: "10px" } }, jobBody(j), j.state !== "running" ? h("div", {}, h("button", { class: "btn sm ghost", type: "button", onclick: () => { dismissed = j.id; draw(); } }, "Dismiss")) : null);
  }

  // ---- start here ------------------------------------------------------------------------------------------------------------------------------------------
  function overview() {
    const free = o.disks.filter((d) => d.state === "free").length, data = o.disks.filter((d) => d.state === "data").length;
    const real = o.pools.filter((p) => p.id !== "system");
    const total = real.reduce((a, p) => a + p.total, 0), used = real.reduce((a, p) => a + p.used, 0);
    const card = (ic, title, text, btn, onclick, kind = "") => h("div", { class: `card st-start ${kind}` }, h("div", { class: "st-ic" }, icon(ic, 26)), h("div", { class: "stack", style: { gap: "4px", flex: 1 } }, h("b", {}, title), h("p", { class: "muted", style: { margin: 0 } }, text)),
      h("button", { class: "btn", type: "button", onclick }, btn));
    return h("div", { class: "stack", style: { gap: "16px" } },
      h("div", { class: "pstats" }, h("div", {}, h("span", { class: "k" }, "Drives"), h("b", {}, String(o.disks.length)), h("span", { class: "muted" }, `${free} free${data ? `, ${data} with old data` : ""}`)),
        h("div", {}, h("span", { class: "k" }, "Pools"), h("b", {}, String(real.length)), h("span", { class: "muted" }, real.length ? `${fmt(used)} used of ${fmt(total)}` : "none yet")),
        h("div", {}, h("span", { class: "k" }, "Volumes"), h("b", {}, String(o.volumes.length)), h("span", { class: "muted" }, `${o.volumes.filter((v) => v.attach.length).length} given to machines`)),
        h("div", {}, h("span", { class: "k" }, "Shares"), h("b", {}, String(o.shares.length)), h("span", { class: "muted" }, o.shares.length ? `${o.shares.filter((x) => x.available).length} switched on` : "none yet")),
        h("div", {}, h("span", { class: "k" }, "Connections"), h("b", {}, String(o.conns.length)), h("span", { class: "muted" }, o.conns.length ? `${o.conns.filter((c) => c.state === "ok").length} connected` : "none yet"))),
      h("h3", { style: { margin: "6px 0 0" } }, "What do you want to do?"),
      h("div", { class: "st-starts" },
        card("plus", "I added new drives", free ? `${free} free drive${free > 1 ? "s" : ""} found. Make them into storage in a few clicks.` : "Plug the drives in, then press “Search for new drives”.", "Add storage", () => startWizard()),
        card("shield", "Keep my data safe if a drive fails", "Join two or more drives with RAID, so one can fail and nothing is lost. Yado One suggests the right kind.", "Set up protected storage", () => startWizard({ goal: "safe" })),
        card("folder", "Use drives that already have my data", o.adoptable.length ? `Found ${o.adoptable.length} you can use as they are: ${o.adoptable.map((a) => a.what).join("; ")}.` : "Nothing found that can be used as it is. A drive holding a Linux filesystem or a RAID array shows up here.", "Use what is there", adoptDialog, o.adoptable.length ? "" : "dim"),
        card("cube", "A machine needs more space", "Make a volume (an extra disk) and give it to one or more machines. Then see what to type inside Windows, Linux or macOS to use it.", "New volume", () => volumeDialog()),
        card("share", "Share a folder with other computers", o.shares.length ? `${o.shares.length} shared. Make another, or see how each one is opened from Windows, macOS and Linux.` : "Make a folder that other computers open like a drive: SMB for Windows and macOS, NFS for Linux. You choose who may sign in.", "Share a folder", () => shareDialog(ctx)),
        card("net", "Use a NAS or file server", o.conns.filter((c) => c.kind !== "cloud").length ? `${o.conns.filter((c) => c.kind !== "cloud").length} connected. Connect another, or let Yado One look for them on your network.` : "Connect a Synology, QNAP, TrueNAS, Windows or Linux file server (SMB, NFS or iSCSI). Yado One can find them for you.", "Connect a NAS", () => nasDialog(ctx)),
        card("globe", "Use cloud storage", o.conns.filter((c) => c.kind === "cloud").length ? `${o.conns.filter((c) => c.kind === "cloud").length} connected. Connect another service.` : `Pick from ${o.net.cloud_count} services: Amazon S3, Microsoft Azure, Google Cloud, Backblaze, Wasabi, Dropbox, your own SFTP and more. Each has its own steps, in the cloud and here.`, "Choose a service", () => openCloud())));
  }

  // ---- drives ----------------------------------------------------------------------------------------------------------------------------------------------
  function diskCard(d, extra) {
    const [t, k] = STATE[d.state] || ["", ""];
    return h("div", { class: `card st-disk ${d.state}` }, h("div", { class: "st-ic" }, icon("drive", 24)), h("div", { class: "stack", style: { gap: "3px", flex: 1, minWidth: 0 } },
      h("div", { class: "row", style: { gap: "8px", flexWrap: "wrap" } }, h("b", {}, d.title), chip(t, k), chip(d.kind), health(d)),
      h("small", { class: "muted" }, `${d.name} · ${fmt(d.size)}${d.serial ? ` · serial ${d.serial}` : ""}${d.tran ? ` · ${d.tran}` : ""}`), h("small", {}, d.why), d.warn ? h("small", { class: "st-warn" }, d.warn) : null,
      d.found.length && d.state !== "free" ? h("small", { class: "muted" }, "On it: " + d.found.join("; ")) : null), extra || null);
  }
  function drives() {
    return h("div", { class: "stack", style: { gap: "12px" } }, h("div", { class: "row", style: { gap: "8px", flexWrap: "wrap" } }, h("button", { class: "btn", type: "button", onclick: checkHealth }, icon("pulse", 16), "Check drive health"),
      h("button", { class: "btn", type: "button", onclick: rescan }, icon("refresh", 16), "Search for new drives"), h("span", { class: "muted" }, "Health is read from each drive's own SMART report.")),
      o.disks.map((d) => diskCard(d, d.usable ? h("div", { class: "stack", style: { gap: "6px" } }, h("button", { class: "btn sm", type: "button", onclick: () => startWizard({ keys: [d.key] }) }, "Use it"),
        d.state === "data" ? h("button", { class: "btn sm danger", type: "button", onclick: () => wipeDialog(d) }, icon("trash", 14), "Erase") : null) : null)));
  }
  async function checkHealth() { try { await api("/api/stor/health", {}); toast("Checking the drives…", "info"); dismissed = ""; reload(); } catch (e) { toast(e.message, "error"); } }
  function wipeDialog(d) {
    const ok = h("input", { type: "checkbox", id: "wipe-ok" });
    const m = modal({ title: `Erase ${d.title}?`, kind: "danger", body: [h("p", {}, `Everything on ${d.name} (${fmt(d.size)}) is erased and cannot be brought back:`), h("ul", {}, d.found.map((f) => h("li", {}, f))),
      h("label", { class: "dir-check" }, ok, h("span", {}, "I understand. Erase it."))], actions: [{ label: "Cancel", kind: "ghost", close: true }, { label: "Erase it", kind: "danger", icon: "trash", close: false, onclick: async () => {
        if (!ok.checked) return toast("Tick the box to confirm.", "error");
        const r = await changing(`Erase everything on ${d.name}.`, (pw) => api("/api/stor/disks/wipe", { admin_password: pw, disks: [d.key], confirm: true }));
        if (r) { m.close(); dismissed = ""; reload(); }
      } }] });
  }

  // ---- pools ----------------------------------------------------------------------------------------------------------------------------------------------
  function poolCard(p) {
    const sys = p.id === "system";
    const rebuild = p.array_info && p.array_info.progress != null && p.status === "rebuilding";
    return h("div", { class: "card stack st-pool", style: { gap: "10px" } },
      h("div", { class: "row", style: { gap: "10px", flexWrap: "wrap" } }, icon("drive", 22), h("b", { style: { fontSize: "17px" } }, p.name), p.level_name ? chip(p.level_name, "lit") : null, chip(p.text, POOLST[p.status] || "")),
      h("small", { class: "muted" }, sys ? "Machines' disks and any volumes made here live on the server's own drive, so they have no extra protection." : `${p.members.length} drive${p.members.length === 1 ? "" : "s"} · ${p.fs || "filesystem"} · mounted at ${p.mount}`),
      p.available ? h("div", {}, bar(p.used, p.total, pct(p.used, p.total) > 90 ? "critical" : pct(p.used, p.total) > 80 ? "low" : ""), h("small", { class: "muted" }, `${fmt(p.used)} used of ${fmt(p.total)} · room for ${p.room_gb >= 1 ? `${p.room_gb >= 1024 ? (p.room_gb / 1024).toFixed(1) + " TB" : p.room_gb + " GB"}` : "no"} more in volumes`)) : null,
      rebuild ? h("div", {}, bar(p.array_info.progress * 100, 100, "low"), h("small", { class: "muted" }, `Rebuilding: ${Math.round(p.array_info.progress * 100)} %. You can keep using the pool.`)) : null,
      p.members.length ? h("div", { class: "row", style: { gap: "6px", flexWrap: "wrap" } }, p.members.map((m) => chip(`${m.name}${m.missing ? " (missing)" : ""}`, m.missing ? "bad" : "", m.title))) : null,
      h("div", { class: "row", style: { gap: "8px", flexWrap: "wrap" } }, h("button", { class: "btn sm", type: "button", disabled: !p.available, onclick: () => volumeDialog({ pool: p.id }) }, icon("plus", 14), "New volume"),
        h("span", { class: "muted" }, `${p.volumes} volume${p.volumes === 1 ? "" : "s"}`), h("span", { style: { flex: 1 } }),
        sys ? null : h("button", { class: "btn sm ghost", type: "button", onclick: () => poolDetails(p) }, "Details"),
        sys ? null : h("button", { class: "btn sm ghost", type: "button", disabled: !p.can_remove, title: p.why_not, onclick: () => removeDialog(p) }, icon("trash", 14), "Remove…")));
  }
  function pools() {
    return h("div", { class: "stack", style: { gap: "12px" } }, h("div", { class: "row", style: { gap: "8px", flexWrap: "wrap" } }, h("button", { class: "btn primary", type: "button", onclick: () => startWizard() }, icon("plus", 16), "Add storage"),
      h("button", { class: "btn", type: "button", onclick: adoptDialog }, icon("folder", 16), "Use what is already there", o.adoptable.length ? chip(String(o.adoptable.length), "lit") : null)), o.pools.map(poolCard));
  }
  function poolDetails(p) {
    const a = p.array_info;
    const cmds = [`df -h ${p.mount}`, "lsblk -o NAME,SIZE,TYPE,FSTYPE,LABEL,MOUNTPOINTS", ...(p.array ? ["cat /proc/mdstat", `sudo mdadm --detail /dev/${p.array}`] : []), ...(p.members.length ? [`sudo smartctl -a /dev/${p.members[0].name}`] : [])].join("\n");
    modal({ wide: true, title: p.name, body: h("div", { class: "stack", style: { gap: "12px" } },
      h("table", { class: "dir-table" }, h("tbody", {}, [["Layout", p.level_name || "–"], ["Status", p.text], ["Filesystem", p.fs || "–"], ["Mounted at", p.mount || "–"], ["Array", p.array ? `/dev/${p.array}` : "none (no RAID)"], ["Id", p.uuid || "–"],
        ["Made", p.created ? ago(p.created) : "–"], ["Drives", p.members.map((m) => `${m.title} (${m.name})`).join(", ") || "–"], ...(a ? [["RAID drives", `${a.raid_disks} (${a.failed.length ? a.failed.length + " failed" : "none failed"})`]] : [])].map(([k, v]) => h("tr", {}, h("td", {}, h("b", {}, k)), h("td", {}, v))))),
      h("h4", { style: { margin: "6px 0 0" } }, "To look at it yourself"), h("p", { class: "muted", style: { margin: 0 } }, "Run these on the server:"), code(cmds, "the commands"),
      note("info", "Changing a pool later (adding a drive, replacing a failed one, growing it) comes in the next update. Until then, a failed drive in a mirror or RAID keeps working, and the alert above tells you.")),
    actions: [{ label: "Close", kind: "primary", close: true }] });
  }
  function removeDialog(p) {
    const keep = h("input", { type: "radio", name: "rm", value: "keep", checked: true }), wipe = h("input", { type: "radio", name: "rm", value: "wipe" });
    const conf = h("input", { class: "input", type: "text", autocomplete: "off", placeholder: p.name, "aria-label": "Type the pool's name" });
    const box = h("div", { style: { display: "none", marginTop: "10px" } }, h("p", { class: "muted" }, `Type “${p.name}” to confirm that its drives are erased:`), conf);
    const upd = () => { box.style.display = wipe.checked ? "" : "none"; };
    keep.addEventListener("change", upd); wipe.addEventListener("change", upd);
    const m = modal({ title: `Remove “${p.name}”`, body: [h("label", { class: "dir-check" }, keep, h("span", {}, h("b", {}, "Take it out of Yado One, keep the data. "), "The drives and everything on them stay as they are. They are unmounted and free to use again.")),
      h("label", { class: "dir-check" }, wipe, h("span", {}, h("b", {}, "Erase the drives. "), "The pool, the RAID array and everything on the drives are erased for good.")), box],
    actions: [{ label: "Cancel", kind: "ghost", close: true }, { label: "Remove it", kind: "danger", close: false, onclick: async () => {
      const r = await changing(`Remove the pool “${p.name}”${wipe.checked ? " and erase its drives" : ""}.`, (pw) => api(`/api/stor/pools/${p.id}/remove`, { admin_password: pw, wipe: wipe.checked, confirm: conf.value }));
      if (r) { m.close(); dismissed = ""; reload(); }
    } }] });
  }
  function adoptDialog() {
    if (!o.adoptable.length) return toast("Nothing was found that can be used as it is. Drives with a Linux filesystem (ext4, XFS, Btrfs) or a RAID array show up here.", "info", 7000);
    const sel = h("select", { class: "input", "aria-label": "What to use" }, o.adoptable.map((a) => h("option", { value: a.id }, a.what))), name = h("input", { class: "input", type: "text", maxlength: 40, placeholder: "e.g. Archive", "aria-label": "Pool name" });
    const m = modal({ title: "Use what is already there", body: [note("info", "Nothing is erased or changed on the drives. Yado One mounts the filesystem and keeps its own volumes in a folder of its own on it."),
      field("What to use", sel, { help: "Filesystems and RAID arrays that already exist on this server's drives and are not in use." }), field("Name for the pool", name)],
    actions: [{ label: "Cancel", kind: "ghost", close: true }, { label: "Use it", kind: "primary", close: false, onclick: async () => {
      const r = await changing("Use an existing filesystem as a storage pool.", (pw) => api("/api/stor/pools/adopt", { admin_password: pw, name: name.value, source: sel.value }));
      if (r) { m.close(); tab = "pools"; dismissed = ""; reload(); }
    } }] });
  }

  // ---- the pool wizard ----------------------------------------------------------------------------------------------------------------------------------
  function startWizard(pre = {}) {
    if (!o.helper.ok && !o.demo) return toast("The storage helper is not installed yet. See the note at the top of the page.", "error", 8000);
    wiz = { step: "drives", keys: new Set(pre.keys || o.disks.filter((d) => d.state === "free").map((d) => d.key)), goal: pre.goal || "balanced", level: "", fs: "ext4", name: "", opts: null, plan: null, confirm: false, pool_id: "", err: "", started: false };
    draw(); scrollTo(0, 0);
  }
  const endWizard = () => { wiz = null; sig = ""; reload(); };
  async function toLayout() {
    wiz.err = "";
    try { wiz.opts = await api("/api/stor/options", { disks: [...wiz.keys] }); } catch (e) { return toast(e.message, "error"); }
    wiz.pool_id = wiz.opts.pool_id;
    const best = wiz.opts.options.find((x) => x.best_for.includes(wiz.goal)) || wiz.opts.options[0];
    if (!wiz.opts.options.some((x) => x.level === wiz.level)) wiz.level = best ? best.level : "";
    wiz.step = "layout"; draw();
  }
  async function toReview() {
    planBusy = true; wiz.err = "";
    try {
      wiz.plan = await api("/api/stor/plan", { name: wiz.name, disks: [...wiz.keys], level: wiz.level, fs: wiz.fs, pool_id: wiz.pool_id });
      wiz.pool_id = wiz.plan.pool_id;
      if (!wiz.plan.ok) { wiz.err = wiz.plan.errors.join(" "); } else { wiz.step = "review"; }
    } catch (e) { wiz.err = e.message; } finally { planBusy = false; }
    draw();
  }
  async function create() {
    const p = wiz.plan;
    if (p.needs_confirm && !wiz.confirm) return toast("Tick the box to confirm that the drives may be erased.", "error");
    const r = await changing(`Make the storage pool “${p.name}” from ${p.erase.map((e) => e.name).join(", ")}. This erases those drives.`, (pw) => api("/api/stor/pools", { admin_password: pw, name: wiz.name, disks: [...wiz.keys], level: wiz.level, fs: wiz.fs, pool_id: wiz.pool_id, confirm_erase: wiz.confirm }));
    if (r) { wiz.step = "make"; wiz.started = true; dismissed = ""; draw(); reload(); }
  }
  function wizNav(back, next, nextLabel = "Next", disabled = false) {
    return h("div", { class: "row", style: { gap: "10px", marginTop: "10px" } }, h("button", { class: "btn ghost", type: "button", onclick: back }, "Back"), next ? h("button", { class: "btn primary", type: "button", disabled, onclick: next }, nextLabel, icon("right", 16)) : null);
  }
  function drawWizard() {
    const w = wiz;
    let body;
    if (w.step === "drives") {
      const ok = o.disks.filter((d) => d.usable), no = o.disks.filter((d) => !d.usable);
      body = h("div", { class: "stack", style: { gap: "12px" } }, h("h3", { style: { margin: 0 } }, "Which drives should be used?"),
        note("warn", h("b", {}, "Everything on the drives you choose is erased. "), "Drives that hold data are marked, so you can see what you would lose."),
        ok.length ? ok.map((d) => { const cb = h("input", { type: "checkbox", checked: w.keys.has(d.key), "aria-label": `Use ${d.title}`, onchange: () => { cb.checked ? w.keys.add(d.key) : w.keys.delete(d.key); drawWizard(); } });
          return h("label", { class: `st-pick ${w.keys.has(d.key) ? "on" : ""}` }, cb, diskCard(d)); }) : note("info", "There are no free drives. Plug a drive in and press “Search for new drives”, or erase one that holds old data."),
        no.length ? h("details", { class: "st-na" }, h("summary", {}, `${no.length} drive${no.length > 1 ? "s" : ""} that can't be used`), no.map((d) => diskCard(d))) : null,
        wizNav(endWizard, toLayout, `Next: choose a layout (${w.keys.size} drive${w.keys.size === 1 ? "" : "s"})`, !w.keys.size));
    } else if (w.step === "layout") {
      const op = w.opts.options, n = w.keys.size;
      body = h("div", { class: "stack", style: { gap: "12px" } }, h("h3", { style: { margin: 0 } }, "How should these drives be joined?"),
        n === 1 ? note("info", "With one drive there is no protection: if it fails, what is on it is gone. If the data matters, go back and add a second drive, then choose a mirror.") : h("div", {},
          h("p", { class: "muted", style: { margin: "0 0 8px" } }, "What matters most to you?"), h("div", { class: "row", style: { gap: "8px", flexWrap: "wrap" } }, o.goals.map((g) => h("button", { type: "button", class: `btn ${w.goal === g.id ? "primary" : ""}`, "aria-pressed": String(w.goal === g.id),
            onclick: () => { w.goal = g.id; const b = op.find((x) => x.best_for.includes(g.id)); if (b) w.level = b.level; drawWizard(); } }, g.text)))),
        h("div", { class: "st-opts" }, op.map((x) => h("button", { type: "button", class: `st-opt ${w.level === x.level ? "on" : ""}`, "aria-pressed": String(w.level === x.level), onclick: () => { w.level = x.level; drawWizard(); } },
          h("div", { class: "row", style: { gap: "8px", flexWrap: "wrap" } }, h("b", {}, x.name), x.best_for.includes(w.goal) && n > 1 ? chip("Suggested", "ok") : null), h("div", { class: "st-big" }, fmt(x.usable)), h("small", { class: "muted" }, `usable of ${fmt(x.raw)}`),
          chip(x.protection, x.tolerance ? "ok" : x.drives > 1 ? "bad" : ""), h("small", {}, x.plain), h("small", { class: "muted" }, `Speed: ${x.speed}`), x.warnings.map((t) => h("small", { class: "st-warn" }, t))))),
        wizNav(() => { w.step = "drives"; drawWizard(); }, () => { w.step = "name"; w.err = ""; drawWizard(); }, "Next: name it", !w.level));
    } else if (w.step === "name") {
      let next = null;
      const nm = h("input", { class: "input", type: "text", maxlength: 40, value: w.name, placeholder: "e.g. Archive, Fast disks, Backups", "aria-label": "Pool name", oninput: () => { w.name = nm.value; if (next) next.disabled = planBusy || !w.name.trim(); } });
      const fs = h("select", { class: "input", "aria-label": "Filesystem", onchange: () => { w.fs = fs.value; } }, h("option", { value: "ext4", selected: w.fs === "ext4" }, "ext4 (recommended)"), h("option", { value: "xfs", selected: w.fs === "xfs" }, "XFS (very large files and volumes)"));
      body = h("div", { class: "stack", style: { gap: "12px" } }, h("h3", { style: { margin: 0 } }, "Name it"),
        field("Name of the pool", nm, { help: "Only for you: this is how the pool is shown on this page and when you make volumes." }),
        field("Format", fs, { help: "How the space is organised. ext4 is the safe default and is what almost everyone should use. XFS is a good choice for servers that hold very large files, but it cannot be made smaller later." }),
        w.err ? note("bad", w.err) : null, (() => { const nav = wizNav(() => { w.step = "layout"; drawWizard(); }, toReview, planBusy ? "Checking…" : "Next: review", planBusy || !w.name.trim()); next = nav.querySelector(".btn.primary"); return nav; })());
      setTimeout(() => nm.focus(), 30);
    } else if (w.step === "review") {
      const p = w.plan, L = p.layout;
      const ck = h("input", { type: "checkbox", checked: w.confirm, id: "st-ok", onchange: () => { w.confirm = ck.checked; } });
      body = h("div", { class: "stack", style: { gap: "12px" } }, h("h3", { style: { margin: 0 } }, "Check it, then create it"),
        h("div", { class: "card stack", style: { gap: "6px" } }, h("div", { class: "row", style: { gap: "8px", flexWrap: "wrap" } }, h("b", { style: { fontSize: "17px" } }, p.name), chip(L.name, "lit"), chip(L.protection, L.tolerance ? "ok" : "bad")),
          h("div", {}, h("span", { class: "st-big" }, fmt(L.usable)), h("span", { class: "muted" }, ` usable, formatted as ${p.fs}, mounted at ${p.mount}`))),
        p.warnings.map((t) => note("warn", t)),
        h("h4", { style: { margin: "4px 0 0" } }, "These drives will be erased"), h("table", { class: "dir-table" }, h("thead", {}, h("tr", {}, ["Drive", "Size", "What is on it now"].map((x) => h("th", {}, x)))),
          h("tbody", {}, p.erase.map((e) => h("tr", {}, h("td", {}, h("b", {}, e.title), h("small", { class: "muted" }, ` ${e.name}`)), h("td", {}, fmt(e.size)), h("td", {}, e.has_data ? h("span", { class: "st-warn" }, e.found.join("; ")) : "Nothing (blank)"))))),
        h("h4", { style: { margin: "4px 0 0" } }, "What will happen"), h("ol", { class: "st-plain" }, p.steps.map((s) => h("li", {}, s))),
        h("details", {}, h("summary", {}, "Show the exact commands"), h("p", { class: "muted" }, "These run on the server, as the administrator, in this order:"), code(p.commands.join("\n"), "the commands")),
        p.needs_confirm ? h("label", { class: "dir-check" }, ck, h("span", {}, h("b", {}, "I understand that the data on these drives is erased and cannot be brought back."))) : null,
        w.err ? note("bad", w.err) : null, wizNav(() => { w.step = "name"; drawWizard(); }, create, "Create the pool"));
    } else {
      const j = o.job;
      body = h("div", { class: "stack", style: { gap: "12px" } }, h("h3", { style: { margin: 0 } }, "Making your storage"), j && j.op === "pool.create" ? h("div", { class: "card" }, jobBody(j)) : h("div", { class: "row muted" }, h("span", { class: "spin" }), "Starting…"),
        j && j.state === "done" && j.op === "pool.create" ? h("div", { class: "stack", style: { gap: "10px" } }, note("ok", h("b", {}, "The pool is ready. "), "A mirror or RAID may take a while to build in the background; it is safe to use while it does."),
          h("div", { class: "row", style: { gap: "10px" } }, h("button", { class: "btn primary", type: "button", onclick: () => { const id = j.result.pool_id; wiz = null; tab = "pools"; sig = ""; load(true).then(() => volumeDialog({ pool: id })); } }, icon("plus", 16), "Make a volume on it"), h("button", { class: "btn", type: "button", onclick: () => { dismissed = j.id; tab = "pools"; endWizard(); } }, "Done"))) : null,
        j && j.state === "failed" && j.op === "pool.create" ? h("div", { class: "row", style: { gap: "10px" } }, h("button", { class: "btn", type: "button", onclick: () => { w.step = "review"; drawWizard(); } }, "Back"), h("button", { class: "btn ghost", type: "button", onclick: () => { dismissed = j.id; endWizard(); } }, "Close")) : null);
    }
    clear(el).append(h("div", { class: "dir-head" }, h("div", {}, h("h1", {}, "Add storage"), h("p", { class: "muted" }, "Pick the drives, choose how to join them, and watch it being made."))), flow(w.step), h("div", { class: "card stack", style: { gap: "12px" } }, body));
  }

  // ---- volumes ---------------------------------------------------------------------------------------------------------------------------------------------
  function volumes() {
    return h("div", { class: "stack", style: { gap: "12px" } }, h("div", { class: "row", style: { gap: "8px" } }, h("button", { class: "btn primary", type: "button", onclick: () => volumeDialog() }, icon("plus", 16), "New volume"),
      h("span", { class: "muted" }, "A volume is an extra encrypted disk. Give it to a machine and it appears there as a new drive.")),
    o.volumes.length ? o.volumes.map(volCard) : note("info", "No volumes yet. A volume lives on a pool, and can be given to one machine to change, or to several machines to read."));
  }
  function volCard(v) {
    return h("div", { class: "card stack st-vol", style: { gap: "8px" } },
      h("div", { class: "row", style: { gap: "10px", flexWrap: "wrap" } }, icon("disc", 22), h("b", { style: { fontSize: "17px" } }, v.name), chip(fmt(v.size)), chip(v.pool_name, v.available ? "" : "bad", v.available ? "" : v.why), v.available ? null : chip("Pool not available", "bad")),
      h("div", {}, bar(v.used, v.size), h("small", { class: "muted" }, `${fmt(v.used)} written so far. It only takes real space as machines write to it.`)),
      h("div", { class: "row", style: { gap: "6px", flexWrap: "wrap", alignItems: "center" } }, v.attach.length ? v.attach.map((a) => h("span", { class: "chip lit st-att" }, icon("cube", 13), `${a.name} · ${a.ro ? "read only" : "read and write"}`,
        h("button", { class: "st-x", type: "button", "aria-label": `Take it away from ${a.name}`, title: "Detach", onclick: () => detach(v, a) }, icon("x", 12)))) : h("span", { class: "muted" }, "Not given to any machine yet.")),
      h("div", { class: "row", style: { gap: "8px", flexWrap: "wrap" } }, h("button", { class: "btn sm", type: "button", onclick: () => attachDialog(v) }, icon("plus", 14), "Give to a machine"),
        h("button", { class: "btn sm", type: "button", onclick: () => guideDialog(v) }, icon("terminal", 14), "How to use it inside a machine"), h("span", { style: { flex: 1 } }),
        h("button", { class: "btn sm ghost", type: "button", onclick: () => renameDialog(v) }, "Rename"), h("button", { class: "btn sm ghost", type: "button", onclick: () => deleteDialog(v) }, icon("trash", 14), "Delete…")));
  }
  async function detach(v, a) {
    if (!a || !a.name) return;
    const r = await changing(`Take “${v.name}” away from the machine “${a.name}”.`, (pw) => api(`/api/stor/volumes/${v.id}/detach`, { admin_password: pw, vm: a.vm }));
    if (r) { toast(`“${v.name}” is no longer attached to “${a.name}”. The data stays on the volume.`, "ok"); reload(); }
  }
  function machineRows(attach, vol) {
    const rows = [];
    const mk = (m) => {
      const cb = h("input", { type: "checkbox", disabled: !m.can_change, "aria-label": `Give it to ${m.name}` }), acc = h("select", { class: "input", style: { width: "auto" }, "aria-label": `Access for ${m.name}` }, h("option", { value: "rw" }, "Read and write"), h("option", { value: "ro" }, "Read only"));
      rows.push({ m, cb, acc });
      return h("div", { class: `st-mach ${m.can_change ? "" : "dim"}` }, h("label", { class: "dir-check" }, cb, h("span", {}, h("b", {}, m.name), m.can_change ? "" : h("small", { class: "muted" }, ` ${m.why}`))), acc);
    };
    const have = new Set((vol ? vol.attach : []).map((a) => a.vm));
    return { rows, el: h("div", { class: "stack", style: { gap: "6px" } }, o.machines.filter((m) => !have.has(m.id)).map(mk)) };
  }
  function volumeDialog(pre = {}) {
    const real = o.pools.filter((p) => p.available);
    if (!real.length) return toast("There is no pool to put a volume on yet.", "error");
    const name = h("input", { class: "input", type: "text", maxlength: 40, placeholder: "e.g. Photos, Database disk", "aria-label": "Volume name" });
    const pool = h("select", { class: "input", "aria-label": "Pool" }, real.map((p) => h("option", { value: p.id, selected: p.id === (pre.pool || (real.find((x) => x.id !== "system") || real[0]).id) }, `${p.name}: room for ${p.room_gb >= 1024 ? (p.room_gb / 1024).toFixed(1) + " TB" : p.room_gb + " GB"}`)));
    const size = h("input", { class: "input", type: "number", min: 1, step: 1, value: 20, "aria-label": "Size in GB", style: { maxWidth: "140px" } });
    const m = machineRows([], null);
    const m2 = modal({ title: "New volume", wide: true, body: [field("Name", name, { help: "Only for you. Inside the machine the volume is found by its serial number, not by this name." }), field("Which pool", pool, { help: "Where the volume is kept. A pool made of several drives with RAID keeps the volume safe if a drive fails; the server's main drive has no extra protection." }),
      field("Size (GB)", h("div", { class: "row", style: { gap: "8px", flexWrap: "wrap" } }, size, [10, 50, 100, 500].map((n) => h("button", { class: "btn sm ghost", type: "button", onclick: () => { size.value = n; } }, `${n} GB`))),
        { help: "How big the machine sees the disk. It only takes real space as the machine writes to it. Making a volume bigger or smaller later is planned, but is not available yet, so choose a size you will be happy with.", hint: "Sizes of all volumes on a pool may not add up to more than the pool holds." }),
      o.machines.length ? field("Give it to machines now (you can do this later)", m.el, { help: "One machine can read and write. Several machines can only read it, and only while none of them is writing, so nothing gets damaged. A machine must be switched off to change this." }) : null],
    actions: [{ label: "Cancel", kind: "ghost", close: true }, { label: "Create the volume", kind: "primary", close: false, onclick: async () => {
      const attach = m.rows.filter((r) => r.cb.checked).map((r) => ({ vm: r.m.id, ro: r.acc.value === "ro" }));
      const r = await changing(`Make the volume “${name.value}” (${size.value} GB).`, (pw) => api("/api/stor/volumes", { admin_password: pw, name: name.value, pool: pool.value, size_gb: +size.value, attach }));
      if (r) { m2.close(); tab = "volumes"; await load(true); const v = o.volumes.find((x) => x.id === r.id); toast("The volume is ready.", "ok"); if (v && v.attach.length) guideDialog(v, true); }
    } }] });
    setTimeout(() => name.focus(), 50);
  }
  function attachDialog(v) {
    const m = machineRows([], v);
    if (!m.rows.length) return toast("Every machine already has this volume.", "info");
    const m2 = modal({ title: `Give “${v.name}” to a machine`, body: [h("p", { class: "muted" }, "The machine must be switched off. The volume appears in it as a new, empty drive the next time it starts."), m.el],
      actions: [{ label: "Cancel", kind: "ghost", close: true }, { label: "Give it", kind: "primary", close: false, onclick: async () => {
        const sel = m.rows.filter((r) => r.cb.checked);
        if (sel.length !== 1) return toast("Choose one machine.", "error");
        const r = await changing(`Give the volume “${v.name}” to the machine “${sel[0].m.name}”.`, (pw) => api(`/api/stor/volumes/${v.id}/attach`, { admin_password: pw, vm: sel[0].m.id, ro: sel[0].acc.value === "ro" }));
        if (r) { m2.close(); await load(true); const nv = o.volumes.find((x) => x.id === v.id); if (nv) guideDialog(nv, true, sel[0].m.os); }
      } }] });
  }
  async function guideDialog(v, fresh = false, prefer = "") {
    const ms = o.machines.filter((x) => v.attach.some((a) => a.vm === x.id));
    let osn = prefer || (ms[0] && ms[0].os) || "linux";
    const out = h("div", { class: "stack", style: { gap: "10px" } });
    async function show() {
      clear(out).append(h("div", { class: "row muted" }, h("span", { class: "spin" }), "Loading…"));
      try {
        const g = await api(`/api/stor/volumes/${v.id}/guide?os=${osn}`);
        clear(out).append(h("p", { class: "muted", style: { margin: 0 } }, g.intro), h("div", { class: "row", style: { gap: "8px", flexWrap: "wrap" } }, chip(`Serial: ${g.serial}`, "lit", "How the machine tells this volume from its other drives"), chip(`Size: ${fmt(g.size)}`)),
          g.blocks.map((b) => h("div", { class: "stack", style: { gap: "4px" } }, h("b", {}, b.title), b.note ? h("p", { class: "muted", style: { margin: 0 } }, b.note) : null, b.code ? code(b.code, b.title) : null)));
      } catch (e) { clear(out).append(note("bad", e.message)); }
    }
    const tabsEl = h("div", { class: "dir-tabs", role: "tablist" }, OSES.map(([k, t]) => h("button", { class: `dir-tab ${osn === k ? "on" : ""}`, type: "button", role: "tab", onclick: (ev) => { osn = k; tabsEl.querySelectorAll(".dir-tab").forEach((b) => b.classList.remove("on")); ev.currentTarget.classList.add("on"); show(); } }, t)));
    modal({ wide: true, title: `Using “${v.name}” inside a machine`, body: [fresh ? note("info", "Start the machine, then follow these steps inside it. The volume shows up as a new, empty drive. (A machine that is already switched on needs a restart to see it.)") : null, tabsEl, out], actions: [{ label: "Close", kind: "primary", close: true }] });
    show();
  }
  function renameDialog(v) {
    const name = h("input", { class: "input", type: "text", maxlength: 40, value: v.name, "aria-label": "New name" });
    const m = modal({ title: "Rename the volume", body: [field("Name", name)], actions: [{ label: "Cancel", kind: "ghost", close: true }, { label: "Rename", kind: "primary", close: false, onclick: async () => {
      const r = await changing(`Rename the volume “${v.name}” to “${name.value}”.`, (pw) => api(`/api/stor/volumes/${v.id}/rename`, { admin_password: pw, name: name.value }));
      if (r) { m.close(); reload(); }
    } }] });
    setTimeout(() => name.select(), 50);
  }
  function deleteDialog(v) {
    if (v.attach.length) return toast("Take the volume away from its machines first (the × on its machine chip).", "error", 6000);
    const conf = h("input", { class: "input", type: "text", autocomplete: "off", placeholder: v.name, "aria-label": "Type the volume's name" });
    const m = modal({ title: `Delete “${v.name}”?`, kind: "danger", body: [h("p", {}, `Everything on this volume (${fmt(v.used)} written so far) is deleted for good.`), h("p", { class: "muted" }, `Type “${v.name}” to confirm:`), conf],
      actions: [{ label: "Cancel", kind: "ghost", close: true }, { label: "Delete it", kind: "danger", icon: "trash", close: false, onclick: async () => {
        const r = await changing(`Delete the volume “${v.name}” and everything on it.`, (pw) => api(`/api/stor/volumes/${v.id}/delete`, { admin_password: pw, confirm: conf.value }));
        if (r) { m.close(); reload(); }
      } }] });
  }

  clear(el).append(h("div", { class: "row muted" }, h("span", { class: "spin" }), "Looking at the drives…"));
  load(true);
  return { el, update() { /* the page polls on its own */ }, destroy() { dead = true; clearTimeout(timer); addMenu.destroy(); } };
}
