// File transfer: browse a machine's disk folder by folder, send files from your own computer into a folder you choose, and download a file.
// Nothing is installed in the machine: Yado One reads the disk with its own reader and writes into it when the machine is off.
import { h, icon, toast, clear, fmtBytes, ago } from "../dom.js";
import { api } from "../api.js";
import { S, refreshCore } from "../store.js";
import { go } from "../nav.js";
import { emptyState } from "./common.js";
import { withAdmin } from "../actions.js";

const hex = () => Array.from(crypto.getRandomValues(new Uint8Array(12)), (b) => b.toString(16).padStart(2, "0")).join("");
const qs = (o) => Object.entries(o).map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join("&");
const join = (dir, name) => (dir === "/" ? "" : dir) + "/" + name;
const parent = (p) => p.replace(/\/[^/]*$/, "") || "/";
const VOL = { windows: "Windows system disk", linux: "Linux system disk" };

function putFile(url, file, onProgress) {
  return new Promise((resolve, reject) => {
    const x = new XMLHttpRequest();
    x.open("PUT", url);
    x.setRequestHeader("X-VMOS", "1");
    x.upload.onprogress = (e) => e.lengthComputable && onProgress(e.loaded);
    x.onload = () => { let j = {}; try { j = JSON.parse(x.responseText); } catch { /* empty */ } x.status < 300 ? resolve(j) : reject(new Error(j.error || (typeof j.detail === "string" ? j.detail : "") || "The file could not be sent.")); };
    x.onerror = () => reject(new Error("The transfer was interrupted."));
    x.send(file);
  });
}

export function mount() {
  let vmId = S.transferVm && S.shared.find((v) => v.id === S.transferVm) ? S.transferVm : (S.shared.find((v) => v.id === S.active)?.id || S.shared[0]?.id);
  delete S.transferVm;
  let info = null, vol = null, path = "/", listing = null, busy = false, alive = true, seq = 0;
  const chips = h("div", { class: "seg" }), note = h("div"), vols = h("div", { class: "seg", style: { marginTop: "12px" } }), crumbs = h("nav", { class: "crumbs", "aria-label": "Folder" });
  const body = h("div"), waiting = h("div"), progress = h("div", { class: "hint", role: "status", style: { marginTop: "10px" } });
  const replace = h("input", { type: "checkbox", id: "xfer-replace" }), picker = h("input", { type: "file", multiple: true, hidden: true, id: "xfer-pick", onchange: () => { const f = [...picker.files]; picker.value = ""; send(f); } });
  const upBtn = h("button", { class: "btn sm", id: "xfer-up", title: "Go up one folder", onclick: () => open(parent(path)) }, icon("up", 15), "Up");
  const uploadBtn = h("button", { class: "btn primary", id: "xfer-upload", onclick: () => picker.click() }, icon("upload", 18), "Upload here…");
  const card = h("div", { class: "card xfer", style: { padding: 0, marginTop: "14px", overflow: "hidden" } }, h("div", { class: "xfer-bar" }, upBtn, crumbs, h("span", { class: "spacer" }), h("button", { class: "icon-btn", "aria-label": "Refresh", title: "Refresh", onclick: () => load() }, icon("refresh", 17))), body, h("span", { class: "dropzone", id: "xfer-zone", hidden: true }, "Drop files here to upload them to this folder"));
  const el = h("div", {}, h("div", { class: "page-head" }, h("div", { style: { flex: 1 } }, h("h1", {}, "File transfer"), h("p", {}, "Browse a machine's disk and send files into any folder you choose, or download one. Nothing is installed in the machine.")), uploadBtn, picker),
    chips, h("div", { style: { height: "12px" } }), note, vols, card,
    h("div", { class: "row", style: { gap: "8px", marginTop: "12px" } }, replace, h("label", { for: "xfer-replace", class: "hint" }, "Replace files that already have the same name (otherwise a number is added: report (2).pdf)")), progress, waiting);

  const vmOf = () => S.shared.find((v) => v.id === vmId);
  const writable = () => !!(info && info.can_write && vol && vol.writable);

  function drawChips() {
    clear(chips).append(...S.shared.map((v) => h("button", { "aria-pressed": String(v.id === vmId), onclick: () => { if (busy || v.id === vmId) return; vmId = v.id; start(); } }, v.name)));
  }
  function drawNote() {
    clear(note);
    if (!info) return;
    const t = info.state;
    const msg = !info.volumes.length ? null
      : t === "off" ? "This machine is off. Files you send are written straight into its disk (this takes up to half a minute) and are there when it starts."
        : t === "awake" ? "This machine is running. You see what is saved on its disk, which can be a little behind its screen. Files you send are kept safely and written into its disk when the machine is switched off. To put one into the running machine straight away, drop it on its screen: it appears as a CD drive."
          : "This machine is frozen. You see what is saved on its disk. Files you send are kept safely and written into its disk when the machine is switched off completely.";
    if (msg) note.append(h("div", { class: `chip ${t === "off" ? "ok" : "warn"}`, style: { whiteSpace: "normal", borderRadius: "14px", padding: "10px 12px" } }, icon(t === "off" ? "check" : "clock", 15), msg));
    if (!info.can_write && info.why) note.append(h("div", { class: "chip bad", style: { whiteSpace: "normal", borderRadius: "14px", padding: "10px 12px", marginTop: "8px" } }, icon("alert", 15), `Uploads are paused: ${info.why}`));
  }
  function drawVols() {
    clear(vols);
    vols.hidden = !info || info.volumes.length < 2;
    if (vols.hidden) return;
    vols.append(...info.volumes.map((v, i) => h("button", { "aria-pressed": String(vol && v.id === vol.id), onclick: () => { vol = v; path = "/"; load(); drawVols(); } }, `${VOL[v.system] || `Disk ${i + 1}`} · ${v.type} · ${fmtBytes(v.size)}`)));
  }
  function drawCrumbs() {
    clear(crumbs);
    const parts = path.split("/").filter(Boolean);
    crumbs.append(h("button", { class: "crumb", onclick: () => open("/") }, icon("folder", 15), "This disk"));
    let acc = "";
    for (const p of parts) { acc += "/" + p; const to = acc; crumbs.append(h("span", { class: "sep" }, "/"), h("button", { class: "crumb", onclick: () => open(to) }, p)); }
    upBtn.disabled = path === "/";
  }
  function drawList() {
    clear(body);
    if (!info) return body.append(h("p", { class: "hint", style: { padding: "20px" } }, "Opening the disk…"));
    if (!info.volumes.length) return body.append(emptyState("folder", "No files to show yet", "Yado One found no file system it can read on this machine's disk. It appears once an operating system has been installed."));
    if (!listing) return body.append(h("p", { class: "hint", style: { padding: "20px" } }, "Loading…"));
    if (!listing.entries.length) return body.append(h("p", { class: "hint", style: { padding: "24px", textAlign: "center" } }, "This folder is empty.", writable() ? " Press Upload here, or drop files on this panel." : ""));
    const rows = listing.entries.map((e) => {
      const dir = e.type === "dir", to = join(path, e.name);
      return h("tr", {}, h("td", { class: "wrap" }, dir ? h("button", { class: "linkbtn", onclick: () => open(to) }, icon("folder", 17), e.name)
          : h("span", { class: "fname" }, icon(e.type === "link" ? "arrow" : "file", 17, "faint"), e.name)),
        h("td", {}, dir || e.type !== "file" ? "" : fmtBytes(e.size)), h("td", { class: "hint" }, e.mtime ? ago(e.mtime) : ""),
        h("td", { class: "end" }, e.type === "file" ? h("a", { class: "btn sm ghost", href: `/api/vms/${vmId}/fs/download?${qs({ volume: vol.id, path: to })}`, download: e.name, "aria-label": `Download ${e.name}` }, icon("download", 15), h("span", { class: "dl-t" }, "Download")) : null));
    });
    body.append(h("table", { class: "tbl" }, h("thead", {}, h("tr", {}, h("th", {}, "Name"), h("th", {}, "Size"), h("th", {}, "Modified"), h("th"))), h("tbody", {}, rows)),
      listing.truncated ? h("p", { class: "hint", style: { padding: "10px 16px" } }, "This folder holds a lot of items: only the first ones are shown.") : null);
  }
  function drawWaiting() {
    const q = (S.pending || []).filter((x) => x.vm_id === vmId && x.status !== "applied");
    clear(waiting);
    if (!q.length) return;
    waiting.append(h("div", { class: "row", style: { gap: "10px", marginTop: "14px", flexWrap: "wrap" } }, icon("clock", 16), h("span", { class: "hint", style: { flex: 1 } }, `${q.length} file${q.length > 1 ? "s are" : " is"} waiting to be written into this machine's disk${q.length > 3 ? "" : ": " + q.map((x) => x.path).join(", ")}.`),
      h("button", { class: "btn sm", onclick: () => go("files") }, "See what is waiting")));
  }
  function drawAll() { drawChips(); drawNote(); drawVols(); drawCrumbs(); drawList(); drawWaiting(); uploadBtn.disabled = !writable() || busy; uploadBtn.title = writable() ? "" : (info && info.why) || "This disk cannot be written to."; }

  async function start() {
    const my = ++seq;
    info = null; vol = null; listing = null; path = "/"; drawAll();
    if (!vmId) { clear(body).append(emptyState("folder", "No machines yet", "Create a machine first.")); return; }
    try { info = await api(`/api/vms/${vmId}/fs`); } catch (e) { if (my !== seq) return; info = { volumes: [], state: "off", can_write: false, why: e.message }; toast(e.message, "error"); }
    if (my !== seq) return;
    vol = info.volumes.find((v) => v.system) || info.volumes[0] || null;
    drawAll();
    if (vol) await load();
  }
  async function load() {
    if (!vol) return;
    const my = ++seq; listing = null; drawList(); drawCrumbs();
    try { const r = await api(`/api/vms/${vmId}/fs/list?${qs({ volume: vol.id, path })}`); if (my !== seq) return; listing = r; path = r.path || path; }
    catch (e) { if (my !== seq) return; listing = { entries: [], truncated: false }; toast(e.message, "error"); if (path !== "/") { path = "/"; return load(); } }
    drawCrumbs(); drawList();
  }
  function open(p) { path = p; load(); }

  async function send(list, folders = 0) {
    const files = [...list];
    if (folders) toast(`${folders === 1 ? "A folder was" : folders + " folders were"} left out: upload a folder as a zip file.`, "info");
    if (!files.length || busy) return;
    if (!writable()) return toast((info && info.why) || "This disk cannot be written to.", "error");
    const folder = path, volume = vol.id, id = vmId, vm = vmOf(), names = files.map((f) => f.name || "file"), total = files.reduce((n, f) => n + f.size, 0), batch = hex();
    const what = files.length === 1 ? names[0] : `${files.length} files`;
    busy = true; uploadBtn.disabled = true;
    try {
      await withAdmin(`Approve sending ${what} into ${folder} on “${vm ? vm.name : "this machine"}”.`, async (pw) => {
        let before = 0;
        try {
          for (const f of files) {
            progress.textContent = `Sending ${what}… 0%`;
            await putFile(`/api/vms/${id}/fs/upload/${batch}`, f, (loaded) => { progress.textContent = `Sending ${what}… ${total ? Math.min(99, Math.floor((before + loaded) * 100 / total)) : 0}%`; });
            before += f.size;
          }
          progress.textContent = "Saving into the vault…";
          const r = await api(`/api/vms/${id}/fs/upload/${batch}/finish`, { volume, folder, names, replace: replace.checked, admin_password: pw });
          const n = r.files.length, renamed = r.files.filter((x, i) => x.name !== names[i]).length;
          toast(`Sent ${n === 1 ? r.files[0].name : n + " files"} to ${r.folder}. ${r.delivery[0].toUpperCase() + r.delivery.slice(1)}.${renamed ? ` ${renamed === 1 ? "A file" : renamed + " files"} already had that name, so a number was added.` : ""}`, "ok", 9000);
        } catch (e) { api(`/api/vms/${id}/fs/upload/${batch}`, undefined, "DELETE").catch(() => {}); throw e; }
      });
    } catch { /* shown */ } finally {
      busy = false; progress.textContent = "";
      if (alive) { drawAll(); await refreshCore().catch(() => {}); if (alive && id === vmId) { load(); } }
    }
  }

  // Dropping files on the folder panel uploads them to the folder being shown. Dropped folders are left out.
  const has = (e) => !!(e.dataTransfer && [...(e.dataTransfer.types || [])].includes("Files"));
  let over = 0; const zone = card.querySelector("#xfer-zone");
  card.addEventListener("dragenter", (e) => { if (!has(e)) return; e.preventDefault(); over++; zone.hidden = !writable(); });
  card.addEventListener("dragover", (e) => { if (!has(e)) return; e.preventDefault(); e.dataTransfer.dropEffect = writable() ? "copy" : "none"; });
  card.addEventListener("dragleave", (e) => { if (!has(e)) return; over = Math.max(0, over - 1); if (!over) zone.hidden = true; });
  card.addEventListener("drop", (e) => {
    if (!has(e)) return; e.preventDefault(); over = 0; zone.hidden = true;
    const files = []; let folders = 0;
    for (const it of [...(e.dataTransfer.items || [])].filter((i) => i.kind === "file")) { const en = it.webkitGetAsEntry && it.webkitGetAsEntry(); if (en && en.isDirectory) { folders++; continue; } const f = it.getAsFile(); if (f) files.push(f); }
    if (!e.dataTransfer.items || !e.dataTransfer.items.length) files.push(...e.dataTransfer.files);
    send(files, folders);
  });
  // Dropping a file anywhere else on the page must not make the browser open it.
  const stray = (e) => { if (has(e) && !card.contains(e.target)) e.preventDefault(); };
  addEventListener("dragover", stray); addEventListener("drop", stray);

  start();
  let lastWaiting = -1;
  return {
    el,
    update() {
      if (!vmId && S.shared.length) { vmId = S.shared[0].id; start(); return; }
      drawChips(); drawWaiting();
      const n = (S.pending || []).filter((x) => x.vm_id === vmId && x.status !== "applied").length;
      if (lastWaiting > n && !busy && vol) load();                     // something that was waiting has now been written: show it
      lastWaiting = n;
    },
    destroy() { alive = false; removeEventListener("dragover", stray); removeEventListener("drop", stray); },
  };
}
