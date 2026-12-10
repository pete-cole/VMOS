import { h, icon, toast, modal, clear, fmtBytes, ago } from "../dom.js";
import { api } from "../api.js";
import { S, refreshCore } from "../store.js";
import { go } from "../nav.js";
import { emptyState } from "./common.js";
import { withAdmin } from "../actions.js";

const STAT = { pending: ["Waiting for the machine to be switched off", "warn"], applied: ["Written into the machine", "ok"], conflict: ["Conflict: your version was saved beside the file", "bad"], unmapped: ["Needs a filesystem mapping", "bad"], error: ["Failed", "bad"] };
function snippet(s) {
  const out = []; let last = 0;
  for (const m of s.matchAll(/\[([^\]]*)\]/g)) { out.push(s.slice(last, m.index), h("mark", {}, m[1])); last = m.index + m[0].length; }
  out.push(s.slice(last)); return out;
}

export function mount() {
  let q = "", hits = null, timer = null, drawer = null;
  const input = h("input", { class: "input", type: "search", placeholder: "Search every machine by file name or words inside files", "aria-label": "Search files", autofocus: true, oninput: () => { clearTimeout(timer); timer = setTimeout(run, 250); } });
  const results = h("div", { class: "stack", style: { gap: "10px", marginTop: "16px" } }), queue = h("div", { style: { marginTop: "30px" } });
  const el = h("div", {}, h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Find files"), h("p", {}, "Searches inside every machine at once, including ones that are switched off. Nothing is started to do it."))),
    h("div", { class: "search" }, icon("search", 20), input), results, queue);

  async function run() {
    q = input.value.trim();
    if (!q) { hits = null; return drawResults(); }
    try { hits = (await api("/api/search?q=" + encodeURIComponent(q))).hits; } catch (e) { toast(e.message, "error"); hits = []; }
    drawResults();
  }
  function drawResults() {
    clear(results);
    if (hits === null) return results.append(emptyState("search", "Start typing", "Try part of a file name, or a word you remember from inside a document.", h("p", { class: "hint" }, "Works on Linux (ext2/3/4), Windows (NTFS) and FAT disks. Text, PDF and Office documents are searched by content.")));
    if (!hits.length) return results.append(emptyState("search", `Nothing found for “${q}”`, "A machine is re-indexed whenever it is suspended or shut down, so a file saved just now inside a running machine may not appear yet."));
    for (const x of hits) results.append(h("button", { class: "hit", onclick: () => preview(x) }, icon("file", 20, "faint"), h("div", { style: { minWidth: 0, flex: 1 } }, h("div", { class: "p" }, x.path), x.snippet ? h("div", { class: "hint", style: { marginTop: "4px" } }, snippet(x.snippet)) : null,
      h("div", { class: "row", style: { gap: "8px", marginTop: "8px" } }, h("span", { class: `chip ${x.vm_state === "active" ? "lit" : x.vm_state === "suspended" ? "ice" : ""}` }, x.vm_name), h("span", { class: "hint" }, `${fmtBytes(x.size)} · version ${x.version} · ${ago(x.mtime)}`)))));
  }
  function drawQueue() {
    const items = S.pending || [];
    clear(queue).append(h("h2", { style: { marginBottom: "10px" } }, "Edits and transfers"),
      items.length ? h("div", { class: "stack", style: { gap: "8px" } }, items.map((x) => { const [t, c] = STAT[x.status] || [x.status, ""]; return h("div", { class: "libitem" }, icon("file", 18), h("div", { style: { flex: 1, minWidth: 0 } }, h("div", { class: "mono", style: { wordBreak: "break-all" } }, x.path), h("div", { class: "hint" }, `${x.vm_name || x.vm_id} · version ${x.version}${x.detail && x.status !== "applied" ? " · " + x.detail : ""}`)), h("span", { class: `chip ${c}` }, t)); }))
        : h("p", { class: "hint" }, "Nothing waiting. A file you edit in a machine that is switched off is written straight into its disk, with nothing installed inside the machine."),
      items.some((x) => x.status !== "applied") ? h("div", { style: { marginTop: "10px" } }, h("button", { class: "btn sm", onclick: async () => { try { const r = await api("/api/agent/sync", {}); toast(r.sent ? `Handled ${r.sent} file${r.sent > 1 ? "s" : ""}.` : "Nothing could be written right now. A running or frozen machine is written when it is switched off.", r.sent ? "ok" : "info", 5000); await refreshCore(); } catch (e) { toast(e.message, "error"); } } }, icon("refresh", 15), "Retry now")) : null);
  }

  async function preview(x) {
    let p;
    try { p = await api(`/api/preview?vm=${x.vm_id}&path=${encodeURIComponent(x.path)}`); } catch (e) { return toast(e.message, "error"); }
    closeDrawer();
    const ta = h("textarea", { class: "input", readOnly: !p.editable, "aria-label": "File contents", style: { minHeight: "320px" } }); ta.value = p.text || "";
    const runningHere = S.active === x.vm_id, live = runningHere && S.agent?.connected, frozen = x.vm_state === "suspended";
    const note = h("div", { class: "chip " + (live ? "ok" : "warn"), style: { whiteSpace: "normal", borderRadius: "14px", padding: "10px 12px" } }, icon(live ? "check" : "clock", 15),
      live ? "Saving writes the change into the running machine right away." : runningHere ? "This machine is running. A saved edit is written into its disk when it is switched off." : frozen ? "This machine is frozen. A saved edit is written into its disk when it is switched off completely." : "This machine is off. A saved edit is written straight into its disk, so it is there when the machine starts.");
    const close = () => { api(`/api/buffers/${p.buffer}/close`, {}).catch(() => {}); closeDrawer(); };
    drawer = h("aside", { class: "drawer", role: "dialog", "aria-label": "File preview" }, h("div", { class: "dh" }, icon("file", 22), h("div", { style: { flex: 1, minWidth: 0 } }, h("h3", { class: "mono", style: { wordBreak: "break-all", fontSize: "15px" } }, x.path), h("div", { class: "hint" }, `${x.vm_name} · ${fmtBytes(p.size)} · version ${p.version}`)), h("button", { class: "icon-btn", "aria-label": "Close", onclick: close }, icon("x", 18))),
      h("div", { class: "db" }, p.editable ? note : h("div", { class: "chip" }, "Binary or unsupported file: preview only"), ta),
      h("div", { class: "df" }, p.editable ? h("button", { class: "btn admin", onclick: save }, icon("key", 16), "Save edit…") : null, h("button", { class: "btn", onclick: () => sendTo(x) }, icon("share", 16), "Send to another machine…"), h("span", { class: "spacer" }), h("button", { class: "btn ghost", onclick: close }, "Close")));
    document.body.append(drawer);
    async function save() {
      try { await withAdmin("Approve saving this change.", async (pw) => { await api(`/api/buffers/${p.buffer}/stage`, { text: ta.value }); const r = await api(`/api/buffers/${p.buffer}/commit`, { admin_password: pw }); toast(`Saved as version ${r.version}. ${r.delivery[0].toUpperCase() + r.delivery.slice(1)}.`, "ok", 6500); closeDrawer(); await refreshCore(); hits && run(); }); } catch { /* shown */ }
    }
  }
  function sendTo(x) {
    const others = S.shared.filter((v) => v.id !== x.vm_id);
    if (!others.length) return toast("Create a second machine first.", "error");
    const sel = h("select", { class: "input", "aria-label": "Destination" }, others.map((v) => h("option", { value: v.id }, v.name)));
    modal({ title: "Send to another machine", body: [h("p", { class: "muted", style: { marginBottom: "12px" } }, `A copy of ${x.path.split("/").pop()} goes to the destination's inbox. Needs your admin password because it crosses machines.`), sel],
      actions: [{ label: "Cancel", kind: "ghost" }, { label: "Approve and send", kind: "admin", icon: "key", close: false, onclick: async (e, m) => { m.close(); try { await withAdmin("Approve sending this file between machines.", async (pw) => { const r = await api("/api/transfer", { src_vm: x.vm_id, dst_vm: sel.value, name: x.path.split("/").pop(), from_path: x.path, admin_password: pw }); toast(`Sent. It arrives at ${r.path} inside the destination.`, "ok", 6000); await refreshCore(); }); } catch { /* shown */ } } }] });
  }
  const closeDrawer = () => { if (drawer) { drawer.remove(); drawer = null; } };
  drawResults(); drawQueue(); setTimeout(() => input.focus(), 50);
  return { el, update: drawQueue, destroy: closeDrawer };
}
