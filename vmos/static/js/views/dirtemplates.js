// Every Windows policy, inside the custom policy studio. The administrator loads Microsoft's own template files (the PolicyDefinitions folder of any Windows PC) once; this page then
// lets them search and browse all of the ~3,500 Administrative Templates settings with Microsoft's own title and explanation, and switch each one to Enabled, Disabled or Not configured
// with its values. The server (vmos/dirtemplates.py) reads the files, checks the values and writes the policy; the page only chooses and sends.
import { h, icon, clear, toast, askAdmin, confirmDialog, modal } from "../dom.js";
import { api } from "../api.js";

const PAGE = 40;
const clone = (x) => JSON.parse(JSON.stringify(x));
const plural = (n, one, many) => `${n.toLocaleString()} ${n === 1 ? one : many || one + "s"}`;
/** What the page knows about a setting of the templates: {title, path}. Filled in by searches, by details and by policies read from the directory. */
export const INFO = new Map();
export const stateText = (e) => (e && e.state === "enabled" ? "Enabled" : e && e.state === "disabled" ? "Disabled" : "Not configured");
const read = (file) => new Promise((ok, no) => { const r = new FileReader(); r.onload = () => ok(String(r.result).split(",", 2)[1] || ""); r.onerror = () => no(new Error("That file could not be read.")); r.readAsDataURL(file); });

/** The browser of the templates. `C` is the studio's state (its `admx` map holds the choices), `T` keeps the page's own state between redraws of the studio. */
export function templateBrowser({ C, T, status, onStatus, changed, err }) {
  if (!T.keep) Object.assign(T, { keep: true, scope: "machine", q: "", cat: "", items: [], total: 0, tree: null, open: "", detail: {}, seq: 0, tseq: 0, busy: false, importing: false, expanded: new Set(), failed: "" });
  const box = h("div", { class: "pol-tpl" });
  let listBox = null, treeBox = null, timer = 0;
  const imported = () => !!status().imported;
  const blocked = (pid) => (C.mode === "machines" && pid.endsWith("@u") ? "Follows the person, not the computer, so it cannot be limited to chosen computers. Switch to “Whole domain”." : "");

  // ---- importing -----------------------------------------------------------------------------------------------------------------------------------
  function importDialog() {
    const file = h("input", { type: "file", id: "tpl-file", accept: ".zip,application/zip", "aria-label": "Zip of the PolicyDefinitions folder" });
    const merge = h("input", { type: "checkbox", id: "tpl-merge", checked: false });
    const m = modal({ title: imported() ? "Add more policy templates" : "Import policy templates", wide: true, body: [
      h("p", {}, "Windows describes all of its Administrative Templates settings in files called ADMX (the settings) and ADML (the words). Every Windows PC has them in ", h("b", {}, "C:\\Windows\\PolicyDefinitions"), "."),
      h("ol", { class: "pol-plain pol-tpl-how" },
        h("li", {}, "On a Windows computer, open ", h("b", {}, "C:\\Windows\\PolicyDefinitions"), ". Use the newest Windows 11 or Windows Server you have: it knows the newest settings."),
        h("li", {}, "Select everything in that folder (the .admx files and the language folder such as ", h("b", {}, "en-US"), ") and zip it, or right-click the folder itself and choose Compress to ZIP file."),
        h("li", {}, "Choose the zip below. Microsoft Office, Edge, Chrome and other makers publish more ADMX files: you can add those the same way afterwards.")),
      h("div", { class: "field" }, h("label", { for: "tpl-file" }, "Zip file"), file),
      imported() ? h("label", { class: "pol-check" }, merge, h("span", {}, "Add to the templates already loaded", h("small", {}, "Keeps what is there and adds or replaces the files in this zip. Leave it off to start again from this zip."))) : null,
      h("p", { class: "muted" }, "The files are read inside Yado One and are not run. Only a search index of them is kept on this server, never sent anywhere. Policies you made keep working if you remove the templates later.")],
      actions: [{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Import", kind: "primary", icon: "upload", close: false, onclick: () => {
        const f = file.files && file.files[0];
        if (!f) { toast("Choose the zip file first.", "error"); return false; }
        if (f.size > 30 * 1024 * 1024) { toast("That file is larger than 30 MB. Zip only the PolicyDefinitions folder.", "error"); return false; }
        m.close("go");
        return false;
      } }] });
    m.done.then(async (v) => {
      if (v !== "go") return;
      const f = file.files[0];
      const pw = await askAdmin(`Import the Windows policy templates from “${f.name}”.`);
      if (pw == null) return;
      T.importing = true; draw();
      try {
        const st = await api("/api/directory/policies/templates/import", { admin_password: pw, file: await read(f), name: f.name, merge: merge.checked });
        onStatus(st); T.tree = null; T.items = []; T.total = 0; T.detail = {};
        toast(`${plural(st.count, "setting")} loaded from the templates.`, "ok");
      } catch (e) { err(e); }
      T.importing = false; draw();
    });
  }
  async function forget() {
    if (!(await confirmDialog({ title: "Remove the policy templates?", message: "The search index of the Windows templates is removed from this server. Policies you made with them stay as they are and keep working; to change one of their settings here you load the templates again.", confirm: "Remove", danger: true }))) return;
    const pw = await askAdmin("Remove the Windows policy templates from this server."); if (pw == null) return;
    try { onStatus(await api("/api/directory/policies/templates/forget", { admin_password: pw })); T.tree = null; T.items = []; T.total = 0; T.open = ""; draw(); } catch (e) { err(e); }
  }

  // ---- searching and browsing ----------------------------------------------------------------------------------------------------------------------
  async function loadTree() {
    const seq = ++T.tseq;
    try { const t = await api("/api/directory/policies/templates/tree?scope=" + T.scope); if (seq === T.tseq) { T.tree = t; T.failed = ""; } } catch (e) { if (seq === T.tseq) T.failed = e.message; }
    drawTree(); drawList();
  }
  const wanted = () => !!T.q.trim() || !!T.cat;
  async function search(more) {
    if (!wanted()) { T.items = []; T.total = 0; drawList(); return; }
    const seq = ++T.seq;
    T.busy = true; if (more) drawList();
    try {
      const r = await api(`/api/directory/policies/templates/search?scope=${T.scope}&q=${encodeURIComponent(T.q.trim())}&cat=${encodeURIComponent(T.cat)}&offset=${more ? T.items.length : 0}&limit=${PAGE}`);
      if (seq !== T.seq) return;
      T.items = more ? T.items.concat(r.items) : r.items; T.total = r.total; T.failed = "";
      for (const i of r.items) INFO.set(i.id, { title: i.title, path: i.path });
    } catch (e) { if (seq === T.seq) { T.failed = e.message; T.items = []; T.total = 0; } }
    if (seq === T.seq) { T.busy = false; drawList(); }
  }
  async function detailOf(pid) {
    if (T.detail[pid]) return T.detail[pid];
    const d = await api("/api/directory/policies/templates/policy?id=" + encodeURIComponent(pid));
    T.detail[pid] = d; INFO.set(pid, { title: d.title, path: d.path });
    return d;
  }
  /** Look up the titles of settings that were loaded without them (a saved policy), so the basket can name them. */
  async function know(pids) {
    const need = pids.filter((p) => !INFO.has(p)).slice(0, 30);
    if (!need.length || !imported()) return;
    await Promise.all(need.map((p) => detailOf(p).catch(() => {})));
  }

  // ---- the controls of a setting ---------------------------------------------------------------------------------------------------------------------
  let uid = 0;
  function control(el, entry, off) {
    const vals = entry.values, id = `tpl-el-${++uid}`;
    const set = (v) => { vals[el.id] = v; changed(true); };
    const cur = vals[el.id] !== undefined ? vals[el.id] : el.default;
    const label = h("label", { for: id }, el.label || el.id, el.req ? h("span", { class: "pol-req", title: "Required" }, " *") : null);
    let ctl, hint = "";
    if (el.type === "decimal" || el.type === "longDecimal") {
      ctl = h("input", { id, type: "number", class: "pol-num", min: el.min, max: el.max, step: 1, value: cur === null || cur === undefined ? "" : cur, disabled: off });
      ctl.addEventListener("change", () => { const v = Number(ctl.value); if (ctl.value !== "" && Number.isInteger(v) && v >= el.min && v <= el.max) set(v); else { ctl.value = vals[el.id] === undefined || vals[el.id] === null ? "" : vals[el.id]; toast(`Enter a whole number from ${el.min} to ${el.max}.`, "error"); } });
      hint = `From ${el.min.toLocaleString()} to ${el.max.toLocaleString()}.`;
    } else if (el.type === "text") {
      ctl = h("input", { id, class: "pol-text", maxlength: el.maxlen, value: cur || "", disabled: off });
      ctl.addEventListener("change", () => set(ctl.value));
    } else if (el.type === "boolean") {
      ctl = h("input", { id, type: "checkbox", checked: !!cur, disabled: off, onchange: (e) => set(e.target.checked) });
      return h("div", { class: "pol-el" }, h("label", { class: "pol-check", for: id }, ctl, h("span", {}, el.label || el.id)));
    } else if (el.type === "enum") {
      ctl = h("select", { id, class: "pol-select sm", disabled: off, onchange: (e) => set(e.target.value) }, el.items.map((i) => h("option", { value: i.k }, i.label)));
      ctl.value = cur;
    } else {                                                                                  // list and multiText: one entry on each line
      ctl = h("textarea", { id, class: "pol-text", rows: 4, value: (Array.isArray(cur) ? cur : []).join("\n"), disabled: off });
      ctl.addEventListener("change", () => set(ctl.value.split("\n").map((x) => x.trim()).filter(Boolean)));
      hint = el.type === "list" ? (el.explicit ? "One on each line, written as name=value." : "One on each line.") : `One on each line${el.maxn ? `, at most ${el.maxn}` : ""}.`;
    }
    return h("div", { class: "pol-el field" }, label, ctl, hint ? h("small", { class: "pol-small" }, hint) : null);
  }
  function panel(pid, d, row) {
    const entry = C.admx[pid], why = blocked(pid);
    const setState = (st) => {
      if (why && st) { toast(why, "error"); return; }
      if (!st) delete C.admx[pid];
      else if (st === "disabled") C.admx[pid] = { state: "disabled", values: {} };
      else C.admx[pid] = { state: "enabled", values: Object.assign(Object.fromEntries(d.elements.map((e) => [e.id, clone(e.default === undefined ? null : e.default)])), entry && entry.state === "enabled" ? entry.values : {}) };
      changed(false); drawRow(row, pid);
    };
    const cur = entry ? entry.state : "";
    const els = entry && entry.state === "enabled" && d.elements.length ? h("div", { class: "pol-tpl-els" }, d.notes.map((n) => h("p", { class: "muted" }, n)), d.elements.map((e) => control(e, entry, false))) : null;
    return h("div", { class: "pol-tpl-panel" },
      why ? h("p", { class: "pol-small bad" }, why) : null,
      h("div", { class: "seg pol-seg", role: "group", "aria-label": `State of ${d.title}` }, [["", "Not configured"], ["enabled", "Enabled"], ["disabled", "Disabled"]].map(([k, l]) => h("button", { type: "button", "aria-pressed": String(cur === k), "data-state": k || "none", onclick: () => setState(k) }, l))),
      els,
      d.support ? h("p", { class: "pol-small" }, h("b", {}, "Works on: "), d.support) : null,
      h("details", { class: "pol-tpl-help", open: !entry }, h("summary", {}, "What Microsoft says about it"), h("div", { class: "pol-tpl-explain" }, (d.explain || "No explanation is given.").split(/\n{2,}/).map((p) => h("p", {}, p)))),
      h("p", { class: "pol-small" }, `${d.path} · ${d.file}.admx · ${d.name}`));
  }
  function drawRow(li, pid) {
    const it = T.items.find((x) => x.id === pid) || { id: pid, title: (INFO.get(pid) || {}).title || pid, path: (INFO.get(pid) || {}).path || "", snippet: "" };
    const e = C.admx[pid], open = T.open === pid;
    clear(li).append(h("button", { class: "pol-tpl-h", type: "button", "aria-expanded": String(open), onclick: () => { const prev = T.open; T.open = open ? "" : pid; for (const id of new Set([prev, pid])) { const row = id && listBox && listBox.querySelector(`li[data-id="${CSS.escape(id)}"]`); if (row) drawRow(row, id); } } },
      h("span", { class: "pol-tpl-t" }, h("b", {}, it.title), h("small", {}, it.path)),
      e ? h("span", { class: `chip ${e.state === "enabled" ? "ok" : "bad"}` }, stateText(e)) : null, icon(open ? "up" : "down", 16)));
    li.className = `pol-tpl-item ${e ? "on" : ""} ${open ? "open" : ""}`;
    if (!open) { if (it.snippet) li.append(h("p", { class: "pol-help" }, it.snippet)); return; }
    const slot = h("div", { class: "pol-tpl-slot" }, h("p", { class: "muted" }, "Loading…"));
    li.append(slot);
    detailOf(pid).then((d) => { if (T.open === pid && slot.isConnected) slot.replaceChildren(panel(pid, d, li)); }).catch((x) => slot.replaceChildren(h("p", { class: "pol-small bad" }, x.message)));
  }

  // ---- drawing -----------------------------------------------------------------------------------------------------------------------------------------
  function drawList() {
    if (!listBox || !listBox.isConnected) return;
    const keep = listBox.scrollTop;
    clear(listBox);
    if (T.failed) return listBox.append(h("p", { class: "pol-small bad" }, T.failed));
    if (!wanted()) return listBox.append(h("div", { class: "pol-empty" }, icon("search", 26), h("p", {}, `${plural((T.tree || { total: 0 }).total, "setting")} for ${T.scope === "machine" ? "computers" : "people"}.`), h("small", {}, "Type a word, a setting's name or even its registry value, or choose a category on the left.")));
    if (!T.items.length && !T.busy) return listBox.append(h("div", { class: "pol-empty" }, icon("search", 26), h("p", {}, "No setting matches that."), h("small", {}, "Try another word, or another category.")));
    const ul = h("ul", { class: "pol-tpl-list" });
    for (const it of T.items) { const li = h("li", { "data-id": it.id }); drawRow(li, it.id); ul.append(li); }
    listBox.append(h("p", { class: "pol-small" }, `${plural(T.total, "setting")} found${T.total > T.items.length ? `, showing ${T.items.length}` : ""}.`), ul,
      T.items.length < T.total ? h("button", { class: "btn sm", type: "button", id: "tpl-more", disabled: T.busy, onclick: () => search(true) }, T.busy ? "Loading…" : "Show more") : null);
    listBox.scrollTop = keep;
  }
  function drawTree() {
    if (!treeBox || !treeBox.isConnected) return;
    clear(treeBox);
    if (!T.tree) return treeBox.append(h("p", { class: "muted" }, T.failed || "Loading…"));
    const kids = {};
    for (const n of T.tree.nodes) (kids[n.parent || ""] = kids[n.parent || ""] || []).push(n);
    const byId = Object.fromEntries(T.tree.nodes.map((n) => [n.id, n]));
    for (let c = T.cat; c && byId[c]; c = byId[c].parent) if (c !== T.cat) T.expanded.add(c);
    const node = (n, depth) => {
      const has = !!kids[n.id], open = T.expanded.has(n.id);
      const li = h("li", { class: "pol-tree-n" },
        h("div", { class: `pol-tree-r ${T.cat === n.id ? "on" : ""}`, style: { paddingLeft: `${depth * 14}px` } },
          has ? h("button", { class: "pol-tree-c", type: "button", "aria-label": `${open ? "Collapse" : "Expand"} ${n.title}`, "aria-expanded": String(open), onclick: () => { if (open) T.expanded.delete(n.id); else T.expanded.add(n.id); drawTree(); } }, icon(open ? "down" : "right", 13)) : h("span", { class: "pol-tree-c" }),
          h("button", { class: "pol-tree-b", type: "button", "aria-pressed": String(T.cat === n.id), onclick: () => { T.cat = T.cat === n.id ? "" : n.id; if (T.cat && has) T.expanded.add(n.id); drawTree(); search(false); } }, h("span", {}, n.title), h("small", {}, String(n.n)))));
      if (has && open) li.append(h("ul", { class: "pol-tree-u" }, kids[n.id].map((k) => node(k, depth + 1))));
      return li;
    };
    treeBox.append(h("ul", { class: "pol-tree-u root" }, (kids[""] || []).map((n) => node(n, 0))));
  }
  function draw() {
    clear(box);
    const st = status();
    if (T.importing) return box.append(h("div", { class: "pol-empty" }, icon("refresh", 26), h("p", {}, "Reading the templates…"), h("small", {}, "This takes a few seconds.")));
    if (!st.imported) {
      return box.append(h("div", { class: "pol-tpl-intro" }, icon("shield", 30), h("div", {},
        h("h3", {}, "Every Windows policy, with Microsoft's own explanations"),
        h("p", { class: "muted" }, "Windows has about 3,500 more settings than the recommended ones: Microsoft Defender, Remote Desktop, Windows Update, Edge, Office, printers, the Start menu and a great deal more. Load the template files of a Windows PC once and you can search and set every one of them here."),
        h("div", { class: "row" }, h("button", { class: "btn primary", type: "button", id: "tpl-import", disabled: T.importing, onclick: importDialog }, icon("upload", 16), "Import policy templates")),
        h("p", { class: "pol-small" }, "You need a zip of C:\\Windows\\PolicyDefinitions from any Windows 10, Windows 11 or Windows Server computer. The next step explains how."))));
    }
    const scope = h("div", { class: "seg pol-seg", role: "group", "aria-label": "Settings for" }, [["machine", "Computer settings"], ["user", "Person settings"]].map(([k, l]) =>
      h("button", { type: "button", "aria-pressed": String(T.scope === k), id: `tpl-scope-${k}`, onclick: () => { if (T.scope === k) return; T.scope = k; T.cat = ""; T.tree = null; T.open = ""; T.items = []; T.total = 0; draw(); loadTree(); search(false); } }, l)));
    const q = h("input", { id: "pol-tq", class: "pol-search", type: "search", placeholder: "Search every Windows setting: defender, remote desktop, autoplay…", value: T.q, "aria-label": "Search every Windows setting",
      oninput: (e) => { T.q = e.target.value; clearTimeout(timer); timer = setTimeout(() => search(false), 250); } });
    listBox = h("div", { class: "pol-tpl-results pol-scroll", tabindex: "0", role: "region", "aria-label": "Windows settings found", "aria-live": "polite" });
    treeBox = h("div", { class: "pol-tpl-tree pol-scroll", role: "navigation", "aria-label": "Categories" });
    box.append(
      h("div", { class: "pol-tpl-bar" }, h("span", { class: "chip ok" }, icon("check", 13), `${plural(st.count, "setting")} loaded`), h("small", { class: "muted" }, `${st.files} template files · ${st.lang || "no language"}${st.sources && st.sources.length ? " · " + st.sources.map((s) => s.name).filter(Boolean).slice(-2).join(", ") : ""}`),
        h("span", { class: "spacer" }), h("button", { class: "btn sm", type: "button", id: "tpl-more-files", onclick: importDialog }, icon("plus", 14), "Add more templates"), h("button", { class: "btn sm ghost", type: "button", id: "tpl-forget", onclick: forget }, icon("trash", 14), "Remove")),
      st.skipped && st.skipped.length ? h("details", { class: "pol-small" }, h("summary", {}, `${plural(st.skipped.length, "file")} could not be read`), h("ul", { class: "pol-plain" }, st.skipped.map((s) => h("li", {}, s)))) : null,
      st.no_text && st.no_text.length ? h("p", { class: "pol-small" }, `${plural(st.no_text.length, "template file")} came without words (no ADML file): ${st.no_text.slice(0, 5).join(", ")}${st.no_text.length > 5 ? "…" : ""}. Their settings show their internal names.`) : null,
      h("div", { class: "row pol-tpl-top" }, scope, h("div", { class: "pol-searchrow", style: { flex: 1, minWidth: "220px" } }, icon("search", 18), q)),
      T.scope === "user" ? h("p", { class: "pol-small" }, "Person settings follow whoever signs in. They apply to the whole domain, not to chosen computers.") : null,
      h("div", { class: "pol-tpl-body" }, treeBox, listBox));
    drawTree(); drawList();
    if (T.shown && !T.tree) loadTree();
  }
  draw();
  return { el: box, redraw: draw, know, show() { T.shown = true; if (status().imported && !T.tree) loadTree(); }, open(pid) { T.open = pid; const i = INFO.get(pid); if (i && !T.items.some((x) => x.id === pid)) T.items = [{ id: pid, title: i.title, path: i.path, snippet: "" }].concat(T.items); drawList(); }, refresh: () => { if (listBox) drawList(); } };
}
