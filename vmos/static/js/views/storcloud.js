// Storage → Connect cloud storage: a wizard with a picker for every cloud service Yado One knows (the big clouds, S3-compatible hosts, backup specialists, your own servers, personal
// file sync), and for the one you choose, its own three parts: what to do in the cloud, what to do in Yado One to connect the two, and how to use it afterwards
// (share it from this server, give it to a machine, or open it directly inside a machine). All the text for each service comes from the server's catalog (vmos/stor/cloudcat*.py).
import { h, icon, clear, toast } from "../dom.js";
import { api } from "../api.js";
import { field, note, chip, needsNote, stepList, tabRow, jobBody, shareNameOf } from "./storui.js";
import { shareDialog } from "./storshare.js";
import { attachDialog } from "./stornet.js";

const GROUP_ICON = { clouds: "globe", files: "folder", s3: "box", backup: "shield", protocols: "terminal", personal: "user" };
const KIND_LABEL = { rclone: "Cloud storage, mounted as a folder", smb: "A network drive in the cloud (SMB)", nfs: "A network drive in the cloud (NFS)" };
const USE_OS = [["linux", "Linux"], ["windows", "Windows"], ["macos", "macOS"]];

/** The whole-page wizard. `st` is its state ({ pid, tab, replace, name, connId }), `done` leaves it. */
export function cloudWizard(ctx, st, done) {
  const root = h("div", { class: "stack", style: { gap: "16px" } });
  let catalog = null, p = null, query = "", filter = "";
  const values = (st.values = st.values || {});          // what was typed (only the parts that are not secret are ever sent to the guide)
  const secretKeys = () => new Set((p ? p.fields : []).filter((f) => f.secret || f.kind === "secret" || f.transform === "config" || f.transform === "json" || f.transform === "pem").map((f) => f.key));

  const header = (title, sub, back) => h("div", { class: "dir-head" }, h("div", {}, h("h1", {}, title), h("p", { class: "muted" }, sub)), h("div", { class: "row", style: { gap: "8px" } }, back ? h("button", { class: "btn", type: "button", onclick: back }, icon("up", 16), "All services") : null, h("button", { class: "btn ghost", type: "button", onclick: done }, icon("x", 16), "Close")));

  // ---- 1. choose the service -------------------------------------------------------------------------------------------------------------------------
  async function pick() {
    clear(root).append(header("Connect cloud storage", "Choose where your files live. Each service has its own steps: what to make there, what to type here, and how to use it afterwards.", null), h("div", { class: "row muted" }, h("span", { class: "spin" }), "Loading the list…"));
    try { if (!catalog) catalog = await api("/api/stor/cloud/platforms"); } catch (e) { return clear(root).append(header("Connect cloud storage", "", null), note("bad", e.message)); }
    drawPick();
  }
  function drawPick() {
    const q = query.trim().toLowerCase();
    const match = (x) => !q || `${x.name} ${x.blurb} ${(x.tags || []).join(" ")}`.toLowerCase().includes(q);
    const groups = catalog.groups.filter((g) => !filter || g.id === filter).map((g) => ({ ...g, platforms: g.platforms.filter(match) })).filter((g) => g.platforms.length);
    const search = h("input", { class: "input", type: "search", value: query, placeholder: `Search ${catalog.count} services: Azure, Amazon, Backblaze, Wasabi, Dropbox, SFTP…`, "aria-label": "Search the cloud services", oninput: () => { query = search.value; const pos = search.selectionStart; drawPick(); const n = root.querySelector("input[type=search]"); if (n) { n.focus(); n.setSelectionRange(pos, pos); } } });
    const chips = h("div", { class: "row", style: { gap: "6px", flexWrap: "wrap" } }, h("button", { class: `btn sm ${!filter ? "primary" : ""}`, type: "button", onclick: () => { filter = ""; drawPick(); } }, "All"), catalog.groups.map((g) => h("button", { class: `btn sm ${filter === g.id ? "primary" : ""}`, type: "button", onclick: () => { filter = g.id; drawPick(); } }, g.title)));
    clear(root).append(header("Connect cloud storage", "Choose where your files live. Each service has its own steps: what to make there, what to type here, and how to use it afterwards.", null), search, chips,
      groups.length ? groups.map((g) => h("section", { class: "stack", style: { gap: "8px" } }, h("div", { class: "row", style: { gap: "8px", alignItems: "center" } }, icon(GROUP_ICON[g.id] || "globe", 18), h("h3", { style: { margin: 0 } }, g.title)), h("p", { class: "muted", style: { margin: 0 } }, g.blurb),
        h("div", { class: "st-plats" }, g.platforms.map((x) => h("button", { class: "st-plat", type: "button", onclick: () => choose(x.id) }, h("b", {}, x.name), h("small", { class: "muted" }, x.blurb), x.id === "nas" ? chip("SMB · NFS · iSCSI") : x.paste ? chip("Sign in on your own computer first") : x.kind === "rclone" ? chip("Mounted as a folder") : chip("Network drive"))))))
        : note("info", "Nothing matches. Try the service's company name, or choose “A server you run yourself” if it speaks S3, SFTP, WebDAV or FTP."));
  }
  async function choose(pid) {
    if (pid === "nas") { done(); ctx.openNas(); return; }
    st.pid = pid; st.tab = st.tab || "cloud";
    await open();
  }

  // ---- 2. the service's own page ---------------------------------------------------------------------------------------------------------------------
  async function open() {
    clear(root).append(header("Connect cloud storage", "Loading…", null), h("div", { class: "row muted" }, h("span", { class: "spin" }), "Loading…"));
    try { p = await api(`/api/stor/cloud/platforms/${st.pid}`); } catch (e) { return clear(root).append(header("Connect cloud storage", "", pick), note("bad", e.message)); }
    for (const f of p.fields) if (values[f.key] === undefined && f.default) values[f.key] = f.default;
    if (!st.name) st.name = p.name;
    drawPlatform();
  }
  const tabsOf = () => [["cloud", `1  In ${p.name}`], ["yado", "2  In Yado One"], ["use", "3  Use it"]];
  function drawPlatform() {
    const body = h("div", { class: "stack", style: { gap: "14px" } });
    const render = () => { clear(body).append(st.tab === "cloud" ? tabCloud() : st.tab === "yado" ? tabYado() : tabUse()); };
    const row = tabRow(tabsOf(), st.tab, (k) => { st.tab = k; render(); scrollTo(0, 0); }, "Parts of the setup");
    st.go = (k) => { st.tab = k; drawPlatform(); scrollTo(0, 0); };
    clear(root).append(header(p.name, p.blurb, pick), h("div", { class: "row", style: { gap: "6px", flexWrap: "wrap" } }, chip(p.group_title, "lit"), chip(KIND_LABEL[p.kind] || "Cloud storage"), p.paste ? chip("Signs in through a web page") : null, st.connId ? chip("Connected", "ok") : null), row, h("div", { class: "card stack", style: { gap: "14px" } }, body));
    render();
  }

  // ---- part 1: what to do in the cloud ---------------------------------------------------------------------------------------------------------------
  function tabCloud() {
    return h("div", { class: "stack", style: { gap: "12px" } },
      h("h3", { style: { margin: 0 } }, `What to do in ${p.name} first`),
      h("p", { class: "muted", style: { margin: 0 } }, "Do these in the service's own website or command line. Give Yado One a key that can reach only what it needs, so a leak cannot touch anything else."),
      p.cloud.length ? stepList(p.cloud) : note("info", "There is nothing to make first."),
      p.cost ? note("info", h("b", {}, "What it costs: "), p.cost) : null,
      ...p.notes.map((t) => note("warn", t)),
      p.docs ? h("a", { href: p.docs, target: "_blank", rel: "noopener noreferrer", class: "st-link" }, icon("globe", 14), `${p.name}: the service's own documentation`) : null,
      h("div", { class: "row", style: { gap: "10px", marginTop: "6px" } }, h("button", { class: "btn primary", type: "button", onclick: () => st.go("yado") }, "Next: connect it in Yado One", icon("right", 16))));
  }

  // ---- part 2: what to type in Yado One -------------------------------------------------------------------------------------------------------------------
  function control(f) {
    const set = (v) => { values[f.key] = v; };
    const common = { "aria-label": f.label, placeholder: f.ph || "", autocomplete: "off" };
    if (f.kind === "select") return h("select", { class: "input", "aria-label": f.label, onchange: (e) => set(e.target.value) }, [h("option", { value: "" }, "Choose…"), ...f.options.map(([v, t]) => h("option", { value: v, selected: (values[f.key] ?? f.default) === v }, t || v))]);
    if (f.kind === "textarea") return h("textarea", { class: "input st-area", rows: f.transform === "config" ? 8 : 7, spellcheck: false, ...common, oninput: (e) => set(e.target.value) }, values[f.key] || "");
    const el = h("input", { class: "input", type: f.kind === "secret" ? "password" : f.kind === "number" ? "number" : "text", maxlength: 4000, ...common, value: values[f.key] ?? f.default ?? "", oninput: (e) => set(e.target.value) });
    if (f.kind === "secret") el.autocomplete = "new-password";
    if (f.suggest && f.suggest.length) { const id = `st-sug-${f.key}`; el.setAttribute("list", id); return h("div", {}, el, h("datalist", { id }, f.suggest.map((v) => h("option", { value: v })))); }
    return el;
  }
  function tabYado() {
    const out = h("div", { class: "stack", style: { gap: "10px" } }), prog = h("div");
    const need = p.kind === "rclone" ? ["cloud"] : [p.kind];
    const name = h("input", { class: "input", type: "text", maxlength: 40, value: st.name, "aria-label": "Name", oninput: (e) => { st.name = e.target.value; } });
    const ro = h("input", { type: "checkbox", checked: !!st.ro, onchange: (e) => { st.ro = e.target.checked; } });
    const cache = h("select", { class: "input", "aria-label": "Local copy", onchange: (e) => { st.cache = e.target.value; } }, [["writes", "Keep files being written until they are uploaded (recommended)"], ["full", "Keep every file that is read or written (fastest, uses room)"], ["off", "Keep nothing (slowest, no room used)"]].map(([k, t]) => h("option", { value: k, selected: (st.cache || "writes") === k }, t)));
    const gb = h("input", { class: "input", type: "number", min: 1, max: 2000, value: st.cache_gb || 10, style: { maxWidth: "120px" }, "aria-label": "Room in GB", oninput: (e) => { st.cache_gb = +e.target.value; } });
    const reqd = p.fields.filter((f) => f.required);
    const one = (p.one_of || []).map((grp) => grp.map((k) => (p.fields.find((f) => f.key === k) || { label: k }).label));
    const fieldRows = p.fields.map((f) => field(`${f.label}${f.required ? "" : " (optional)"}`, control(f), { help: f.help }));
    const spec = () => ({ pid: p.id, values: Object.fromEntries(Object.entries(values).filter(([, v]) => v !== "" && v != null).map(([k, v]) => [k, String(v)])), name: st.name, ro: !!st.ro, cache: st.cache || "writes", cache_gb: +(st.cache_gb || 10), replace: st.replace || "" });
    const missing = () => { const m = reqd.filter((f) => !String(values[f.key] ?? "").trim()).map((f) => f.label); return m; };

    async function run(kind) {
      const m = missing();
      if (m.length) return toast(`Fill in: ${m.join(", ")}.`, "error", 6000);
      if (!String(st.name || "").trim()) return toast("Give the connection a name.", "error");
      const s = spec();
      const r = await ctx.changing(kind === "test" ? `Try the login for ${p.name} (nothing is kept).` : `Connect ${p.name} as “${s.name}”.`, (pw) => api(kind === "test" ? "/api/stor/cloud/test" : "/api/stor/cloud/connect", { admin_password: pw, ...s }));
      if (!r) return;
      clear(out);
      if (r.result) return showTest(r.result);
      clear(prog).append(h("div", { class: "row muted" }, h("span", { class: "spin" }), "Working…"));
      const j = await ctx.waitJob(r.job, (jj) => clear(prog).append(jobBody(jj)));
      if (!j) return clear(prog).append(note("warn", "Lost sight of the job. Look at the top of the Storage page."));
      if (kind === "test") { clear(prog); return j.state === "done" ? showTest(j.result || { ok: true, listing: [] }) : clear(prog).append(jobBody(j), note("bad", j.error || "The test did not work.")); }
      if (j.state !== "done") return clear(prog).append(jobBody(j));
      st.connId = r.id; st.replace = ""; await ctx.refresh();
      clear(prog).append(note("ok", h("b", {}, "Connected. "), `“${s.name}” is on this server now. Choose what to do with it.`), h("div", {}, h("button", { class: "btn primary", type: "button", onclick: () => st.go("use") }, "Next: use it", icon("right", 16))));
    }
    function showTest(r) {
      clear(prog); clear(out).append(note(r.ok ? "ok" : "bad", r.ok ? h("span", {}, h("b", {}, "It works. "), r.listing && r.listing.length ? `It holds: ${r.listing.slice(0, 8).join(", ")}${r.listing.length > 8 ? "…" : ""}.` : r.note || "The login is accepted and the folder is there (it may be empty).") : h("span", {}, h("b", {}, "It did not work. "), r.error || "No reason was given.", r.note ? " " + r.note : "")));
    }
    return h("div", { class: "stack", style: { gap: "12px" } }, h("h3", { style: { margin: 0 } }, `Connect ${p.name} to this server`),
      st.replace ? note("info", "You are replacing a connection that is already there. Its name and its shares are kept. Type the keys again: Yado One does not show saved ones.") : null,
      needsNote(ctx.o, need, ctx.install), p.paste ? note("info", h("b", {}, "This service signs in through a web page. "), "Follow part 1 on your own computer, then paste the block it shows into the box below.") : null,
      one.length ? note("info", `Fill in one of these: ${one.map((g) => g.join(" or ")).join("; ")}.`) : null,
      field("Name for this connection", name, { help: "Only for you: how it is shown on Yado One." }), ...fieldRows,
      h("label", { class: "dir-check" }, ro, h("span", {}, h("b", {}, "Read only"), h("small", { class: "muted" }, " Nothing can be changed or deleted in the cloud through this server. Safe for archives and for sharing what is already there."))),
      p.kind === "rclone" ? h("details", { class: "st-na" }, h("summary", {}, "Speed and local copy"), h("div", { class: "stack", style: { gap: "10px", padding: "8px 0" } }, field("Local copy on this server", cache, { help: "Cloud storage is slower than a drive. Files being written are held here until they are uploaded, so programs do not wait. “Full” also keeps what was read, which makes repeated reads quick." }), field("Room it may use (GB)", gb, { help: "At most this much of this server's drive is used for that local copy." }))) : null,
      h("div", { class: "row", style: { gap: "10px", flexWrap: "wrap", marginTop: "4px" } }, h("button", { class: "btn", type: "button", onclick: () => run("test") }, icon("check", 16), "Test it first"), h("button", { class: "btn primary", type: "button", onclick: () => run("connect") }, icon("globe", 16), st.replace ? "Replace the connection" : "Connect it"),
        h("button", { class: "btn ghost", type: "button", onclick: () => st.go("cloud") }, "Back")),
      h("p", { class: "muted", style: { margin: 0 } }, "Your keys are sent to this server over the page's own secure connection, kept encrypted in the vault, and never shown again. The test changes nothing."), out, prog);
  }

  // ---- part 3: how to use it --------------------------------------------------------------------------------------------------------------------------
  function tabUse() {
    const c = st.connId ? ctx.o.conns.find((x) => x.id === st.connId) : null;
    if (!c) return h("div", { class: "stack", style: { gap: "12px" } }, h("h3", { style: { margin: 0 } }, "Use it"), note("info", "Connect it first (part 2). Then you can share it from this server, give it to a machine, or open it directly inside a machine."),
      h("div", {}, h("button", { class: "btn primary", type: "button", onclick: () => st.go("yado") }, "Go to part 2")), directGuide(null));
    const ok = c.state === "ok";
    const opt = (ic, title, text, btn, onclick, disabled) => h("div", { class: "card st-start" }, h("div", { class: "st-ic" }, icon(ic, 24)), h("div", { class: "stack", style: { gap: "4px", flex: 1 } }, h("b", {}, title), h("p", { class: "muted", style: { margin: 0 } }, text)), h("button", { class: "btn", type: "button", disabled: !!disabled, onclick }, btn));
    return h("div", { class: "stack", style: { gap: "12px" } }, h("h3", { style: { margin: 0 } }, `“${c.name}” is connected: what next?`),
      ok ? null : note("warn", `It is not connected right now: ${c.why}`),
      h("div", { class: "st-starts" },
        opt("share", "Share it from this server", "Other computers open it like any shared folder, with the people and passwords you choose. They never get the cloud keys.", "Share it…", () => shareDialog(ctx, null, { where: { type: "conn", conn: c.id, sub: "" }, name: shareNameOf(c.name) }), !ok),
        opt("cube", "Give it to a machine", "The easiest way: Yado One makes a sign-in for that one machine and shows you what to type inside it.", "Give it to a machine…", () => attachDialog(ctx, c), !ok),
        c.can_pool ? opt("drive", "Keep machines' volumes on it", "Make it hold encrypted volumes for machines. It is only as fast and as safe as the network and the service.", "Keep volumes here", async () => { const r = await ctx.changing(`Let machines' volumes be kept on “${c.name}”.`, (pw) => api(`/api/stor/conns/${c.id}/pool`, { admin_password: pw, on: true })); if (r) { toast("Done. It now shows under Pools.", "ok"); ctx.reload(); } }, !ok || !!c.pool) : null),
      directGuide(c));
  }
  /** What to type inside a machine to open the storage straight from the service, without going through this server. Keys are always shown as <placeholders>. */
  function directGuide(c) {
    let osn = "linux";
    const out = h("div", { class: "stack", style: { gap: "10px" } });
    async function show() {
      clear(out).append(h("div", { class: "row muted" }, h("span", { class: "spin" }), "Loading…"));
      try {
        const sk = secretKeys();
        const vals = Object.fromEntries(Object.entries(values).filter(([k, v]) => !sk.has(k) && v).map(([k, v]) => [k, String(v)]));
        const r = await api("/api/stor/cloud/guide", { pid: p.id, os: osn, values: vals });
        clear(out).append(r.steps.length ? stepList(r.steps) : note("info", "There are no steps for this system."));
      } catch (e) { clear(out).append(note("bad", e.message)); }
    }
    const el = h("div", { class: "stack", style: { gap: "8px" } }, h("h3", { style: { margin: "8px 0 0" } }, "Or open it directly inside a machine"),
      h("p", { class: "muted", style: { margin: 0 } }, `The machine talks to ${p.name} itself, with its own tool, and does not go through this server. It needs the Internet and its own copy of the key, so Yado One shows <placeholders> instead of your secrets: type your own.`),
      tabRow(USE_OS, osn, (k) => { osn = k; show(); }, "Kind of machine"), out);
    show();
    return el;
  }

  // ---- start ---------------------------------------------------------------------------------------------------------------------------------------
  if (st.pid) open(); else pick();
  return root;
}
