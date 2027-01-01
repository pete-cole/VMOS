// Databases: one always-on database server (PostgreSQL, MariaDB, Redis), made and looked after by Yado One. The page opens with the admin password (or a fingerprint on the paired phone), then it is a
// wizard: pick a machine, let Yado One look inside it for the program that needs a database, pick the kind of database, and get the exact settings to type on the machine. A database can also be made
// in advance and given to a machine later. Afterwards every database is listed with the machine and program it belongs to, a Perform maintenance button, a schedule, and the security alerts with
// "Apply patch". Every field has a "?" bubble (mouse over it, tab to it, or tap it) that says in plain words what it is.
import { h, icon, clear, toast, copyText, modal, confirmDialog, askAdmin, fmtBytes, ago } from "../dom.js";
import { api } from "../api.js";
import { devWithPhone } from "../phoneapprove.js";
import { tip } from "./directory.js";

const fmtDate = (ts) => (ts ? new Date(ts * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "–");
const mins = (s) => { s = Math.max(0, Math.round(s)); return s >= 3600 ? `${Math.floor(s / 3600)} h ${Math.round((s % 3600) / 60)} min` : s >= 60 ? `${Math.floor(s / 60)} min` : `${s} s`; };
const LV = { ok: "ok", warn: "warn", high: "bad", critical: "bad", info: "info" };
const FLOWS = {
  vm: [["machine", "Machine", "Which one needs it?"], ["software", "Software", "What needs a database"], ["type", "Type", "Which kind of database"], ["name", "Name", "Name it, look after it"], ["review", "Review", "Check, then create"], ["connect", "Connect", "Settings for the machine"]],
  later: [["type", "Type", "Which kind of database"], ["name", "Name", "Name it, look after it"], ["review", "Review", "Check, then create"], ["connect", "Keep it safe", "Give it to a machine later"]],
};
const SEL = "vmos.db.wizard";

const field = (label, control, { help, hint, cls = "" } = {}) => h("div", { class: `field dir-field ${cls}` }, h("label", {}, label, help ? tip(help, label) : null), control, hint ? h("div", { class: "hint" }, hint) : null);
const note = (kind, ...kids) => h("div", { class: `dir-note ${kind}`, role: kind === "bad" ? "alert" : "note" }, icon(kind === "ok" ? "check" : kind === "info" ? "info" : "alert", 18), h("div", {}, ...kids));
const code = (text, label) => h("div", { class: "dir-code" }, h("button", { class: "btn sm", type: "button", onclick: () => copyText(text), "aria-label": `Copy ${label || "this"}` }, icon("copy", 14), "Copy"), h("pre", {}, text));
const chip = (text, kind = "", title = "") => h("span", { class: `chip ${kind}`, title }, text);
function flow(kind, at, done = -1) {
  const steps = FLOWS[kind], i = steps.findIndex((f) => f[0] === at);
  return h("ol", { class: "dir-flow", style: { gridTemplateColumns: `repeat(${steps.length},1fr)` }, "aria-label": "Steps from start to finish" }, steps.map(([id, l, d], n) => h("li", { class: `${n < i || n <= done ? "done" : ""} ${n === i ? "now" : ""}`.trim(), "aria-current": n === i ? "step" : null },
    h("span", { class: "no" }, n < i || n <= done ? icon("check", 14) : String(n + 1)), h("span", { class: "tx" }, h("b", {}, l), h("small", {}, d)))));
}

export function mount() {
  const el = h("div", { class: "stack dir dbp", style: { gap: "20px" } });
  const top = h("div"), wizBox = h("div", { class: "stack", style: { gap: "20px" } }), dashBox = h("div", { class: "stack", style: { gap: "20px" } });
  let st = null, cat = null, timer = null, dead = false, busy = false, gateOpen = null, sig = "", open = {};
  let step = null, kind = "", detect = null, detecting = false, planned = null, result = null, nameErr = "";
  const W = (() => { try { return JSON.parse(sessionStorage.getItem(SEL)) || {}; } catch { return {}; } })();
  const wiz = Object.assign({ vid: "", app: "", engine: "", name: "", label: "", sched: { on: false, every: "week", day: 6, time: "03:30", level: "quick" } }, W);
  const keep = () => { try { sessionStorage.setItem(SEL, JSON.stringify(wiz)); } catch { /* private window */ } };
  const err = (e) => { if (e && e.code === "db-locked") { gateOpen = false; return showGate(); } toast(e.message, "error"); };

  // ---- the gate: the admin password, or a fingerprint on the paired phone ----------------------------------------------------------------------------
  function showGate(msg) {
    clearTimeout(timer);
    const inp = h("input", { class: "input", type: "password", autocomplete: "off", "aria-label": "Admin password", placeholder: "Admin password", onkeydown: (e) => { if (e.key === "Enter") { e.preventDefault(); go(); } } });
    const out = h("div", { class: "err", role: "alert" });
    const go = async () => {
      if (!inp.value) return;
      btn.disabled = true; clear(out);
      try { await api("/api/db/enter", { admin_password: inp.value }); inp.value = ""; gateOpen = true; await boot(); } catch (e) { out.textContent = e.message; btn.disabled = false; inp.select(); }
    };
    const btn = h("button", { class: "btn admin", onclick: go }, icon("key", 17), "Open the Databases page");
    const phoneSlot = h("div", { style: { marginTop: "14px" } });
    clear(el).append(h("div", { class: "dir-head" }, h("div", {}, h("h1", {}, "Databases"), h("p", { class: "muted" }, "Databases for your machines and programs: set up the right kind in a few clicks, keep them healthy, and keep them patched."))),
      h("div", { class: "card dv-gate" }, h("div", { class: "row", style: { gap: "10px", marginBottom: "6px" } }, icon("lock", 22), h("h3", { style: { margin: 0 } }, "Administrator only")),
        h("p", { class: "muted", style: { margin: "6px 0 14px" } }, msg || "This page holds the passwords and settings of every database, so it asks for the admin password (the second one you chose, not the one that unlocks your vault). It stays open for 20 minutes."),
        inp, out, h("div", { style: { marginTop: "14px" } }, btn), phoneSlot));
    setTimeout(() => inp.focus(), 50);
    api("/api/db/gate").then((g) => { if (g && g.phone && !dead) phoneSlot.append(h("div", { class: "orline" }, h("span", {}, "or")), devWithPhone({ route: "db", page: "Databases page", done: () => { gateOpen = true; boot(); }, show: (t) => { out.textContent = t; } })); }).catch(() => {});
  }

  // ---- loading -------------------------------------------------------------------------------------------------------------------------------------
  async function boot() {
    clear(el).append(h("div", { class: "row muted" }, h("span", { class: "spin" }), "Opening…"));
    try {
      const g = await api("/api/db/gate");
      if (!g.open) { gateOpen = false; return showGate(); }
      gateOpen = true;
      cat = await api("/api/db/catalog");
    } catch (e) { return clear(el).append(note("bad", e.message)); }
    await load();
  }
  async function load() {
    if (busy || dead || !gateOpen) return;
    busy = true;
    try {
      const s = await api("/api/db/status");
      const k = JSON.stringify({ ...s, now: 0 });
      st = s;
      if (!el.contains(top) || k !== sig) { sig = k; draw(); }
    } catch (e) { if (e.code === "db-locked") { busy = false; return err(e); } if (!st) clear(el).append(note("bad", e.message)); } finally { busy = false; }
    sched();
  }
  const sched = () => { clearTimeout(timer); if (dead || !gateOpen) return; const fast = st && (st.phase === "working" || st.phase === "starting" || (st.maintenance && st.maintenance.state === "running") || (st.build && st.build.state === "running")); timer = setTimeout(load, fast ? 2000 : 6000); };
  const act = async (why, fn, ok) => {
    const pw = await askAdmin(why);
    if (pw == null) return;
    try { const r = await fn(pw); if (ok) toast(ok, "ok"); sig = ""; await load(); return r || true; } catch (e) { err(e); }
  };

  // ---- reset to default: forget the trouble, keep every database ---------------------------------------------------------------------------------------
  const forgetWizard = () => {
    step = null; kind = ""; detect = null; detecting = false; planned = null; result = null; nameErr = ""; open = {}; sig = "";
    Object.assign(wiz, { vid: "", app: "", engine: "", name: "", label: "", sched: { on: false, every: "week", day: 6, time: "03:30", level: "quick" } });
    try { sessionStorage.removeItem(SEL); } catch { /* private window */ }
  };
  const resetPage = async (why) => {
    const taking = st && !ready();
    if (!(await confirmDialog({ title: "Reset the Databases page to default?", confirm: "Reset it",
      message: taking
        ? "This clears the failed attempt and takes away the half-made database server, so the first page shows again and the next set-up starts from scratch. No database that already exists is touched."
        : "This clears stuck messages and warnings, forgets half-finished choices in the wizard, and checks everything again. Your databases, their data, passwords and restore points are not touched." }))) return;
    await act(why || "Reset the Databases page to default. No database is touched.", async (pw) => {
      const r = await api("/api/db/server/reset", { admin_password: pw });
      forgetWizard();
      const n = (r.reset && r.reset.databases) || 0;
      toast(r.reset && r.reset.taken_away ? "Reset. The half-made server was taken away: you can set it up again." : n ? `Reset. All ${n} database${n === 1 ? "" : "s"} kept.` : "Reset.", "ok");
      return r;
    });
  };

  // ---- the page --------------------------------------------------------------------------------------------------------------------------------------
  const ready = () => st && ["ready", "starting", "down"].includes(st.phase);
  function draw() {
    if (!st) return;
    const y = scrollY;
    if (!el.contains(top)) el.replaceChildren(top, wizBox, dashBox);
    clear(top).append(head());
    clear(dashBox);
    if (!ready()) { clear(wizBox); dashBox.append(...serverPart()); dashBox.append(catalogCard(false)); }
    else {
      if (!step && !result) drawWiz();
      dashBox.append(...dashboard());
    }
    scrollTo(0, y);
  }
  function head() {
    return h("div", { class: "dir-head" }, h("div", {}, h("h1", {}, "Databases"), h("p", { class: "muted" }, "Databases for your machines and programs: set up the right kind in a few clicks, keep them healthy, and keep them patched. They all live on one protected database server that Yado One runs for you.")),
      st.preview ? chip("Preview: nothing here is real", "warn", "In the preview nothing real is created") : null,
      ready() ? chip(st.level === "ok" ? "All well" : st.level === "warn" ? "Needs a look" : "Needs attention", LV[st.level] || "info") : null,
      h("button", { class: "btn sm ghost", onclick: async () => { try { await api("/api/db/leave", {}); } catch { /* already closed */ } gateOpen = false; clearTimeout(timer); showGate("The Databases page is closed again."); } }, icon("lock", 15), "Close this page"));
  }

  // ---- no database server yet, or it is being made ------------------------------------------------------------------------------------------------------
  const form0 = { mem: 2048, cpus: 2, auto_update: true, window: "03:30", checks_hours: 6 };
  function serverPart() {
    const ph = st.phase;
    if (ph === "working") return [workingCard()];
    if (ph === "error") return [failedCard()];
    const pf = st.preflight || { checks: [], ok: false };
    const ico = { ok: ["check", "ok"], info: ["info", "info"], warn: ["alert", "warn"], block: ["x", "bad"] };
    const f = Object.assign({}, form0, st.suggest || {}, { cpus: 2 });
    const win = h("input", { class: "input", type: "time", value: f.window, "aria-label": "Update time" }), hrs = h("input", { class: "input", type: "number", min: 1, max: 24, value: f.checks_hours, "aria-label": "Hours between security checks" });
    const mem = h("select", { class: "input", "aria-label": "Memory" }, [1024, 2048, 3072, 4096, 8192].map((m) => h("option", { value: m, selected: m === +f.mem }, `${m / 1024} GB`))), auto = h("input", { type: "checkbox", checked: true, "aria-label": "Install security fixes by itself" });
    const make = () => act("Set up the database server: a small protected machine that holds every database. The first time it builds its system from Ubuntu's signed software.",
      (pw) => api("/api/db/server", { admin_password: pw, form: { mem: +mem.value, cpus: 2, auto_update: auto.checked, window: win.value || "03:30", checks_hours: +hrs.value || 6 } }), "Setting it up.");
    return [
      ph === "kept" ? h("div", { class: "card dir-kept" }, h("h2", {}, "The database server is switched off"), h("p", { class: "muted" }, `Its ${(st.kept && st.kept.databases) || 0} database(s) are kept, encrypted. Machines cannot reach them until you turn it back on.`),
        h("div", { class: "row" }, h("button", { class: "btn primary", onclick: () => act("Turn the database server back on.", (pw) => api("/api/db/server/on", { admin_password: pw }), "Starting it again.") }, icon("power", 16), "Turn it back on"),
          h("button", { class: "btn danger", onclick: wipe }, icon("trash", 16), "Delete everything for good"))) : null,
      ph === "off" || ph === "kept" ? h("div", { class: "card dir-step" },
        h("h2", {}, ph === "kept" ? "Or start again" : "Step 0: Set up the database server"),
        h("p", { class: "lead muted" }, "Before the wizard can make a database, Yado One needs one place to keep them all. It is a small, protected machine that is always on, even while Yado One is locked or restarting. Everything on it is encrypted, only the machines you choose can reach it, and it is checked for security fixes around the clock."),
        h("div", { class: "dir-what" }, h("div", {}, h("b", {}, "What you get"), h("ul", {}, h("li", {}, "PostgreSQL, MariaDB (MySQL) and Redis, from Ubuntu's signed software"), h("li", {}, "Encrypted connections, a long random password for every database"), h("li", {}, "Maintenance and schedules, security alerts and one-click patches"))),
          h("div", {}, h("b", {}, "What it uses"), h("ul", {}, h("li", {}, "About 2 GB of memory and 2 processor cores, all the time"), h("li", {}, "Up to 20 GB of disk (it only takes what the databases hold)"), h("li", {}, "The first time, 10 to 25 minutes to build its system, with the Internet")))),
        h("ul", { class: "dir-checks" }, pf.checks.map((c) => h("li", { class: ico[c.level][1] }, icon(ico[c.level][0], 18), h("div", {}, h("b", {}, c.title), c.detail ? h("div", { class: "muted" }, c.detail) : null, c.fix ? h("div", { class: "fix" }, c.fix) : null)))),
        h("details", { class: "dir-adv", open: !!open.opts, ontoggle: (e) => { open.opts = e.target.open; } }, h("summary", {}, "Settings (the defaults are fine)"),
          h("div", { class: "dir-grid" }, field("Memory", mem, { help: "How much memory the database server may use. 2 GB suits a handful of small databases; choose more for busy ones." }),
            field("Install security fixes at", win, { help: "Security fixes are installed by themselves at this time of night, after a restore point is saved. Urgent ones are installed sooner." }),
            field("Check for new flaws every (hours)", hrs, { help: "How often Yado One looks for newly published security problems in the database software, and for anything that does not look right." }),
            field("Install fixes by themselves", h("label", { class: "dir-check" }, auto, h("span", {}, "Yes, with an automatic undo if a fix does not pass the self-test")), { help: "Leave this on unless you want to press Apply patch yourself every time." }))),
        h("div", { class: "dir-nav" }, h("button", { class: "btn ghost", onclick: () => { sig = ""; load(); } }, icon("refresh", 16), "Check again"), h("span", { class: "spacer" }),
          h("button", { class: "btn primary", disabled: !pf.ok, onclick: make }, pf.ok ? "Set up the database server" : "Fix the red items first", icon("arrow", 17)))) : null];
  }
  async function wipe() {
    const inp = h("input", { class: "input", placeholder: "delete all databases", "aria-label": "Type: delete all databases" });
    if (!(await confirmDialog({ title: "Delete every database?", message: "This removes the database server, every database on it and all their saved copies. It cannot be undone. Type: delete all databases", confirm: "Delete everything", danger: true, extra: inp }))) return;
    await act("Delete the database server and every database on it.", (pw) => api("/api/db/server/off", { admin_password: pw, delete_data: true, confirm: inp.value }), "Deleted.");
  }
  function jobSteps(j) {
    return h("ol", { class: "dir-job" }, (j.steps || []).map((x) => h("li", { class: x.state }, h("span", { class: "ic" }, x.state === "done" ? icon("check", 16) : x.state === "doing" ? h("span", { class: "spin sm" }) : x.state === "failed" ? icon("x", 16) : ""), h("span", {}, x.title))));
  }
  function buildBar(b) {
    if (!b || b.state !== "running") return null;
    return h("div", { class: "dir-buildbar" }, h("div", { class: "row" }, h("span", { class: "spin sm" }), h("b", {}, "Building the database server's system: " + (b.step || "working")), b.started ? h("span", { class: "hint" }, `${mins(Date.now() / 1000 - b.started)} so far`) : null),
      b.message ? h("p", { class: "muted" }, b.message) : null, b.tail ? h("details", { class: "dir-log", open: !!open.blog, ontoggle: (e) => { open.blog = e.target.open; } }, h("summary", {}, "Show what the build is doing"), h("pre", {}, b.tail)) : null,
      h("p", { class: "hint" }, "This takes 10 to 25 minutes the first time. You can leave this page: it carries on, and you will find the progress here when you come back."));
  }
  function workingCard() {
    const j = st.job || {};
    return h("div", { class: "card" }, h("div", { class: "row" }, h("span", { class: "spin" }), h("h2", {}, j.kind === "update" ? "Updating the database server" : j.kind === "restore" ? "Going back to a restore point" : "Setting up the database server")),
      j.detail ? h("p", { class: "muted" }, j.detail) : null, jobSteps(j), buildBar(st.build), j.tail ? h("details", { class: "dir-log", open: !!open.jlog, ontoggle: (e) => { open.jlog = e.target.open; } }, h("summary", {}, "Show what it is doing"), h("pre", {}, j.tail)) : null);
  }
  function failedCard() {
    const j = st.job || {};
    return h("div", { class: "card dir-status bad" }, h("h2", {}, "Something stopped the set-up"), note("bad", j.error || (st.vm && st.vm.error) || "The database server did not come up."), jobSteps(j),
      h("div", { class: "row" }, h("button", { class: "btn primary", onclick: () => act("Try the set-up again.", (pw) => api("/api/db/server/retry", { admin_password: pw }), "Trying again.") }, icon("refresh", 16), "Try again"),
        h("button", { class: "btn", onclick: () => resetPage("Reset the Databases page to default and take away what was made so far.") }, icon("rewind", 16), "Reset to default")),
      h("p", { class: "hint" }, "Try again carries on where it stopped. Reset to default clears this message and what was half-made, shows the first page again and builds the system from scratch next time. A database that already exists is never touched. This often helps after Yado One was restarted while the server was being built."),
      j.tail ? h("details", { class: "dir-log", open: !!open.jlog, ontoggle: (e) => { open.jlog = e.target.open; } }, h("summary", {}, "Details for the technically minded"), h("pre", {}, j.tail)) : null);
  }

  // ---- the catalog: every kind of database Yado One knows ----------------------------------------------------------------------------------------------------
  function catalogCard(pick) {
    const groups = (cat && cat.engines) || [];
    const sel = pick ? wiz.engine : "";
    const app = pick && wiz.app && cat ? cat.apps.find((a) => a.id === wiz.app) : null;
    const works = (e) => !app || app.needs.includes(e.id) || (app.also || []).includes(e.id);
    const body = groups.map((g) => h("div", { class: "db-group" }, h("h4", {}, g.kind), h("div", { class: "db-engines" }, g.items.map((e) => {
      const ok = e.hosted && works(e);
      const b = h(pick && ok ? "button" : "div", { type: "button", class: `db-engine ${ok ? "" : "off"} ${sel === e.id ? "on" : ""}`, role: pick && ok ? "radio" : null, "aria-checked": pick && ok ? String(sel === e.id) : null,
        onclick: pick && ok ? () => { wiz.engine = e.id; keep(); drawWiz(); } : null },
      h("div", { class: "row" }, icon("db", 18), h("b", {}, e.name), e.hosted ? chip(works(e) ? "Yado One runs it for you" : `${app.name} cannot use it`, works(e) ? "ok" : "warn") : chip("You run it yourself", "")),
      h("p", { class: "muted" }, e.blurb), e.good_for && e.good_for.length ? h("ul", { class: "db-good" }, e.good_for.map((x) => h("li", {}, x))) : null,
      !e.hosted ? h("div", { class: "db-why" }, h("p", {}, h("b", {}, "Why not: "), e.why), h("p", {}, h("b", {}, "Instead: "), e.instead)) : null);
      return b;
    }))));
    if (pick) return h("div", {}, ...body);
    return h("details", { class: "card dir-lazy", open: !!open.cat, ontoggle: (e) => { open.cat = e.target.open; } }, h("summary", {}, h("h3", {}, "Every kind of database Yado One knows"), tip("The wizard knows these. Yado One runs the first group for you from Ubuntu's signed software. The others cannot be shipped by Yado One (their licence or their source stops it), so the page says why and what to do instead.", "Kinds of database")),
      h("div", { class: "stack", style: { gap: "14px" } }, ...body));
  }

  // ---- the wizard ----------------------------------------------------------------------------------------------------------------------------------------------
  function drawWiz() {
    clear(wizBox);
    if (!ready()) return;
    if (result) return void wizBox.append(h("div", { class: "card dir-flowcard" }, flow(kind || "later", "connect", 99)), connectCard(result.instructions, result.db, result.password, true));
    if (!step) return void wizBox.append(landing());
    const steps = { machine: stepMachine, software: stepSoftware, type: stepType, name: stepName, review: stepReview };
    wizBox.append(h("div", { class: "card dir-flowcard" }, h("div", { class: "row" }, h("h3", {}, kind === "vm" ? "Set up a database for a machine" : "Set up a database in advance"), h("span", { class: "spacer" }),
      h("button", { class: "btn sm ghost", onclick: () => { step = null; kind = ""; planned = null; drawWiz(); } }, "Cancel")), flow(kind, step)), h("div", { class: "card dir-step" }, steps[step]()));
  }
  function landing() {
    const n = (st.databases || []).length;
    const big = (title, text, ic, go) => h("button", { type: "button", class: "dir-opt db-start", onclick: go }, h("div", { class: "row" }, icon(ic, 22), h("b", {}, title)), h("span", {}, text));
    return h("div", { class: "card dir-step" }, h("h2", {}, n ? "Set up another database" : "Set up your first database"),
      h("p", { class: "lead muted" }, "This wizard knows the common kinds of database and which programs need which. Tell it what the database is for and it makes the database, a long random password, a firewall rule that lets only that machine in, and the exact settings to type on the machine."),
      h("div", { class: "dir-purpose" },
        big("For a machine", "Pick one of your machines. Yado One looks inside it for programs that need a database (WordPress, Nextcloud, Gitea and many more), suggests the right kind and writes the settings for that machine.", "cube", () => start("vm")),
        big("In advance, for later", "Make the database now and give it to a machine or program later. Nobody can connect to it until you do.", "clock", () => start("later"))),
      h("p", { class: "hint" }, "Not sure which kind you need? Look at “Every kind of database Yado One knows” at the bottom of this page, or pick the machine: the wizard works it out from what is installed on it."));
  }
  function start(k) { kind = k; detect = null; planned = null; nameErr = ""; wiz.engine = ""; wiz.app = ""; if (k === "later") wiz.vid = ""; step = k === "vm" ? "machine" : "type"; keep(); drawWiz(); scrollTo(0, 0); }
  const go = (to) => { step = to; if (to !== "review") planned = null; keep(); drawWiz(); scrollTo(0, 0); };
  const nav = (prev, next, label = "Next", disabled = false, onNext = null) => h("div", { class: "dir-nav" }, prev ? h("button", { class: "btn ghost", type: "button", onclick: () => go(prev) }, "Back") : null, h("span", { class: "spacer" }),
    next || onNext ? h("button", { class: "btn primary", type: "button", disabled, id: "db-next", onclick: onNext || (() => go(next)) }, label, icon("arrow", 17)) : null);

  function stepMachine() {
    const ms = st.machines || [];
    return [h("h2", {}, "Step 1: Which machine needs the database?"),
      h("p", { class: "lead muted" }, "Pick the machine that will use the database. Only this machine will be allowed to reach it."),
      ms.length ? h("div", { class: "dir-purpose", role: "radiogroup", "aria-label": "Machines" }, ms.map((m) => h("button", { type: "button", class: `dir-opt ${wiz.vid === m.vid ? "on" : ""}`, role: "radio", "aria-checked": String(wiz.vid === m.vid),
        onclick: () => { if (wiz.vid !== m.vid) { wiz.app = ""; wiz.engine = ""; detect = null; } wiz.vid = m.vid; keep(); drawWiz(); } },
      h("b", {}, m.name), h("span", {}, [m.os === "windows" ? "Windows" : m.os === "linux" ? "Linux" : "System not read yet", m.ip ? `address ${m.ip}` : "no address yet", m.zone ? `zone ${m.zone}` : ""].filter(Boolean).join(" · ")), m.private ? h("span", { class: "chip warn" }, "belongs to one person") : null)))
        : note("info", "There are no machines yet. Make one on the Machines page, or choose “In advance, for later” on the first page of this wizard."),
      nav(null, "software", "Next: what needs a database?", !wiz.vid, () => { go("software"); lookup(false); })];
  }
  async function lookup(scan) {
    if (!wiz.vid) return;
    detecting = true; drawWiz();
    try {
      if (scan) await api(`/api/db/machines/${wiz.vid}/scan`, {});
      detect = await api(`/api/db/machines/${wiz.vid}/apps`);
    } catch (e) { detect = { scanned: false, apps: [], why: e.message }; if (e.code === "db-locked") err(e); }
    detecting = false;
    if (step === "software") drawWiz();
  }
  function stepSoftware() {
    const m = (st.machines || []).find((x) => x.vid === wiz.vid) || { name: "the machine" };
    const d = detect, apps = (d && d.apps) || [];
    const pickApp = (a) => { wiz.app = a.app || ""; const hosted = (cat.engines.flatMap((g) => g.items).filter((e) => e.hosted).map((e) => e.id)); wiz.engine = (a.needs || []).find((x) => hosted.includes(x)) || ""; keep(); drawWiz(); };
    return [h("h2", {}, "Step 2: What on " + m.name + " needs a database?"),
      h("p", { class: "lead muted" }, "Yado One reads the list of installed software straight from the machine's disk. Nothing is started inside the machine and no password is needed. It then shows which programs need a database."),
      detecting ? h("div", { class: "row muted" }, h("span", { class: "spin" }), "Looking inside the machine…") : null,
      !detecting && d && !d.scanned ? note("info", d.why || "This machine has not been read yet.") : null,
      !detecting && d && d.scanned && !apps.length ? note("info", "Nothing that needs a database was found. That is normal for a machine that has not had its programs installed yet. Choose “Something else” and pick the kind of database yourself.") : null,
      !detecting && d && d.scanned ? h("p", { class: "hint" }, `Read ${fmtDate(d.at)}${d.os_name ? ` · ${d.os_name}` : ""}`) : null,
      apps.length ? h("div", { class: "dir-purpose", role: "radiogroup", "aria-label": "Programs that need a database" }, apps.map((a) => h("button", { type: "button", class: `dir-opt ${wiz.app === a.app && (a.app || wiz.engine) ? "on" : ""}`, role: "radio", "aria-checked": String(wiz.app === a.app),
        onclick: () => pickApp(a) }, h("b", {}, a.name), h("span", {}, [a.kind, a.version ? `version ${a.version}` : "", a.certain === false ? "a guess from the software found" : ""].filter(Boolean).join(" · ")),
      h("span", {}, "Works with: " + (a.needs || []).map((e) => (cat.engines.flatMap((g) => g.items).find((x) => x.id === e) || { name: e }).name).join(", "))))) : null,
      h("div", { class: "row" }, h("button", { class: "btn", disabled: detecting, onclick: () => lookup(true) }, icon("search", 16), d && d.scanned ? "Look inside the machine again" : "Look inside the machine"),
        h("button", { class: `btn ghost ${!wiz.app && wiz.engine === "" ? "" : ""}`, onclick: () => { wiz.app = ""; keep(); go("type"); } }, "Something else: I will choose")),
      nav("machine", "type", "Next: which kind of database?", !wiz.app && !wiz.engine, null)];
  }
  function stepType() {
    const app = wiz.app && cat ? cat.apps.find((a) => a.id === wiz.app) : null;
    const all = cat.engines.flatMap((g) => g.items), none = !!app && ![...app.needs, ...(app.also || [])].some((e) => (all.find((x) => x.id === e) || {}).hosted);
    return [h("h2", {}, (kind === "vm" ? "Step 3: " : "Step 1: ") + "Which kind of database?"),
      h("p", { class: "lead muted" }, app ? `${app.name} can use ${app.needs.map((e) => (cat.engines.flatMap((g) => g.items).find((x) => x.id === e) || { name: e }).name).join(" or ")}. The first one is the usual choice.` : "Choose the kind of database the program asks for. If it says “MySQL”, choose MariaDB. If you are not sure, PostgreSQL is a very good default for new software."),
      kind === "later" ? field("Is it for a particular program? (optional)", h("select", { class: "input", id: "db-app", "aria-label": "Program", onchange: (e) => { wiz.app = e.target.value; const a = cat.apps.find((x) => x.id === wiz.app); if (a && !a.needs.includes(wiz.engine) && !(a.also || []).includes(wiz.engine)) wiz.engine = ""; keep(); drawWiz(); } },
        h("option", { value: "" }, "No: just a database"), cat.apps.map((a) => h("option", { value: a.id, selected: a.id === wiz.app }, `${a.name} (${a.kind})`))), { help: "Choosing the program lets Yado One pick the right kind of database and write the exact steps for it later. You can leave it empty." }) : null,
      none ? note("warn", h("b", {}, `${app.name} needs ${app.needs.map((e) => (all.find((x) => x.id === e) || { name: e }).name).join(" or ")}. `), "Yado One cannot run that kind for you (the reason is shown below). Follow the advice under “Instead”, or choose “Something else” on the previous page if the program can also use another kind.") : null,
      catalogCard(true), nav(kind === "vm" ? "software" : null, "name", "Next: name it", !wiz.engine)];
  }
  const WEEK = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
  function scheduleForm(s, onChange) {
    const on = h("input", { type: "checkbox", checked: !!s.on, "aria-label": "Look after it automatically", onchange: () => { s.on = on.checked; onChange(true); } });
    const every = h("select", { class: "input", "aria-label": "How often", onchange: (e) => { s.every = e.target.value; s.day = s.every === "week" ? 6 : 1; onChange(true); } }, [["day", "Every day"], ["week", "Every week"], ["month", "Every month"]].map(([v, l]) => h("option", { value: v, selected: s.every === v }, l)));
    const day = s.every === "day" ? null : h("select", { class: "input", "aria-label": "On which day", onchange: (e) => { s.day = +e.target.value; onChange(); } }, s.every === "week" ? WEEK.map((d, i) => h("option", { value: i, selected: +s.day === i }, d)) : Array.from({ length: 28 }, (_, i) => h("option", { value: i + 1, selected: +s.day === i + 1 }, `Day ${i + 1}`)));
    const tm = h("input", { class: "input", type: "time", value: s.time || "03:30", "aria-label": "At what time", onchange: (e) => { s.time = e.target.value || "03:30"; onChange(); } });
    const lv = h("select", { class: "input", "aria-label": "How thorough", onchange: (e) => { s.level = e.target.value; onChange(true); } }, [["quick", "Quick: the app keeps running"], ["full", "Full: the app is paused for a while"]].map(([v, l]) => h("option", { value: v, selected: s.level === v }, l)));
    return h("div", { class: "db-sched" }, h("label", { class: "dir-check" }, on, h("span", {}, "Look after this database by itself", h("small", {}, "Yado One saves a copy and tidies it at the time you choose, no password needed."))),
      s.on ? h("div", { class: "dir-grid" }, field("How often", every), day ? field(s.every === "week" ? "Day" : "Day of the month", day) : null, field("At", tm, { help: "Choose a quiet time, such as the middle of the night. Maintenance is skipped if Yado One was off at that time and is more than six hours late." }),
        field("How thorough", lv, { help: "Quick: saves a copy and refreshes statistics while the program keeps working. Full: also rebuilds and checks. The database is closed to its program while it runs, and the machine is shown as being in maintenance. Use full at a quiet time." })) : null);
  }
  function stepName() {
    const app = wiz.app && cat ? cat.apps.find((a) => a.id === wiz.app) : null;
    const eng = cat.engines.flatMap((g) => g.items).find((e) => e.id === wiz.engine) || { name: "" };
    const nm = h("input", { class: "input", id: "db-name", value: wiz.name, placeholder: app ? `for example ${app.db}` : "for example shop", autocomplete: "off", spellcheck: "false", maxlength: 31, "aria-label": "Database name", oninput: (e) => { wiz.name = e.target.value.toLowerCase(); keep(); } });
    const lb = h("input", { class: "input", id: "db-label", value: wiz.label, placeholder: app ? `${app.name}${wiz.vid ? " on " + ((st.machines || []).find((m) => m.vid === wiz.vid) || {}).name : ""}` : "what it is for", maxlength: 60, autocomplete: "off", "aria-label": "Description", oninput: (e) => { wiz.label = e.target.value; keep(); } });
    const box = h("div");
    const paintSched = (redo) => { if (redo) { clear(box).append(scheduleForm(wiz.sched, paintSched)); } keep(); };
    box.append(scheduleForm(wiz.sched, paintSched));
    return [h("h2", {}, (kind === "vm" ? "Step 4: " : "Step 2: ") + "Name it, and look after it"),
      h("p", { class: "lead muted" }, `A new ${eng.name} database${app ? ` for ${app.name}` : ""}. Leave the name empty and Yado One chooses a good one.`),
      h("div", { class: "dir-two" }, field("Database name", nm, { help: "The name the program asks for (“database name”). Small letters, digits and _, starting with a letter. The database user gets the same name. Leave it empty to let Yado One choose.", hint: nameErr || "Leave empty for a suggested name." }),
        field("What it is for (optional)", lb, { help: "A note for you, shown in the list of databases. For example: the shop's web site." })),
      h("h3", {}, "Keep it healthy"), box,
      nav("type", "review", "Next: review", false, async () => { await makePlan(); })];
  }
  async function makePlan() {
    try {
      planned = await api("/api/db/plan", { form: { engine: wiz.engine, app: wiz.app, name: wiz.name, label: wiz.label, mode: kind === "vm" ? "vm" : "later", vid: wiz.vid } });
      nameErr = ""; go("review");
    } catch (e) { if (e.code === "db-locked") return err(e); nameErr = e.message; toast(e.message, "error"); drawWiz(); const n = el.querySelector("#db-name"); if (n) n.focus(); }
  }
  function stepReview() {
    const p = planned; if (!p) { return [h("p", {}, "Checking…")]; }
    const create = () => act("Make the database “" + p.name + "”" + (p.vid ? ` and let ${p.vm_name} reach it` : "") + ".", async (pw) => {
      const r = await api("/api/db/databases", { admin_password: pw, form: { engine: p.engine, app: p.app, name: p.name, label: wiz.label, mode: p.mode, vid: p.vid, schedule: wiz.sched.on ? wiz.sched : null } });
      result = r; kind = p.vid ? "vm" : "later"; step = null; planned = null; wiz.name = ""; wiz.label = ""; wiz.app = ""; wiz.engine = ""; keep(); drawWiz(); scrollTo(0, 0);
    });
    return [h("h2", {}, (kind === "vm" ? "Step 5: " : "Step 3: ") + "Review, then create"),
      h("p", { class: "lead muted" }, "This is exactly what Yado One will do. Nothing has been changed yet."),
      h("table", { class: "dir-review" }, h("tbody", {}, [["Kind", p.engine_name], ["Name and user", p.name], ["Description", p.label], p.vid ? ["For machine", `${p.vm_name} (${p.vm_ip})`] : ["For machine", "Nobody yet: you give it to one later"], p.app_name ? ["For program", p.app_name] : null, ["Port", String(p.port)],
        ["Looked after", wiz.sched.on ? `${wiz.sched.every === "day" ? "Every day" : wiz.sched.every === "week" ? "Every " + WEEK[wiz.sched.day] : "Day " + wiz.sched.day + " of every month"} at ${wiz.sched.time} (${wiz.sched.level})` : "Only when you press Perform maintenance"]].filter(Boolean).map(([k, v]) => h("tr", {}, h("th", {}, k), h("td", {}, v)))),
      ),
      h("ol", { class: "dir-steps-pre" }, p.steps.map((s) => h("li", {}, s))), ...(p.warnings || []).map((w) => note("warn", w)),
      st.demo || st.preview ? note("info", "This is the preview, so Create stops with a message. In the real thing it makes the database and shows its password once.") : null,
      h("div", { class: "dir-nav" }, h("button", { class: "btn ghost", onclick: () => go("name") }, "Back"), h("span", { class: "spacer" }), h("button", { class: "btn primary", onclick: create }, icon("db", 17), "Create the database"))];
  }

  // ---- what to do on the machine's side ------------------------------------------------------------------------------------------------------------------------
  function connectCard(ins, db, password, fresh) {
    const c = ins.connection || {};
    const gone = () => { result = null; step = null; kind = ""; drawWiz(); sig = ""; load(); scrollTo(0, 0); };
    const wait = db && db.vid;
    return h("div", { class: "stack", style: { gap: "16px" } },
      h("div", { class: "card dir-done" }, h("div", { class: "dir-bigok" }, icon("check", 34)), h("div", {}, h("h2", {}, fresh ? `“${db.name}” is ready` : `Settings for “${db.name}”`), h("p", { class: "muted" }, wait ? `Only ${db.vm_name} can reach it, over an encrypted connection.` : "Nobody can reach it yet. Give it to a machine when you are ready: press “Give to a machine” in its row."))),
      password ? note("warn", h("b", {}, "Copy the password now. "), "Yado One does not keep it anywhere and cannot show it again. If you lose it, “New password” makes another one in a moment.") : null,
      h("div", { class: "card" }, h("div", { class: "row" }, h("h3", {}, "The settings to type"), tip("These are the values a program asks for when it is told where its database is. Copy each line, or the whole block.", "The settings")), code((ins.values || []).join("\n"), "the settings"),
        c.url ? h("div", {}, h("div", { class: "hint" }, "Or, for programs that take one address:"), code(c.url, "the connection address")) : null),
      (ins.steps || []).length ? h("div", { class: "card" }, h("h3", {}, db.app_name ? `In ${db.app_name}` : "In the program"), h("ol", { class: "dir-steps" }, ins.steps.map((s) => h("li", {}, s)))) : null,
      h("div", { class: "card" }, h("div", { class: "row" }, h("h3", {}, "Check that it works"), tip("Run this on the machine. It connects to the database and prints its version. If it does, the machine, the firewall rule, the password and the encryption are all right.", "The check")),
        ...(ins.check || []).map((l, i, a) => (i === a.length - 1 ? code(l, "the test") : h("p", { class: "muted" }, l))),
        h("div", { class: "row" }, h("a", { class: "btn", href: "/api/db/certificate.crt", download: "vmos-database.crt" }, icon("download", 16), "Download the server's certificate"), h("span", { class: "hint" }, "Only needed if the program should verify the server.")),
        h("ul", { class: "db-cert" }, (ins.certificate || []).map((l) => h("li", {}, l)))),
      ins.maintenance_mode ? h("div", { class: "card" }, h("div", { class: "row" }, h("h3", {}, `${ins.maintenance_mode.app}: maintenance mode`), tip("A full maintenance closes the database to its program for a while. To keep visitors from seeing errors, put the program into its maintenance mode first and take it out afterwards.", "Maintenance mode")),
        ins.maintenance_mode.on ? [h("p", { class: "muted" }, "Before a full maintenance:"), code(ins.maintenance_mode.on, "the command"), h("p", { class: "muted" }, "Afterwards:"), code(ins.maintenance_mode.off, "the command")] : null, h("p", { class: "muted" }, ins.maintenance_mode.note)) : null,
      fresh ? h("div", { class: "row" }, h("button", { class: "btn primary", onclick: gone }, "Done: back to the list")) : null);
  }

  // ---- the dashboard -----------------------------------------------------------------------------------------------------------------------------------------
  function dashboard() {
    return [statusCard(), maintCard(), databasesCard(), alertsCard(), serverCard(), catalogCard(false)].filter(Boolean);
  }
  function statusCard() {
    const ph = st.phase, c = st.conf || {}, vm = st.vm || {}, eng = st.engines || [], d = st.disk || {};
    const label = { ready: "The database server is running", starting: "The database server is starting…", down: "The database server is not running" }[ph] || "";
    const kindc = ph === "ready" ? (st.level === "ok" ? "ok" : st.level === "warn" ? "warn" : "bad") : ph === "starting" ? "info" : "bad";
    return h("div", { class: `card dir-status ${kindc}` }, h("div", { class: "row" }, h("span", { class: `dot ${kindc === "ok" ? "ok" : kindc === "warn" ? "warn" : kindc === "info" ? "lit" : "bad"}` }), h("h2", {}, label), h("span", { class: "spacer" }),
      st.demo ? chip("Example data", "warn", "These databases are only examples shown in the preview") : null),
    vm.error ? h("p", { class: "muted" }, vm.error) : null,
    h("div", { class: "dir-facts" }, [["Address", c.ip || vm.ip || "–"], ["Databases", (st.databases || []).length], ["Running for", vm.uptime ? mins(vm.uptime) : "–"],
      ["Disk free", d.total ? `${fmtBytes(d.free)} of ${fmtBytes(d.total)}` : "–"], ["Security", st.security && st.security.updates && st.security.updates.checked ? `checked ${ago(st.security.updates.checked)}` : "waiting for the first check"]].map(([k, v]) => h("div", {}, h("small", {}, k), h("b", {}, String(v))))),
    h("div", { class: "db-engs" }, eng.map((e) => h("span", { class: `chip ${e.running ? "ok" : e.installed ? "warn" : ""}`, title: e.installed ? (e.running ? "Running" : "Not running (it starts when the first database of this kind is made)") : "Not in this version of the server's system" }, `${e.name}${e.version ? " " + e.version : ""}`))));
  }
  function maintCard() {
    const m = st.maintenance;
    if (!m || m.state !== "running") return null;
    return h("div", { class: "card dir-status warn" }, h("div", { class: "row" }, h("span", { class: "spin" }), h("h3", {}, `Looking after “${m.name}”`), chip(m.level === "full" ? "Full: its program is paused" : "Quick: its program keeps running", "warn")),
      h("p", { class: "muted" }, m.detail || "Working…"), h("p", { class: "hint" }, `Started ${ago(m.started)}. ` + (m.level === "full" ? "The database is closed to its program until this finishes, and the machine shows “Database in maintenance”. Yado One opens it again by itself, whatever happens." : "Nothing is closed.")));
  }

  // ---- the list of databases --------------------------------------------------------------------------------------------------------------------------
  function databasesCard() {
    const list = st.databases || [];
    const busyNow = !!(st.maintenance && st.maintenance.state === "running");
    return h("div", { class: "card" }, h("div", { class: "row" }, h("h3", {}, "Your databases"), tip("Every database, the machine and program it belongs to, how big it is, and when it was last looked after. Perform maintenance looks after one now. Schedule does it by itself.", "Your databases"), h("span", { class: "spacer" }),
      step || result ? null : h("button", { class: "btn sm", onclick: () => { start("vm"); window.scrollTo(0, 0); } }, icon("db", 15), "New database")),
    list.length ? h("div", { class: "db-list" }, list.map((d) => dbRow(d, busyNow))) : h("div", { class: "dir-empty" }, h("span", {}, "No databases yet. Use the wizard above to make the first one.")));
  }
  function dbRow(d, busyNow) {
    const m = d.maint, last = d.last;
    const state = m && m.state === "stuck" ? chip("Still closed: needs you", "bad") : m && m.state === "running" ? chip(m.level === "full" ? "In maintenance" : "Being looked after", "warn") : d.vm_gone ? chip("Its machine is gone", "bad") : !d.vid ? chip("Waiting for a machine", "info") : chip("In use", "ok");
    const who = d.vid ? h("span", {}, icon("cube", 14), d.vm_gone ? "a machine that no longer exists" : d.vm_name || "machine", d.app_name ? ` · ${d.app_name}` : "") : h("span", { class: "muted" }, "Not given to a machine yet");
    return h("div", { class: "db-row" },
      h("div", { class: "db-top" }, h("div", { class: "db-title" }, icon("db", 20), h("div", {}, h("b", {}, d.label), h("small", {}, `${d.engine_name} · ${d.name}`))), state),
      h("div", { class: "dir-facts" }, [["Used by", who], ["Size", d.bytes ? fmtBytes(d.bytes) : "–"], ["Open connections", d.connections], ["Last maintenance", last ? h("span", {}, chip(last.ok ? "Done" : "Problem", last.ok ? "ok" : "bad"), ` ${ago(last.at)} (${last.level}, ${mins(last.seconds)})`) : "Never"],
        ["Looks after itself", d.schedule.on ? `${d.schedule_text}${d.next ? ` · next ${fmtDate(d.next)}` : ""}` : "No"], ["Saved copies", d.dumps && d.dumps.length ? `${d.dumps.length}, newest ${ago(Math.max(...d.dumps.map((x) => x.at)))}` : "None yet"]].map(([k, v]) => h("div", {}, h("small", {}, k), h("b", {}, v)))),
      last && !last.ok && last.error ? note("warn", last.error) : null,
      m && m.state === "stuck" ? note("bad", "This database is still closed to its program after maintenance. Yado One keeps trying to open it. If it stays closed, press Perform maintenance and choose Full: opening the database is the last thing a full maintenance does.") : null,
      h("div", { class: "row db-btns" },
        h("button", { class: "btn primary", disabled: busyNow, title: busyNow ? "Another database is being looked after right now" : "", onclick: () => maintDialog(d) }, icon("shield", 15), "Perform maintenance"),
        h("button", { class: "btn", onclick: () => schedDialog(d) }, icon("clock", 15), d.schedule.on ? "Change the schedule" : "Schedule it"),
        h("button", { class: "btn", onclick: () => settingsDialog(d) }, icon("key", 15), "Settings for the machine"),
        d.vid ? h("button", { class: "btn ghost", onclick: () => detach(d) }, "Take back from the machine") : h("button", { class: "btn ghost", onclick: () => giveDialog(d) }, "Give to a machine"),
        d.vid ? h("button", { class: "btn ghost", onclick: () => giveDialog(d) }, "Give to another machine") : null,
        h("button", { class: "btn ghost", onclick: () => newPassword(d) }, "New password"),
        h("button", { class: "btn ghost danger", onclick: () => del(d) }, icon("trash", 15), "Delete")));
  }

  function maintDialog(d) {
    let level = "quick";
    const info = h("div"), cards = h("div", { class: "dir-purpose" });
    const paint = () => {
      clear(cards).append(...[["quick", "Quick", "The program keeps running."], ["full", "Full", "The program is paused while it runs."]].map(([k, t, s]) => h("button", { type: "button", class: `dir-opt ${level === k ? "on" : ""}`, role: "radio", "aria-checked": String(level === k), onclick: () => { level = k; paint(); } }, h("b", {}, t), h("span", {}, s), h("span", {}, (cat.levels[k] || {}).about || ""))));
      const tasks = d.tasks.filter((t) => level === "full" || t.level === "quick"), total = tasks.reduce((a, t) => a + (t.minutes || 0), 0);
      clear(info).append(h("p", { class: "muted" }, `What it will do (about ${total} minutes, depending on the size):`), h("ul", { class: "db-tasks" }, tasks.map((t) => h("li", {}, h("b", {}, t.name), h("div", { class: "muted" }, t.what)))),
        level === "full" ? note("warn", h("b", {}, "The database is closed to its program while this runs. "), d.vid ? `The machine ${d.vm_name || ""} is shown as being in maintenance. ` : "", "Yado One opens it again by itself when it is done, and also if anything goes wrong.") : null,
        level === "full" && d.maintenance_mode ? h("div", {}, h("p", { class: "muted" }, `Put ${d.maintenance_mode.app} into its maintenance mode first so that visitors see a notice instead of errors:`), d.maintenance_mode.on ? code(d.maintenance_mode.on, "the command") : null, h("p", { class: "muted" }, d.maintenance_mode.on ? "and afterwards:" : ""), d.maintenance_mode.off ? code(d.maintenance_mode.off, "the command") : null, h("p", { class: "hint" }, d.maintenance_mode.note)) : null);
    };
    paint();
    const m = modal({ title: `Perform maintenance on “${d.label}”`, wide: true, body: [h("p", { class: "muted" }, "Maintenance keeps a database fast and safe: a saved copy, fresh statistics and, in the full version, a rebuild and a check for damage. Choose how thorough it should be."), cards, info],
      actions: [{ label: "Cancel", kind: "ghost", close: true }, { label: "Start maintenance", kind: "primary", icon: "shield", close: false, onclick: async () => { const r = await act(`Start ${level} maintenance of the database “${d.name}”.`, (pw) => api(`/api/db/databases/${d.id}/maintain`, { admin_password: pw, level }), "Maintenance started."); if (r) m.close(); return false; } }] });
  }
  function schedDialog(d) {
    const s = Object.assign({ on: true, every: "week", day: 6, time: "03:30", level: "quick" }, d.schedule, { on: true });
    const box = h("div");
    const paint = () => { clear(box).append(scheduleForm(s, (redo) => { if (redo) paint(); })); };
    paint();
    const m = modal({ title: `Schedule maintenance for “${d.label}”`, wide: true, body: [h("p", { class: "muted" }, "Yado One looks after the database by itself at the time you choose. For a full maintenance it closes the database to its program for a while and opens it again afterwards. Nothing about the firewall changes, and no password is needed when the time comes."), box,
      d.schedule.on ? h("p", { class: "hint" }, `Now: ${d.schedule_text}.`) : null],
    actions: [{ label: "Cancel", kind: "ghost", close: true },
      d.schedule.on ? { label: "Switch it off", kind: "ghost", close: false, onclick: async () => { const r = await act("Stop looking after this database by itself.", (pw) => api(`/api/db/databases/${d.id}/schedule`, { admin_password: pw, schedule: { on: false } }), "Schedule switched off."); if (r) m.close(); return false; } } : null,
      { label: "Save the schedule", kind: "primary", close: false, onclick: async () => { const r = await act(`Look after the database “${d.name}” by itself.`, (pw) => api(`/api/db/databases/${d.id}/schedule`, { admin_password: pw, schedule: s }), "Schedule saved."); if (r) m.close(); return false; } }].filter(Boolean) });
  }
  async function settingsDialog(d) {
    const body = h("div", {}, h("div", { class: "row muted" }, h("span", { class: "spin" }), "Loading…"));
    const m = modal({ title: `Settings for the machine: “${d.label}”`, wide: true, body: [body], actions: [{ label: "Close", kind: "ghost", close: true }] });
    try {
      const ins = await api(`/api/db/databases/${d.id}/instructions`);
      clear(body).append(note("info", "The password is not shown here: Yado One does not keep it. Press “New password” if you need to type it again; the old one stops working at once."), connectCard(ins, d, "", false));
    } catch (e) { m.close(); err(e); }
  }
  async function giveDialog(d) {
    const ms = (st.machines || []).filter((x) => x.vid !== d.vid);
    if (!ms.length) return toast("There is no other machine to give it to.", "info");
    let vid = ms[0].vid, app = d.app || "";
    const sel = h("select", { class: "input", "aria-label": "Machine", onchange: (e) => { vid = e.target.value; } }, ms.map((x) => h("option", { value: x.vid }, `${x.name}${x.ip ? ` (${x.ip})` : ""}`)));
    const apps = cat.apps.filter((a) => a.needs.includes(d.engine) || (a.also || []).includes(d.engine));
    const ap = h("select", { class: "input", "aria-label": "Program", onchange: (e) => { app = e.target.value; } }, h("option", { value: "" }, "Not sure / something else"), apps.map((a) => h("option", { value: a.id, selected: a.id === app }, a.name)));
    const m = modal({ title: `Give “${d.label}” to a machine`, body: [h("p", { class: "muted" }, "Only this machine will be able to reach the database. Yado One adds the rule on Firewall and writes the settings for the machine."), field("Machine", sel), field("Program (optional)", ap, { help: "The program on the machine that will use this database. It lets Yado One write the exact steps for that program." })],
      actions: [{ label: "Cancel", kind: "ghost", close: true }, { label: "Give it", kind: "primary", close: false, onclick: async () => { const r = await act(`Let the machine reach the database “${d.name}”.`, (pw) => api(`/api/db/databases/${d.id}/attach`, { admin_password: pw, vid, app }), "Done."); if (r) { m.close(); settingsDialog((st.databases || []).find((x) => x.id === d.id) || d); } return false; } }] });
  }
  async function detach(d) {
    if (!(await confirmDialog({ title: `Take “${d.label}” back from ${d.vm_name || "the machine"}?`, message: "The machine can no longer reach the database and its firewall rule is removed. The database and everything in it stay. You can give it to a machine again later.", confirm: "Take it back" }))) return;
    act("Take the database back from its machine.", (pw) => api(`/api/db/databases/${d.id}/detach`, { admin_password: pw }), "Taken back.");
  }
  async function newPassword(d) {
    if (!(await confirmDialog({ title: `Make a new password for “${d.label}”?`, message: "The old password stops working at once, so the program on the machine must be given the new one." + (d.vid ? " The page shows it once." : ""), confirm: "Make a new password" }))) return;
    const r = await act("Make a new password for the database.", (pw) => api(`/api/db/databases/${d.id}/password`, { admin_password: pw }));
    if (r && r !== true) { const ins = r.instructions || (await api(`/api/db/databases/${d.id}/instructions`)); const m = modal({ title: "The new password", wide: true, body: [connectCard(ins, d, r.password || "", false)], actions: [{ label: "I copied it", kind: "primary", close: true }] }); return m; }
  }
  async function del(d) {
    const inp = h("input", { class: "input", placeholder: d.name, "aria-label": `Type ${d.name}`, autocomplete: "off" });
    if (!(await confirmDialog({ title: `Delete “${d.label}” for good?`, message: `This deletes the database ${d.name} with everything in it, and its saved copies. It cannot be undone. Type its name (${d.name}) to confirm.`, confirm: "Delete it for good", danger: true, extra: inp }))) return;
    act(`Delete the database “${d.name}” for good.`, (pw) => api(`/api/db/databases/${d.id}/delete`, { admin_password: pw, confirm: inp.value }), "Deleted.");
  }

  // ---- security --------------------------------------------------------------------------------------------------------------------------------------
  function alertsCard() {
    const sec = st.security || { alerts: [] }, al = sec.alerts || [], im = st.image || {}, b = st.build || {}, up = sec.updates || {};
    const waiting = !!im.newer || al.some((a) => !a.ack && /^(upd|cve)/.test(a.id)) || (up.security_count || 0) > 0;
    const exposed = al.some((a) => /^cve:/.test(a.id));
    const rows = al.map((a) => h("li", { class: `dir-alert ${LV[a.level] || "info"} ${a.ack ? "ack" : ""}` }, icon(a.level === "info" ? "info" : "alert", 18), h("div", {}, h("b", {}, a.title, a.cve ? chip(a.cve, "bad") : null), a.detail ? h("div", { class: "muted" }, a.detail) : null, a.fix ? h("div", { class: "fix" }, a.fix) : null),
      a.ack ? h("span", { class: "hint" }, "read") : h("button", { class: "btn sm ghost", onclick: async () => { try { await api("/api/db/ack", { id: a.id }); sig = ""; await load(); } catch (e) { err(e); } } }, "Mark as read")));
    const patch = () => act("Apply the waiting security fixes to the database server. A restore point is saved first, and Yado One goes back by itself if the fix does not pass its self-test.", (pw) => api("/api/db/server/patch", { admin_password: pw }), "Patching has started.");
    return h("div", { class: "card" }, h("div", { class: "row" }, h("h3", {}, "Security and patches"), tip("Yado One reads the security lists for PostgreSQL, MariaDB and Redis several times a day and checks that nothing about the server looks wrong: the firewall, the machines, the saved copies. A fix is a newer system for the database server. Apply patch builds it, saves a restore point, switches over and tests it. If the test fails it goes back by itself.", "Security and patches"), h("span", { class: "spacer" }),
      h("button", { class: "btn sm ghost", onclick: async () => { try { await api("/api/db/server/check", {}); toast("Looking for new flaws now.", "ok"); } catch (e) { err(e); } } }, icon("refresh", 15), "Check now"),
      h("button", { class: `btn sm ${waiting ? "primary" : ""}`, disabled: (b.state === "running") || !!im.patching, onclick: patch }, icon("shield", 15), im.patching ? "Patching…" : b.state === "running" ? "Building the fix…" : "Apply patch")),
    b.state === "running" ? buildBar(b) : null,
    im.newer ? note("info", h("b", {}, "A newer system for the database server is ready. "), `It was built ${im.newer_built ? im.newer_built.slice(0, 10) : "recently"}. It is installed by itself at ${st.conf.window}${st.conf.auto_update ? "" : " if you switch automatic fixes on"}, or press Apply patch to do it now.`) : null,
    al.length ? h("ul", { class: "dir-alerts" }, rows) : h("p", { class: "muted" }, "Nothing needs your attention. Last check for known flaws: " + (up.checked ? fmtDate(up.checked) : "waiting for the first check") + `. Installed: ${(st.engines || []).filter((e) => e.installed).map((e) => `${e.name.split(" (")[0]} ${e.version || ""}`.trim()).join(", ") || "–"}.`),
    exposed ? note("warn", h("b", {}, "A known flaw has no fix from Ubuntu yet. "), "Until it exists, only the machines you chose can reach the database server, over encrypted connections. Yado One applies the fix as soon as it is published.") : null);
  }

  // ---- the server itself -----------------------------------------------------------------------------------------------------------------------------------
  function serverCard() {
    const c = st.conf || {}, t = st.selftest, snaps = st.snapshots || [];
    const runTest = async () => { try { const r = await api("/api/db/server/selftest", {}); st.selftest = r; toast(r.ok ? "Everything passed." : "Some checks need a look.", r.ok ? "ok" : "error"); sig = ""; draw(); } catch (e) { err(e); } };
    return h("details", { class: "card dir-lazy", open: !!open.srv, ontoggle: (e) => { open.srv = e.target.open; } }, h("summary", {}, h("h3", {}, "The database server"), tip("The small protected machine that holds every database: its settings, restore points, self-test and repair.", "The database server"), t ? chip(t.ok ? "Self-test passed" : "Self-test needs a look", t.ok ? "ok" : "warn") : null),
      h("div", { class: "stack", style: { gap: "16px" } },
        h("div", { class: "dir-facts" }, [["Memory", `${(c.mem || 0) / 1024} GB`], ["Processors", c.cpus], ["Security fixes", c.auto_update ? `by themselves at ${c.window}` : "when you press Apply patch"], ["Checks every", `${c.checks_hours} h`], ["System built", (st.image && st.image.built || "").slice(0, 10) || "–"]].map(([k, v]) => h("div", {}, h("small", {}, k), h("b", {}, String(v))))),
        h("div", { class: "row" }, h("button", { class: "btn", onclick: optionsDialog }, icon("sliders", 15), "Settings"), h("button", { class: "btn", onclick: runTest }, icon("shield", 15), "Run the self-test"),
          h("button", { class: "btn", onclick: () => act("Make every machine's address and firewall rule agree with the databases again.", (pw) => api("/api/db/server/repair", { admin_password: pw }), "Repaired.") }, icon("refresh", 15), "Repair the links"),
          h("button", { class: "btn", onclick: () => act("Build the newest system for the database server now.", (pw) => api("/api/db/server/build", { admin_password: pw }), "Building it.") }, icon("download", 15), "Build the newest system"),
          h("button", { class: "btn", onclick: () => resetPage() }, icon("rewind", 15), "Reset this page to default")),
        h("p", { class: "hint" }, "Reset this page to default clears stuck messages and warnings and forgets half-finished choices in the wizard, then checks everything again. Your databases, their data, passwords and restore points are not touched."),
        t ? h("ul", { class: "dir-checks" }, t.checks.map((x) => h("li", { class: x.ok ? "ok" : x.level === "critical" ? "bad" : "warn" }, icon(x.ok ? "check" : "x", 16), h("div", {}, h("b", {}, x.title), !x.ok && x.detail ? h("div", { class: "muted" }, x.detail) : null, !x.ok && x.fix ? h("div", { class: "fix" }, x.fix) : null)))) : null,
        h("div", {}, h("div", { class: "row" }, h("h4", {}, "Restore points"), tip("A restore point is a saved picture of the whole database server, taken before every update and once a day. Going back to one undoes everything after it, including databases made since.", "Restore points"), h("span", { class: "spacer" }),
          h("button", { class: "btn sm", onclick: () => act("Save a restore point of the database server now.", (pw) => api("/api/db/server/snapshots", { admin_password: pw }), "Saved.") }, "Make one now")),
        snaps.length ? h("table", { class: "dir-table" }, h("tbody", {}, snaps.slice(0, 8).map((s) => h("tr", {}, h("td", {}, fmtDate(s.at)), h("td", {}, s.kind), h("td", {}, h("button", { class: "btn sm ghost", onclick: async () => { if (await confirmDialog({ title: "Go back to this restore point?", message: `Everything on the database server after ${fmtDate(s.at)} is undone, including databases made since. The server is stopped for a few minutes.`, confirm: "Go back", danger: true })) act("Go back to a restore point of the database server.", (pw) => api("/api/db/server/snapshots/restore", { admin_password: pw, id: s.id }), "Going back."); } }, "Go back to it")))))) : h("p", { class: "muted" }, "None yet. One is saved every day and before every update.")),
        h("div", { class: "row" }, h("button", { class: "btn", onclick: () => confirmDialog({ title: "Switch the database server off?", message: "Every machine loses its databases until you switch it back on. Nothing is deleted.", confirm: "Switch it off" }).then((y) => y && act("Switch the database server off (nothing is deleted).", (pw) => api("/api/db/server/off", { admin_password: pw, delete_data: false }), "Switched off.")) }, icon("power", 15), "Switch it off"),
          h("button", { class: "btn danger", onclick: wipe }, icon("trash", 15), "Delete everything for good"))));
  }
  function optionsDialog() {
    const c = st.conf, win = h("input", { class: "input", type: "time", value: c.window, "aria-label": "Update time" }), hrs = h("input", { class: "input", type: "number", min: 1, max: 24, value: c.checks_hours, "aria-label": "Hours between checks" }), auto = h("input", { type: "checkbox", checked: !!c.auto_update });
    const m = modal({ title: "Settings of the database server", body: [field("Install security fixes at", win, { help: "Fixes are installed by themselves at this time. Urgent ones are installed sooner." }), field("Check for new flaws every (hours)", hrs, { help: "How often Yado One looks for newly published security problems." }),
      field("Install fixes by themselves", h("label", { class: "dir-check" }, auto, h("span", {}, "Yes, with an automatic undo if a fix does not pass the self-test")))],
    actions: [{ label: "Cancel", kind: "ghost", close: true }, { label: "Save", kind: "primary", close: false, onclick: async () => { const r = await act("Change the settings of the database server.", (pw) => api("/api/db/server/options", { admin_password: pw, auto_update: auto.checked, window: win.value || "03:30", checks_hours: +hrs.value || 6 }), "Saved."); if (r) m.close(); return false; } }] });
  }

  boot();
  return { el, update() { /* the page polls on its own */ }, destroy() { dead = true; clearTimeout(timer); } };
}
