// Directory: your own Active Directory (Samba), made and kept by Yado One. A person is walked from "Check" to "Your Active Directory service is ready" with the exact steps for joining
// Windows, Linux and Mac computers (and an animated tour of all of it); afterwards this page is the dashboard: health, security alerts, people, computers, updates and restore points.
// Every field has a "?" bubble (mouse over it, tab to it, or tap it) that says in plain words what the field is and what a good answer looks like.
import { h, icon, clear, toast, copyText, modal, confirmDialog, askAdmin } from "../dom.js";
import { api, mode } from "../api.js";
import { setHowto } from "../guide.js";

const FLOW = [["check", "Check", "Is this server ready?"], ["name", "Name", "Name your domain"], ["network", "Network", "Who may use it"], ["security", "Security", "Review the safety settings"],
  ["password", "Password", "Choose the Administrator password"], ["create", "Create", "Review and create"], ["join", "Join computers", "Connect your PCs and servers"]];
const STORE = "vmos.dir.form", TOUR_KEY = "vmos.dir.tour";
const fmtDate = (ts) => (ts ? new Date(ts * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "–");
const wmi = (s) => (s && /^\d{14}/.test(s) ? new Date(Date.UTC(+s.slice(0, 4), +s.slice(4, 6) - 1, +s.slice(6, 8), +s.slice(8, 10), +s.slice(10, 12))).getTime() / 1000 : 0);
const mins = (s) => { s = Math.max(0, Math.round(s)); return s >= 3600 ? `${Math.floor(s / 3600)} h ${Math.round((s % 3600) / 60)} min` : s >= 60 ? `${Math.floor(s / 60)} min ${s % 60 ? s % 60 + " s" : ""}`.trim() : `${s} s`; };

// ---- help bubbles --------------------------------------------------------------------------------------------------------------------------------
let tipN = 0, tipsBound = false;
function closeTips(except) { document.querySelectorAll(".dir-tipwrap.open").forEach((w) => { if (w !== except) { w.classList.remove("open"); w.firstChild.setAttribute("aria-expanded", "false"); } }); }
/** A small "?" that explains something. Hover it, focus it with the keyboard, or tap it; Escape or a click elsewhere closes it. */
export function tip(text, title) {
  const id = `dtip${++tipN}`;
  const wrap = h("span", { class: "dir-tipwrap" });
  const place = () => { const b = wrap.querySelector(".dir-bubble"); wrap.classList.remove("flip", "up"); const r = b.getBoundingClientRect(); if (r.right > innerWidth - 10) wrap.classList.add("flip"); if (r.bottom > innerHeight - 10 && r.height < innerHeight / 2) wrap.classList.add("up"); };
  const btn = h("button", { type: "button", class: "dir-tip", "aria-label": title ? `What is “${title}”?` : "What is this?", "aria-expanded": "false", "aria-describedby": id,
    onclick: (e) => { e.preventDefault(); e.stopPropagation(); wrap.classList.remove("off"); const open = !wrap.classList.contains("open"); closeTips(wrap); wrap.classList.toggle("open", open); btn.setAttribute("aria-expanded", String(open)); if (open) place(); },
    onmouseenter: place, onfocus: place, onblur: () => wrap.classList.remove("off") }, "?");
  wrap.addEventListener("mouseleave", () => wrap.classList.remove("off"));
  wrap.append(btn, h("span", { class: "dir-bubble", role: "tooltip", id }, title ? h("b", {}, title) : null, text));
  if (!tipsBound) {
    tipsBound = true;
    document.addEventListener("click", () => closeTips(null));
    document.addEventListener("keydown", (e) => {
      if (e.key !== "Escape") return;
      document.querySelectorAll(".dir-tipwrap:hover, .dir-tipwrap:focus-within, .dir-tipwrap.open").forEach((w) => w.classList.add("off"));         // hides it even while the mouse or the keyboard is still on it
      closeTips(null);
    });
  }
  return wrap;
}
/** A labelled field: label, the "?" bubble, the control, then a short hint and any message. */
function field(label, control, { help, helpTitle, hint, msg, cls = "" } = {}) {
  return h("div", { class: `field dir-field ${cls}` }, h("label", {}, label, help ? tip(help, helpTitle || label) : null), control, hint ? h("div", { class: "hint" }, hint) : null, msg || null);
}
const note = (kind, ...kids) => h("div", { class: `dir-note ${kind}`, role: kind === "bad" ? "alert" : "note" }, icon(kind === "bad" ? "alert" : kind === "warn" ? "alert" : kind === "ok" ? "check" : "info", 18), h("div", {}, ...kids));
const code = (text, label) => h("div", { class: "dir-code" }, h("button", { class: "btn sm", type: "button", onclick: () => copyText(text), "aria-label": `Copy ${label || "this"}` }, icon("copy", 14), "Copy"), h("pre", {}, text));

/** The process flow: where you are, what comes next. */
function flow(at, done = -1) {
  const i = FLOW.findIndex((f) => f[0] === at);
  return h("ol", { class: "dir-flow", "aria-label": "Steps from start to finish" }, FLOW.map(([id, l, d], n) => h("li", { class: `${n < i || n <= done ? "done" : ""} ${n === i ? "now" : ""}`.trim(), "aria-current": n === i ? "step" : null },
    h("span", { class: "no" }, n < i || n <= done ? icon("check", 14) : String(n + 1)), h("span", { class: "tx" }, h("b", {}, l), h("small", {}, d)))));
}

export function mount() {
  const el = h("div", { class: "stack dir", style: { gap: "20px" } });
  const top = h("div"), body = h("div", { class: "stack", style: { gap: "20px" } }), tourBox = h("div", { class: "card dir-tour" });         // the tour keeps its place when the page is redrawn, so its animation is not restarted
  let tourWanted = (() => { try { const v = localStorage.getItem(TOUR_KEY); return v === null ? null : v === "1"; } catch { return null; } })(), tourApi = null, tourHost = null, drawnOn = null;
  let st = null, timer = null, dead = false, busy = false, view = "check", justMade = false, welcomed = false;
  let names = { ok: null }, nameTimer = null, namesSeq = 0;
  let dcPw = "", dcPw2 = "", genPw = "", saved = false, usePw = "generate", shown = false;
  const F = (() => { try { return JSON.parse(sessionStorage.getItem(STORE)) || {}; } catch { return {}; } })();
  const form = Object.assign({ domain: "", netbios: "", host: "dc1", purpose: "test", zone_mode: "new", zone: "", clients: null, legacy: false, mem: 1536, cpus: 2, auto_update: true, window: "03:30", checks_hours: 6,
    policy: { min_len: 14, complexity: true, history: 24, min_age: 0, max_age: 0, lock_threshold: 10, lock_minutes: 30 } }, F);
  const keep = () => { try { sessionStorage.setItem(STORE, JSON.stringify(form)); } catch { /* private window */ } };
  const err = (e) => toast(e.message, "error");
  let tab = "windows", open = {}, dash = null, refreshPeople = () => {};
  let section = (() => { try { const v = sessionStorage.getItem("vmos.dir.section"); sessionStorage.removeItem("vmos.dir.section"); return v === "people" ? "people" : (v === "policy" || v === "advanced" || v === "terminal") && !mode.preview ? v : "dir"; } catch { return "dir"; } })(), pp = null, ppKey = "", localApi = null, pol = null, polKey = "", adv = null, advKey = "", term = null, termKey = "";                 // "dir": the directory itself; "people": Users and groups (domain users, their computers, local accounts)

  const load = async () => {
    if (busy || dead) return;
    busy = true;
    try {
      const s = await api("/api/directory"); const prev = st; st = s;
      if (prev && prev.job && prev.job.state === "running" && s.job && s.job.state === "done" && s.job.kind === "create") justMade = true;
      const typing = prev && prev.phase === s.phase && (s.phase === "off" || s.phase === "kept") && view !== "check";      // the wizard keeps what is typed in it: it is not redrawn under the person's fingers
      if (!typing) draw();
    } catch (e) { if (!st) clear(el).append(note("bad", e.message)); } finally { busy = false; }
    schedule();
  };
  const schedule = () => { clearTimeout(timer); if (dead) return; const fast = st && (st.phase === "working" || st.phase === "starting"); timer = setTimeout(load, fast ? 2000 : 6000); };
  const act = async (why, fn, ok) => {
    const pw = await askAdmin(why);
    if (pw == null) return;
    try { const r = await fn(pw); if (ok) toast(ok, "ok"); await load(); return r || true; } catch (e) { err(e); }
  };

  // ---------------------------------------------------------------------------------------------------------------------------------------------------
  function draw() {
    if (!st) return;
    setHowto(section === "people" ? "people" : "directory", section === "people" ? "users and groups" : section === "policy" ? "directory policy" : "the directory");
    if (section === "people") return paintPeople();
    if (section === "policy") return paintPolicy();
    if (section === "advanced") return paintAdvanced();
    if (section === "terminal") return paintTerminal();
    const ph = st.phase;
    if (ph !== "ready" && ph !== "paused" && ph !== "starting" && ph !== "down") dash = null;
    if (ph === "off" || ph === "kept") return paint(ph === "kept" ? [keptCard(), wizard()] : [wizard()]);
    if (ph === "working") return paint([working()]);
    if (ph === "error") return paint([failed()]);
    if (justMade && !welcomed) return paint([ready()]);
    paint([dashboard()]);
  }
  function paint(kids) {
    const y = scrollY;
    const focus = document.activeElement && el.contains(document.activeElement) && document.activeElement.id ? document.activeElement.id : "";
    if (top.parentNode !== el || tourBox.parentNode !== el) el.replaceChildren(top, tourBox, body);
    const same = kids.length === body.childNodes.length && kids.every((k, i) => body.childNodes[i] === k);          // the dashboard is built once: taking it out and putting it back would drop the cursor from a field being typed in
    clear(top).append(head()); if (!same) clear(body).append(...kids); drawTour();
    if (focus) { const f = el.querySelector("#" + CSS.escape(focus)); if (f) { f.focus({ preventScroll: true }); if (f.setSelectionRange && /text|password/.test(f.type)) { try { f.setSelectionRange(f.value.length, f.value.length); } catch { /* not selectable */ } } } }
    scrollTo(0, y);
  }
  /** The animated tour: open by default until the directory exists, then folded away (the person's choice is remembered). */
  function drawTour() {
    const fresh = st.phase === "off" || st.phase === "kept";
    const on = tourWanted === null ? fresh : tourWanted;
    if (drawnOn === on) return;                                               // nothing to change: leave the running animation alone
    drawnOn = on;
    const flip = () => { tourWanted = !on; drawnOn = null; try { localStorage.setItem(TOUR_KEY, tourWanted ? "1" : "0"); } catch { /* private window */ } drawTour(); };
    const bar = h("div", { class: "row dir-tourbar" }, h("div", { style: { flex: "1", minWidth: "220px" } }, h("h2", {}, "Take the tour"),
      h("p", { class: "muted" }, "A short animated walk-through, about three minutes: set up your directory, connect Windows, Linux and Mac computers, and run it day to day. Press any step to jump to it.")),
      h("button", { class: "btn", type: "button", "aria-expanded": String(on), onclick: flip }, icon(on ? "x" : "play", 16), on ? "Hide the tour" : "Watch the tour"));
    tourBox.replaceChildren(bar);
    if (!on) { if (tourApi) { tourApi.destroy(); tourApi = null; } tourHost = null; return; }
    if (!tourHost) tourHost = h("div", { class: "dir-tourhost" });
    tourBox.append(tourHost);
    if (!tourApi && !tourHost.dataset.vtMounted) import("../dirtour.js").then((m) => { if (!dead && tourHost && tourHost.isConnected && !tourApi) tourApi = m.mountTour(tourHost, { autoplay: tourWanted !== null || fresh }); }).catch(() => { tourHost.append(h("p", { class: "muted" }, "The tour could not be loaded. The How-To Guide has the same steps in writing.")); });
  }
  const tabsBar = () => h("div", { class: "dir-tabs", role: "tablist", "aria-label": "Directory sections" }, [["dir", "Directory"], ["people", "Users and groups"], ...(mode.preview ? [] : [["policy", "Policy"], ["advanced", "Advanced Services"], ["terminal", "Terminal"]])].map(([k, t]) =>
    h("button", { class: `dir-tab ${section === k ? "on" : ""}`, type: "button", role: "tab", "aria-selected": String(section === k), onclick: () => { section = k; draw(); scrollTo(0, 0); } }, t)));
  function head() {
    return h("div", {}, headTop(), tabsBar());
  }
  function headTop() {
    const ph = st.phase;
    return h("div", { class: "dir-head" }, h("div", {}, h("h1", {}, "Directory Services"), h("p", { class: "muted" }, "Your own Active Directory: one place for the users and passwords that Windows servers, Windows PCs and Linux machines sign in with. No Windows server needed.")),
      st.preview ? h("span", { class: "chip warn", title: "In the preview nothing real is created" }, "Preview: nothing here is real") : null,
      ph !== "off" && ph !== "kept" && st.conf ? h("span", { class: `chip ${st.level === "ok" ? "ok" : st.level === "warn" ? "warn" : "bad"}` }, st.conf.domain) : null);
  }

  // ---- 1. Check ------------------------------------------------------------------------------------------------------------------------------------
  function wizard() {
    const wrap = h("div", { class: "dir-wiz" });
    const steps = { check: stepCheck, name: stepName, network: stepNetwork, security: stepSecurity, password: stepPassword, create: stepCreate };
    const body = steps[view] ? steps[view]() : stepCheck();
    wrap.append(h("div", { class: "card dir-flowcard" }, h("h3", {}, "From nothing to a working domain, in seven steps"), flow(view)), h("div", { class: "card dir-step" }, body));
    return wrap;
  }
  const nav = (prev, next, nextLabel = "Next", disabled = false) => h("div", { class: "dir-nav" }, prev ? h("button", { class: "btn ghost", type: "button", onclick: () => { view = prev; draw(); scrollTo(0, 0); } }, "Back") : null, h("span", { class: "spacer" }),
    next ? h("button", { class: "btn primary", type: "button", disabled, id: "dir-next", onclick: () => { view = next; draw(); scrollTo(0, 0); } }, nextLabel, icon("arrow", 17)) : null);

  function stepCheck() {
    const pf = st.preflight || { checks: [], ok: false };
    const ico = { ok: ["check", "ok"], info: ["info", "info"], warn: ["alert", "warn"], block: ["x", "bad"] };
    return [h("h2", {}, "Step 1: Is this server ready?"),
      h("p", { class: "lead muted" }, "An Active Directory is the sign-in system of a Windows network: one list of people and computers, one password per person, and rules that apply everywhere. Yado One builds one for you with Samba, inside its own small protected machine. These checks make sure it will work."),
      h("div", { class: "dir-what" }, h("div", {}, h("b", {}, "What you get"), h("ul", {}, h("li", {}, "A domain that Windows 10/11, Windows Server, Linux and Mac can join"), h("li", {}, "Users, groups and password rules managed on this page, or with the usual Windows tools"), h("li", {}, "Daily checks for known security flaws, and automatic updates"))),
        h("div", {}, h("b", {}, "What it uses"), h("ul", {}, h("li", {}, "About 1.5 GB of memory and 2 processor cores, all the time"), h("li", {}, "Up to 8 GB of disk (it only takes what it holds)"), h("li", {}, "The first time, 10 to 25 minutes to build its system")))),
      h("ul", { class: "dir-checks" }, pf.checks.map((c) => h("li", { class: ico[c.level][1] }, icon(ico[c.level][0], 18), h("div", {}, h("b", {}, c.title), c.detail ? h("div", { class: "muted" }, c.detail) : null, c.fix ? h("div", { class: "fix" }, c.fix) : null)))),
      h("div", { class: "dir-nav" }, h("button", { class: "btn ghost", type: "button", onclick: load }, icon("refresh", 16), "Check again"), h("span", { class: "spacer" }),
        h("button", { class: "btn primary", type: "button", disabled: !pf.ok, id: "dir-next", onclick: () => { view = "name"; draw(); scrollTo(0, 0); } }, pf.ok ? "Start: name your domain" : "Fix the red items first", icon("arrow", 17)))];
  }

  // ---- 2. Name -------------------------------------------------------------------------------------------------------------------------------------
  const PURPOSE = { test: ["Testing or a home lab", "Quick and free. Uses a name like lab.local that only exists inside your network.", "lab.local"],
    business: ["A business or something I will keep", "Use a name you own, as a part of it: for example ad.yourcompany.com. Certificates can be issued for it.", "ad.example.com"], own: ["I know what I want", "Type any name you like.", ""] };
  function checkNames() {
    clearTimeout(nameTimer);
    nameTimer = setTimeout(async () => {
      const n = ++namesSeq;
      if (!form.domain.trim()) { names = { ok: null }; return drawNames(); }
      try { const r = await api("/api/directory/names", { domain: form.domain, netbios: form.netbios, host: form.host }); if (n === namesSeq) { names = r; drawNames(); } } catch { /* the server is busy: the next keystroke tries again */ }
    }, 250);
  }
  function drawNames() {
    const box = el.querySelector("#dir-names"); if (!box) return;
    clear(box);
    if (names.ok === null) { box.append(h("div", { class: "hint" }, "Type a name above and it is checked as you type.")); }
    else if (!names.ok) { box.append(note("bad", names.error)); }
    else { box.append(h("div", { class: "dir-derived" }, h("div", {}, h("small", {}, "Domain"), h("b", {}, names.domain)), h("div", {}, h("small", {}, "Short name"), h("b", {}, names.netbios)), h("div", {}, h("small", {}, "Server"), h("b", {}, names.fqdn))),
      ...(names.notes || []).map((n) => note(n.level === "warn" ? "warn" : "info", n.text))); }
    const nx = el.querySelector("#dir-next"); if (nx) nx.disabled = !(names.ok && names.domain);
  }
  function stepName() {
    const dom = h("input", { class: "input", id: "dir-domain", value: form.domain, placeholder: "for example lab.local", autocomplete: "off", spellcheck: "false", "aria-label": "Domain name", oninput: (e) => { form.domain = e.target.value; if (!nbTouched) { form.netbios = ""; nb.value = ""; } keep(); checkNames(); } });
    let nbTouched = !!form.netbios;
    const nb = h("input", { class: "input", id: "dir-nb", value: form.netbios, placeholder: "filled in for you", maxlength: 15, autocomplete: "off", spellcheck: "false", "aria-label": "Short name", oninput: (e) => { nbTouched = !!e.target.value; form.netbios = e.target.value.toUpperCase(); keep(); checkNames(); } });
    const host = h("input", { class: "input", id: "dir-host", value: form.host, maxlength: 15, autocomplete: "off", spellcheck: "false", "aria-label": "Server name", oninput: (e) => { form.host = e.target.value.toLowerCase(); keep(); checkNames(); } });
    const pick = (k) => { form.purpose = k; if (!form.domain || Object.values(PURPOSE).some((p) => p[2] === form.domain)) { form.domain = PURPOSE[k][2]; form.netbios = ""; } keep(); draw(); checkNames(); };
    setTimeout(checkNames, 0);
    return [h("h2", {}, "Step 2: Name your domain"),
      h("p", { class: "lead muted" }, "The domain name is what every computer will join, like a company name for your network. It is easy to choose now and hard to change later, so take a moment."),
      h("div", { class: "dir-purpose", role: "radiogroup", "aria-label": "What is it for?" }, Object.entries(PURPOSE).map(([k, [t, d]]) => h("button", { type: "button", class: `dir-opt ${form.purpose === k ? "on" : ""}`, role: "radio", "aria-checked": String(form.purpose === k), onclick: () => pick(k) }, h("b", {}, t), h("span", {}, d)))),
      field("Domain name", dom, { help: "The name of your network's directory, in two or more parts separated by dots, such as lab.local or ad.yourcompany.com. Windows needs at least two parts. A name ending in .local is perfect for testing and works fine; for something you keep, use a part of a name you own (ad.yourcompany.com) so certificates can be issued later.", helpTitle: "Domain name" }),
      h("div", { class: "dir-two" },
        field("Short name", nb, { help: "The old-style name that older Windows tools show, as in LAB\\alice. Yado One fills it in from the first part of the domain name. Up to 15 letters, digits or dashes. You can leave it as it is.", helpTitle: "Short name (NetBIOS)", hint: "Filled in for you." }),
        field("Server name", host, { help: "The name of the directory server itself. dc1 is the usual choice (“domain controller 1”). Its full name becomes dc1 plus your domain.", helpTitle: "Server name" })),
      h("div", { id: "dir-names" }),
      nav("check", "network", "Next: who may use it", !(names.ok && names.domain))];
  }

  // ---- 3. Network ----------------------------------------------------------------------------------------------------------------------------------
  function stepNetwork() {
    const zones = st.zones || [];
    if (form.clients == null) form.clients = zones.map((z) => z.id);
    if (form.zone_mode === "existing" && !form.zone) form.zone = (zones[0] || {}).id || "";
    const own = form.zone_mode === "new";
    const boxes = zones.map((z) => h("label", { class: "dir-check" }, h("input", { type: "checkbox", checked: form.clients.includes(z.id), onchange: (e) => { form.clients = e.target.checked ? [...new Set([...form.clients, z.id])] : form.clients.filter((x) => x !== z.id); keep(); drawFlowBox(); } }), h("span", {}, h("b", {}, z.name), h("small", {}, `${z.subnet}`))));
    const diagram = h("div", { class: "dir-diagram", id: "dir-diagram", "aria-label": "How the computers reach the directory" });
    function drawFlowBox() {
      const picked = zones.filter((z) => form.clients.includes(z.id) && !(!own && z.id === form.zone));
      clear(diagram).append(h("div", { class: "col" }, picked.length ? picked.map((z) => h("div", { class: "bx" }, h("b", {}, z.name), h("small", {}, "computers here can sign in"))) : h("div", { class: "bx none" }, "No zone chosen yet")),
        h("div", { class: "ar" }, h("span", {}, "only sign-in traffic"), icon("arrow", 22)), h("div", { class: "bx dc" }, h("b", {}, form.host || "dc1"), h("small", {}, own ? "in its own protected zone" : "in the zone you chose"), h("small", {}, "no Internet access")));
    }
    setTimeout(drawFlowBox, 0);
    return [h("h2", {}, "Step 3: Who may use it"),
      h("p", { class: "lead muted" }, "Yado One keeps the directory server apart from everything else. Choose where it lives and which of your networks (zones) are allowed to sign in to it. Everything not chosen is blocked."),
      h("div", { class: "dir-purpose", role: "radiogroup", "aria-label": "Where the directory server lives" },
        h("button", { type: "button", class: `dir-opt ${own ? "on" : ""}`, role: "radio", "aria-checked": String(own), onclick: () => { form.zone_mode = "new"; keep(); draw(); } }, h("b", {}, "In its own protected zone (recommended)"), h("span", {}, "A small private network just for the directory. It cannot reach the Internet, and only the computers you choose can reach it.")),
        h("button", { type: "button", class: `dir-opt ${!own ? "on" : ""}`, role: "radio", "aria-checked": String(!own), onclick: () => { form.zone_mode = "existing"; keep(); draw(); } }, h("b", {}, "Inside a zone I already have"), h("span", {}, "It sits next to your other machines. Simpler, but everything in that zone can talk to it."))),
      !own ? field("Which zone", h("select", { class: "input", id: "dir-zone", value: form.zone, "aria-label": "Zone for the directory server", onchange: (e) => { form.zone = e.target.value; keep(); drawFlowBox(); } }, zones.map((z) => h("option", { value: z.id }, `${z.name} (${z.subnet})`))), { help: "The directory server gets a fixed address in this zone. Computers in the same zone can reach it directly.", helpTitle: "Zone" }) : null,
      h("div", { class: "field dir-field" }, h("label", {}, "Computers in these zones will sign in to it", tip("Tick the zones whose computers (Windows PCs, servers, Linux machines, Macs) will join the domain. Yado One opens exactly the ports sign-in needs from those zones to the directory server, and nothing else. You can change this later.", "Which zones")), h("div", { class: "dir-checks2" }, boxes)),
      diagram,
      note("info", h("b", {}, "Names find their way by themselves. "), "Yado One answers the computers' name questions and passes the questions about your domain on to the directory, so computers that get their network settings from Yado One need no DNS changes. A computer that has its own DNS server set by hand must be pointed at Yado One (the join steps say how)."),
      nav("name", "security", "Next: safety settings", !(form.zone_mode === "existing" ? form.zone : form.clients.length))];
  }

  // ---- 4. Security ---------------------------------------------------------------------------------------------------------------------------------
  const SAFE = [["Modern encryption only", "Sign-in uses Kerberos with AES, file sharing needs SMB 3 with signing, and the directory protocol (LDAP) needs encryption. Old, breakable methods (NTLMv1, SMB 1, weak ciphers) are switched off."],
    ["Locked in its own zone, no Internet", "The directory server cannot start a connection to anything, and only the zones you chose can reach it."],
    ["Only the Administrator can add computers", "By default any user may add 10 computers to a domain, which attackers use. Here the limit is zero."],
    ["Accounts lock after repeated wrong passwords", "Guessing is stopped: 10 wrong tries lock the account for 30 minutes (you can change this below)."],
    ["Encrypted disk, restore points, tamper alarm", "The directory's data is encrypted by Yado One like every machine. A restore point is saved every day. Yado One refuses to start a system disc that was changed."],
    ["Always on, even when Yado One locks", "Locking, restarting or updating Yado One does not stop the directory, so computers keep signing in. After the whole server is shut down it comes back by itself when you first unlock Yado One. Only your admin password can switch it off."],
    ["Looked at every few hours for known flaws", "Yado One compares the directory server's programs with Ubuntu's security lists, warns you about flaws that have no fix yet, and installs fixes by itself."]];
  function stepSecurity() {
    const p = form.policy, num = (k, lo, hi, w = 90) => h("input", { class: "input", type: "number", min: lo, max: hi, value: p[k], style: { width: `${w}px` }, "aria-label": k, onchange: (e) => { p[k] = Math.max(lo, Math.min(hi, +e.target.value || 0)); e.target.value = p[k]; keep(); } });
    return [h("h2", {}, "Step 4: Review the safety settings"),
      h("p", { class: "lead muted" }, "These are all switched on already, chosen for a directory that must stay safe on a network that attackers (and increasingly, automated tools) probe all day. You only need to change something if you have a reason."),
      h("ul", { class: "dir-safe" }, SAFE.map(([t, d]) => h("li", {}, icon("check", 18), h("div", {}, h("b", {}, t, tip(d, t)))))),
      h("details", { class: "dir-adv" }, h("summary", {}, "Advanced: password rules, size, updates"),
        h("div", { class: "dir-grid" },
          field("Shortest password", num("min_len", 8, 64), { help: "People must choose passwords at least this long. Long beats complicated: 14 or more is a good minimum.", helpTitle: "Shortest password", hint: "Characters. Recommended 14." }),
          field("Passwords must mix kinds of characters", h("select", { class: "input", "aria-label": "Complexity", onchange: (e) => { p.complexity = e.target.value === "1"; keep(); } }, h("option", { value: "1", selected: p.complexity }, "Yes (recommended)"), h("option", { value: "0", selected: !p.complexity }, "No")), { help: "When on, a password must use three of: capitals, small letters, digits, symbols, and may not contain the person's name.", helpTitle: "Complexity" }),
          field("Remember the last passwords", num("history", 0, 24), { help: "People cannot reuse their last this-many passwords.", helpTitle: "Password history", hint: "0 to 24. Recommended 24." }),
          field("Wrong tries before locking", num("lock_threshold", 0, 999), { help: "After this many wrong passwords in a row an account is locked for a while. 0 means never lock (not recommended: it lets people guess without limit).", helpTitle: "Lock after wrong tries", hint: "Recommended 10." }),
          field("Locked for (minutes)", num("lock_minutes", 1, 1440), { help: "How long a locked account stays locked.", helpTitle: "Locked for" }),
          field("Passwords expire after (days)", num("max_age", 0, 999), { help: "0 means passwords never expire. Current advice is not to force changes unless a password may have leaked.", helpTitle: "Password expiry" }),
          field("Memory (MB)", h("input", { class: "input", type: "number", min: 1024, max: 8192, step: 256, value: form.mem, style: { width: "110px" }, "aria-label": "Memory", onchange: (e) => { form.mem = Math.max(1024, Math.min(8192, +e.target.value || 1536)); e.target.value = form.mem; keep(); } }), { help: "Memory the directory server may use, always. 1536 MB is enough for a small network (hundreds of users). Give it more for thousands.", helpTitle: "Memory", hint: "Recommended 1536." }),
          field("Processors", h("select", { class: "input", "aria-label": "Processors", onchange: (e) => { form.cpus = +e.target.value; keep(); } }, [1, 2, 3, 4].map((n) => h("option", { value: n, selected: form.cpus === n }, String(n)))), { help: "How many processor cores the directory server may use.", helpTitle: "Processors" })),
        h("div", { class: "dir-grid" },
          field("Install fixes by themselves", h("select", { class: "input", "aria-label": "Automatic updates", onchange: (e) => { form.auto_update = e.target.value === "1"; keep(); } }, h("option", { value: "1", selected: form.auto_update }, "Yes (recommended)"), h("option", { value: "0", selected: !form.auto_update }, "No, I will press Update myself")), { help: "Yado One builds a newer system when the directory's programs have updates, and switches to it at the update time. Samba security fixes are installed at once. A restore point is saved first, and a system that fails its tests is undone automatically.", helpTitle: "Automatic updates" }),
          field("Update time", h("input", { class: "input", type: "time", value: form.window, style: { width: "130px" }, "aria-label": "Update time", onchange: (e) => { form.window = e.target.value || "03:30"; keep(); } }), { help: "Ordinary updates are switched in during the hour after this time. Urgent security fixes do not wait.", helpTitle: "Update time", hint: "A quiet hour, such as 03:30." }),
          field("Look for flaws every (hours)", h("input", { class: "input", type: "number", min: 1, max: 24, value: form.checks_hours, style: { width: "90px" }, "aria-label": "Hours between checks", onchange: (e) => { form.checks_hours = Math.max(1, Math.min(24, +e.target.value || 6)); e.target.value = form.checks_hours; keep(); } }), { help: "How often Yado One asks Ubuntu's security lists about the directory server's programs. New flaws are found and published every day; 6 hours is recommended.", helpTitle: "Security check", hint: "Recommended 6." })),
        h("label", { class: "dir-legacy" }, h("input", { type: "checkbox", checked: form.legacy, onchange: (e) => { form.legacy = e.target.checked; keep(); draw(); } }), h("span", {}, h("b", {}, "Allow very old computers (weaker security)"), tip("Switches on SMB 2.1 and older Kerberos ciphers so Windows 7 / Server 2008 R2 or old network devices can join. Only do this if you really must: it makes the domain easier to attack.", "Old computers")), h("small", {}, "Windows 7 and Server 2008 R2 are not supported by Microsoft any more."))),
      form.legacy ? note("warn", "Older, weaker sign-in methods will be switched on. Prefer upgrading the old computers.") : null,
      nav("network", "password", "Next: Administrator password")];
  }

  // ---- 5. Password ---------------------------------------------------------------------------------------------------------------------------------
  const problems = (pw) => { const p = form.policy, out = []; if (!pw) return ["Type a password."]; if (pw.length < p.min_len) out.push(`Use at least ${p.min_len} characters (you typed ${pw.length}).`); if (p.complexity && [/[A-Z]/, /[a-z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((r) => r.test(pw)).length < 3) out.push("Mix at least three kinds of characters: capitals, small letters, digits, symbols."); if (/administrator/i.test(pw)) out.push("The password may not contain the word “administrator”."); return out; };
  const chosen = () => (usePw === "generate" ? genPw : dcPw);
  function stepPassword() {
    const ok = usePw === "generate" ? !!genPw && saved : !problems(dcPw).length && dcPw === dcPw2 && saved;
    const gen = async () => { try { genPw = (await api("/api/directory/password", { policy: form.policy })).password; saved = false; shown = true; draw(); } catch (e) { err(e); } };
    if (usePw === "generate" && !genPw) gen();
    const p1 = h("input", { class: "input", id: "dir-pw1", type: shown ? "text" : "password", autocomplete: "new-password", value: dcPw, "aria-label": "Administrator password", oninput: (e) => { dcPw = e.target.value; live(); } });
    const p2 = h("input", { class: "input", id: "dir-pw2", type: shown ? "text" : "password", autocomplete: "new-password", value: dcPw2, "aria-label": "Type it again", oninput: (e) => { dcPw2 = e.target.value; live(); } });
    const out = h("div", { id: "dir-pwmsg", "aria-live": "polite" });
    function live() { const pr = problems(dcPw); clear(out).append(...(dcPw ? pr.map((t) => h("div", { class: "dir-pwbad" }, icon("x", 14), t)) : []), dcPw && !pr.length && dcPw2 && dcPw !== dcPw2 ? h("div", { class: "dir-pwbad" }, icon("x", 14), "The two do not match.") : null, dcPw && !pr.length && dcPw === dcPw2 ? h("div", { class: "dir-pwok" }, icon("check", 14), "Good password.") : null);
      const nx = el.querySelector("#dir-next"); if (nx) nx.disabled = !(!pr.length && dcPw === dcPw2 && saved); }
    setTimeout(live, 0);
    return [h("h2", {}, "Step 5: Choose the Administrator password"),
      h("p", { class: "lead muted" }, "The Administrator account can do anything in your domain: it is the key to every computer that joins. You will type it when you join computers, and Yado One never shows it again. If you lose it, an administrator can reset it here, but write it down somewhere safe now."),
      h("div", { class: "dir-purpose", role: "radiogroup", "aria-label": "How to choose the password" },
        h("button", { type: "button", class: `dir-opt ${usePw === "generate" ? "on" : ""}`, role: "radio", "aria-checked": String(usePw === "generate"), onclick: () => { usePw = "generate"; saved = false; draw(); } }, h("b", {}, "Make a strong one for me (recommended)"), h("span", {}, "Easy to copy and impossible to guess.")),
        h("button", { type: "button", class: `dir-opt ${usePw === "own" ? "on" : ""}`, role: "radio", "aria-checked": String(usePw === "own"), onclick: () => { usePw = "own"; saved = false; draw(); } }, h("b", {}, "I will choose my own"), h("span", {}, `At least ${form.policy.min_len} characters.`))),
      usePw === "generate"
        ? h("div", { class: "dir-genpw" }, h("div", { class: "pw", id: "dir-genpw" }, genPw || "making one…"), h("div", { class: "row" }, h("button", { class: "btn", type: "button", disabled: !genPw, onclick: () => copyText(genPw) }, icon("copy", 16), "Copy"), h("button", { class: "btn ghost", type: "button", onclick: gen }, icon("refresh", 16), "Make another")))
        : [field("Administrator password", h("div", { class: "row" }, p1, h("button", { class: "icon-btn", type: "button", "aria-label": shown ? "Hide the password" : "Show the password", onclick: () => { shown = !shown; draw(); } }, icon(shown ? "eyeoff" : "eye", 18))), { help: "At least the length you chose in the safety settings, mixing capitals, small letters, digits and symbols. A short sentence of unrelated words with a number and a symbol works well.", helpTitle: "Administrator password" }),
          field("Type it again", p2), out],
      h("label", { class: "dir-check saved" }, h("input", { type: "checkbox", checked: saved, id: "dir-saved", onchange: (e) => { saved = e.target.checked; if (usePw === "own") live(); else { const nx = el.querySelector("#dir-next"); if (nx) nx.disabled = !(genPw && saved); } } }), h("span", {}, h("b", {}, "I have saved this password somewhere safe"), h("small", {}, "A password manager is best."))),
      nav("security", "create", "Next: review", !ok)];
  }

  // ---- 6. Create -----------------------------------------------------------------------------------------------------------------------------------
  function stepCreate() {
    const zones = st.zones || [], zn = (id) => (zones.find((z) => z.id === id) || {}).name || id;
    const nm = names.ok ? names : { domain: form.domain, netbios: form.netbios, fqdn: `${form.host}.${form.domain}` };
    const need = (st.preflight.checks.find((c) => c.id === "image") || {});
    const rows = [["Domain", nm.domain], ["Short name", nm.netbios || "(filled in)"], ["Server", nm.fqdn], ["Lives", form.zone_mode === "new" ? "In its own protected zone" : `In the zone “${zn(form.zone)}”`],
      ["Who may sign in", form.clients.length ? form.clients.map(zn).join(", ") : "Only computers in its own zone"], ["Passwords", `At least ${form.policy.min_len} characters${form.policy.complexity ? ", mixed" : ""}; ${form.policy.lock_threshold ? `locks after ${form.policy.lock_threshold} wrong tries` : "never locks"}`],
      ["Updates", form.auto_update ? `Automatic, at ${form.window}` : "Only when you press Update"], ["Old computers", form.legacy ? "Allowed (weaker security)" : "Not allowed (recommended)"]];
    const go = async () => {
      const pw = await askAdmin("Create the directory. This adds a protected network zone, firewall rules, and starts the directory server.");
      if (pw == null) return;
      const b = el.querySelector("#dir-create"); if (b) b.disabled = true;
      try {
        const f = { ...form, clients: form.clients || [] };
        st = await api("/api/directory/create", { form: f, admin_password: pw, dc_password: chosen() });
        justMade = false; welcomed = false; sessionStorage.removeItem(STORE); draw(); schedule();
      } catch (e) { err(e); if (b) b.disabled = false; }
    };
    return [h("h2", {}, "Step 6: Review and create"),
      h("p", { class: "lead muted" }, "Everything below is what will be made. Nothing happens until you press the button."),
      h("table", { class: "dir-review" }, h("tbody", {}, rows.map(([k, v]) => h("tr", {}, h("th", {}, k), h("td", {}, v))))),
      h("div", { class: "dir-steps-pre" }, h("b", {}, "What happens next"), h("ol", {}, h("li", {}, "Yado One adds the protected zone and the firewall rules (a moment)."), h("li", {}, need.level === "info" ? "The directory server's system is built once: about 10 to 25 minutes, needs the Internet. You can leave this page; it carries on by itself." : "The directory server's system is already built."), h("li", {}, "Its encrypted disk is made and it starts."), h("li", {}, "The domain is created (a minute or two, more without hardware acceleration)."), h("li", {}, "It is tested: sign-in, encryption, firewall, time. Then you see exactly how to join your computers."))),
      note("info", "Yado One asks for your admin password once, to make the firewall changes."),
      h("div", { class: "dir-nav" }, h("button", { class: "btn ghost", type: "button", onclick: () => { view = "password"; draw(); } }, "Back"), h("span", { class: "spacer" }), h("button", { class: "btn primary", type: "button", id: "dir-create", onclick: go }, icon("play", 16), "Create my Active Directory"))];
  }

  // ---- while it is being made ----------------------------------------------------------------------------------------------------------------------
  function working() {
    const j = st.job || { steps: [], kind: "create" }, now = st.now, running = j.steps.find((s) => s.state === "doing"), t = mins(now - j.started);
    const titles = { create: "Creating your Active Directory", resume: "Starting your directory", update: "Updating the directory server", restore: "Putting the data back" };
    const first = running && running.id === "image";
    return h("div", { class: "stack" },
      h("div", { class: "card dir-flowcard" }, h("h3", {}, "From nothing to a working domain"), flow(j.kind === "create" ? "create" : "check", j.kind === "create" ? 4 : -1)),
      h("div", { class: "card" }, h("div", { class: "row" }, h("span", { class: "spin" }), h("h2", {}, titles[j.kind] || "Working"), h("span", { class: "spacer" }), h("span", { class: "muted" }, `running for ${t}`)),
        h("ol", { class: "dir-job" }, j.steps.map((s) => h("li", { class: s.state }, h("span", { class: "ic" }, s.state === "done" ? icon("check", 16) : s.state === "doing" ? h("span", { class: "spin sm" }) : s.state === "failed" ? icon("x", 16) : ""), h("span", {}, s.title)))),
        j.detail ? h("div", { class: "dir-detail" }, j.detail) : null,
        first ? note("info", h("b", {}, "This is the long part, and it only happens once. "), "Yado One is building the directory server's system from Ubuntu's own packages (about 10 to 25 minutes). You can close this page or lock the screen: it carries on by itself, and this page picks it up when you come back.") : null,
        (j.tail || (first && st.build && st.build.tail)) ? h("details", { class: "dir-log", open: !!open.log, ontoggle: (e) => { open.log = e.target.open; } }, h("summary", {}, "Show what the build is doing"), h("pre", {}, j.tail || st.build.tail)) : null,
        st.preview ? note("info", "In the preview this is only pretend: the steps tick along so you can see the flow.") : null));
  }
  function failed() {
    const j = st.job || {}, interrupted = !j.error;
    const retry = async () => {
      const pw = await passwordModal("Type the Administrator password you chose for the domain, so Yado One can carry on.");
      if (!pw) return;
      const a = await askAdmin("Try the set-up again.");
      if (a == null) return;
      try { st = await api("/api/directory/retry", { dc_password: pw, admin_password: a }); draw(); schedule(); } catch (e) { err(e); }
    };
    return h("div", { class: "stack" }, h("div", { class: "card dir-failed" }, h("div", { class: "row" }, icon("alert", 24), h("h2", {}, "The set-up stopped")),
      interrupted ? h("p", {}, "Yado One was restarted while the directory was being made. Nothing is lost: it can carry on from where it stopped.") : h("p", {}, j.error),
      j.steps ? h("ol", { class: "dir-job" }, j.steps.map((s) => h("li", { class: s.state }, h("span", { class: "ic" }, s.state === "done" ? icon("check", 16) : s.state === "failed" ? icon("x", 16) : ""), h("span", {}, s.title)))) : null,
      h("div", { class: "row" }, h("button", { class: "btn primary", onclick: retry }, icon("refresh", 16), "Try again"), h("button", { class: "btn danger", onclick: startOver }, icon("trash", 16), "Start over"), h("span", { class: "hint" }, "Starting over removes what was made so far, and lets you begin at step 1."))));
  }
  const passwordModal = (why) => new Promise((res) => {
    const inp = h("input", { class: "input", type: "password", autocomplete: "off", "aria-label": "Administrator password of the domain" });
    const m = modal({ title: "Administrator password", body: [h("p", { class: "muted", style: { marginBottom: "10px" } }, why), inp], actions: [{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Continue", kind: "primary", value: "ok" }] });
    m.done.then((v) => { const x = inp.value; inp.value = ""; res(v === "ok" && x ? x : null); });
    setTimeout(() => inp.focus(), 50);
  });
  async function startOver() {
    if (!(await confirmDialog({ title: "Start over?", message: "This removes the directory server, its disk and the network zone made for it. You can then begin again at step 1.", confirm: "Start over", danger: true }))) return;
    await act("Remove what was made so far.", (pw) => api("/api/directory/off", { admin_password: pw, delete_data: true, confirm: (st.conf && st.conf.domain) || "" }), "Removed. You can start again.");
    view = "check"; justMade = false;
  }

  // ---- kept (switched off, data kept) --------------------------------------------------------------------------------------------------------------
  function keptCard() {
    return h("div", { class: "card dir-kept" }, h("h2", {}, `The directory for ${st.kept.domain} is switched off`), h("p", { class: "muted" }, "Its users, groups and computers are kept, encrypted. Computers cannot sign in until you turn it back on."),
      h("div", { class: "row" }, h("button", { class: "btn primary", onclick: () => act("Turn the directory back on.", (pw) => api("/api/directory/on", { admin_password: pw }), "Starting it again.") }, icon("power", 16), "Turn it back on"),
        h("button", { class: "btn danger", onclick: () => wipe() }, icon("trash", 16), "Delete it for good")));
  }

  // ---- ready ---------------------------------------------------------------------------------------------------------------------------------------
  function joinSteps() {
    const j = st.join || {}, c = st.conf || {};
    const tabs = [["windows", "Windows PC or Server"], ["linux", "Linux"], ["mac", "Mac"], ["other", "Other (NAS, network devices)"]];
    const body = tab === "windows" ? [
      h("ol", { class: "dir-steps" },
        h("li", {}, h("b", {}, "Make sure the computer is on the right network."), h("p", { class: "muted" }, `It must be in ${c.client_zones && c.client_zones.length ? c.client_zones.map((z) => z.name).join(" or ") : "a zone you allowed"} and get its settings from Yado One (the default). Its DNS server should be ${j.gateway ? j.gateway : "the Yado One gateway"}${j.dc_ip ? ` (or ${j.dc_ip}, the directory server itself)` : ""}.`)),
        h("li", {}, h("b", {}, "Check that it can find the domain."), h("p", { class: "muted" }, "Open PowerShell as Administrator (right-click Start, “Terminal (Admin)”) and run:"), code(j.windows_check, "the Windows check")),
        h("li", {}, h("b", {}, "Join the domain."), h("p", { class: "muted" }, "In the same window:"), code(j.windows_join, "the join command"), h("p", { class: "muted" }, `When asked for a password, type the Administrator password you chose. The computer restarts. Prefer clicking? Settings → System → About → “Domain or workgroup” → Change → Domain: ${j.domain} → sign in as ${j.login}.`)),
        h("li", {}, h("b", {}, "Sign in with a domain account."), h("p", { class: "muted" }, `At the sign-in screen choose “Other user” and type ${j.netbios || ""}\\username. Create people on this page under Users. Windows Server works exactly the same way; to run the Windows administration tools (Active Directory Users and Computers, Group Policy), install “RSAT” on a joined Windows PC.`)))]
      : tab === "linux" ? [
        h("ol", { class: "dir-steps" },
          h("li", {}, h("b", {}, "Save this as join-domain.sh on the Linux computer."), h("p", { class: "muted" }, "It works on Ubuntu, Debian, Fedora, RHEL and compatible systems" + (j.local ? ", and it already includes the one extra setting a .local domain needs." : ".")), code(j.linux_script, "the Linux script")),
          h("li", {}, h("b", {}, "Run it."), code("bash join-domain.sh", "the command"), h("p", { class: "muted" }, "It finds the domain, then asks for the Administrator password.")),
          h("li", {}, h("b", {}, "Sign in with a domain account."), code(`su - username@${j.domain}`, "the sign-in test"), h("p", { class: "muted" }, "Home folders are made on first sign-in. For remote access over SSH use the same name.")))]
        : tab === "mac" ? [
          h("ol", { class: "dir-steps" },
            h("li", {}, h("b", {}, "Make sure the Mac is on the right network."), h("p", { class: "muted" }, `It must be in ${c.client_zones && c.client_zones.length ? c.client_zones.map((z) => z.name).join(" or ") : "a zone you allowed"} and get its settings from Yado One (the default), so that it asks Yado One for names. Its clock must be right to within five minutes, which it is when it uses automatic time.`)),
            h("li", {}, h("b", {}, "Check that it can find the domain."), h("p", { class: "muted" }, "Open Terminal (Applications → Utilities) and run:"), code(j.mac_check, "the Mac check")),
            h("li", {}, h("b", {}, "Join the domain."), h("p", { class: "muted" }, "In the same window:"), code(j.mac_join, "the Mac join command"), h("p", { class: "muted" }, "Prefer clicking? System Settings → Users & Groups → Network Account Server → Edit → Open Directory Utility → Active Directory → Configure…, then type the domain and the Administrator account.")),
            h("li", {}, h("b", {}, "Sign in with a domain account."), h("p", { class: "muted" }, `At the login window choose “Other…” and type ${j.netbios || ""}\\username (or username@${j.domain || ""}). The Mac makes the person's home folder on first sign-in.`))),
          note("info", "Apple calls its built-in Active Directory support “legacy” and prefers newer sign-in methods, but it still works in current macOS. Not yet tried on a real Mac: if a step does not match what you see, tell me what it says.")]
        : [h("p", {}, "Anything that can join a Windows or Samba domain works: Synology and QNAP NAS boxes, printers and VPN appliances with “Active Directory” or “LDAP” settings."), h("table", { class: "dir-review" }, h("tbody", {},
          [["Domain", j.domain], ["Short name", j.netbios], ["Directory server", j.fqdn], ["Address", j.dc_ip], ["LDAP (secure)", `ldaps://${j.fqdn}:636`], ["Kerberos realm", (j.domain || "").toUpperCase()], ["Administrator", j.login]].map(([k, v]) => h("tr", {}, h("th", {}, k), h("td", {}, v || "–"))))),
          note("info", "Devices that can only do unencrypted LDAP on port 389 will be refused on purpose: use the secure address above.")];
    return h("div", { class: "card dir-join" }, h("div", { class: "dir-tabs", role: "tablist" }, tabs.map(([id, l]) => h("button", { class: `dir-tab ${tab === id ? "on" : ""}`, role: "tab", "aria-selected": String(tab === id), type: "button", onclick: () => { tab = id; draw(); } }, l))), ...body);
  }
  function ready() {
    const c = st.conf;
    return h("div", { class: "stack" },
      h("div", { class: "card dir-flowcard" }, flow("join", 5)),
      h("div", { class: "card dir-done" }, h("div", { class: "dir-bigok" }, icon("check", 34)), h("div", {}, h("h2", {}, "Your Active Directory service is ready"), h("p", { class: "muted" }, `The domain ${c.domain} is running and has passed its security tests. Now connect your Windows and Linux computers to it. This takes about two minutes each.`))),
      h("div", { class: "dir-facts" }, [["Domain", c.domain], ["Directory server", `${c.host}.${c.domain}`], ["Address", c.ip || (st.vm && st.vm.ip) || "–"], ["Administrator", `${c.netbios}\\Administrator`]].map(([k, v]) => h("div", {}, h("small", {}, k), h("b", {}, v)))),
      h("h3", {}, "Take these steps on each computer you want to connect"), joinSteps(), joinedCard(true),
      h("div", { class: "row" }, h("button", { class: "btn primary", onclick: () => { welcomed = true; draw(); scrollTo(0, 0); } }, "Go to the dashboard"), h("span", { class: "hint" }, "You can come back to these steps any time from the dashboard.")));
  }

  // ---- dashboard -----------------------------------------------------------------------------------------------------------------------------------
  const LV = { ok: "ok", warn: "warn", high: "bad", critical: "bad", info: "info" };
  function statusCard() {
    const c = st.conf, ph = st.phase, g = st.guest || {}, counts = g.counts || {}, vm = st.vm || {};
    const label = { ready: "Your Active Directory service is ready", paused: "Access is paused: nobody can sign in", starting: "The directory server is starting…", down: "The directory server is not running" }[ph] || "";
    const kind = ph === "ready" ? (st.level === "ok" ? "ok" : st.level === "warn" ? "warn" : "bad") : ph === "paused" ? "warn" : ph === "starting" ? "info" : "bad";
    return h("div", { class: `card dir-status ${kind}` }, h("div", { class: "row" }, h("span", { class: `dot ${kind === "ok" ? "ok" : kind === "warn" ? "warn" : kind === "info" ? "lit" : "bad"}` }), h("h2", {}, label), h("span", { class: "spacer" }),
      ph === "ready" || ph === "paused" ? h("button", { class: "btn", onclick: () => act(ph === "paused" ? "Let computers sign in again." : "Stop all computers from signing in (the directory keeps running).", (pw) => api("/api/directory/pause", { admin_password: pw, paused: ph !== "paused" }), ph === "paused" ? "Access is back." : "Access paused.") }, icon(ph === "paused" ? "play" : "pause", 16), ph === "paused" ? "Allow sign-in again" : "Pause access") : null),
      st.vm && st.vm.error ? h("p", { class: "muted" }, st.vm.error) : null,
      h("div", { class: "dir-facts" }, [["Domain", c.domain], ["Server", `${c.host}.${c.domain}`], ["Address", c.ip || vm.ip || "–"], ["Users", counts.users != null ? counts.users : "–"], ["Computers joined", counts.computers != null ? counts.computers : "–"], ["Running for", vm.up ? mins(vm.uptime || 0) : "–"], ["Samba", (g.samba || "").replace(/-Ubuntu.*/, "") || "–"]].map(([k, v]) => h("div", {}, h("small", {}, k), h("b", {}, String(v))))));
  }
  function alertsCard() {
    const sec = st.security || { alerts: [] }, al = sec.alerts || [];
    const exposed = al.some((a) => /^cve:/.test(a.id));
    const rows = al.map((a) => h("li", { class: `dir-alert ${LV[a.level] || "info"} ${a.ack ? "ack" : ""}` }, icon(a.level === "info" ? "info" : "alert", 18), h("div", {}, h("b", {}, a.title, a.cve ? h("span", { class: "chip", style: { marginLeft: "8px" } }, a.cve) : null), a.detail ? h("div", { class: "muted" }, a.detail) : null, a.fix ? h("div", { class: "fix" }, a.fix) : null),
      a.ack ? h("span", { class: "hint" }, "read") : h("button", { class: "btn sm ghost", onclick: async () => { try { await api("/api/directory/ack", { id: a.id }); await load(); } catch (e) { err(e); } } }, "Mark as read")));
    return h("div", { class: "card" }, h("div", { class: "row" }, h("h3", {}, "Security alerts"), tip("Yado One watches the directory around the clock: every sign-in and every change in its audit log, risky settings, who is in the powerful groups, and Ubuntu's security lists for flaws in the programs it runs. Anything that needs your attention appears here.", "Security alerts"), h("span", { class: "spacer" }), h("span", { class: `chip ${st.level === "ok" ? "ok" : st.level === "warn" ? "warn" : "bad"}` }, st.level === "ok" ? "All clear" : st.level === "warn" ? "Needs a look" : st.level === "high" ? "Important" : "Urgent")),
      al.length ? h("ul", { class: "dir-alerts" }, rows) : h("p", { class: "muted" }, "Nothing needs your attention. Last check for known flaws: " + (sec.updates && sec.updates.checked ? fmtDate(sec.updates.checked) : "waiting for the first check") + "."),
      exposed ? note("warn", h("b", {}, "A known flaw has no fix from Ubuntu yet. "), "New flaws in directory software are published and exploited quickly. Until the fix exists, Yado One keeps the directory reachable only from the zones you chose and watches its logs for the attack's signature. The fix is installed by itself as soon as Ubuntu releases it. If this server is reachable from the Internet or from computers you do not trust, press “Pause access” until then.") : null);
  }
  function selftestCard() {
    const t = st.selftest;
    const run = async () => { try { const r = await api("/api/directory/selftest", {}); st.selftest = r; toast(r.ok ? "Everything passed." : "Some checks need a look.", r.ok ? "ok" : "error"); draw(); } catch (e) { err(e); } };
    return h("details", { class: "card dir-test", open: open.test, ontoggle: (e) => { open.test = e.target.open; } }, h("summary", {}, h("h3", {}, "Self-test"), t ? h("span", { class: `chip ${t.ok ? "ok" : "bad"}` }, t.ok ? "All passed" : "Needs a look") : h("span", { class: "chip" }, "not run yet"), t ? h("span", { class: "muted" }, ` ${fmtDate(t.at)}`) : null),
      h("p", { class: "muted" }, "Yado One really tries to sign in, asks for a Kerberos ticket, tries to read the directory without logging in (it must fail), and checks the encryption, the firewall, the time service and the password rules. It runs every 6 hours and after changes."),
      t ? h("ul", { class: "dir-checks" }, t.checks.map((c) => h("li", { class: c.ok ? "ok" : c.level === "critical" ? "bad" : "warn" }, icon(c.ok ? "check" : "x", 16), h("div", {}, h("b", {}, c.title), !c.ok && c.detail ? h("div", { class: "muted" }, c.detail) : null, !c.ok && c.fix ? h("div", { class: "fix" }, c.fix) : null)))) : null,
      h("button", { class: "btn", onclick: run }, icon("shield", 16), "Run the self-test now"));
  }
  function joinedCard(intro) {
    const list = st.joined || [];
    return h("div", { class: "card" }, h("div", { class: "row" }, h("h3", {}, "Computers that have joined"), tip("Every computer that joins appears here within a minute, with its operating system. Remove one to delete its account from the domain (for a computer that has been retired).", "Joined computers"), h("span", { class: "spacer" }), h("button", { class: "btn sm ghost", onclick: load }, icon("refresh", 14), "Refresh")),
      list.length ? h("table", { class: "dir-table" }, h("thead", {}, h("tr", {}, ["Name", "Operating system", "Joined", ""].map((x) => h("th", {}, x)))), h("tbody", {}, list.map((c) => h("tr", {}, h("td", {}, h("b", {}, c.name)), h("td", {}, c.os || "–"), h("td", {}, fmtDate(wmi(c.created))),
        h("td", {}, h("button", { class: "btn sm ghost", onclick: async () => { if (await confirmDialog({ title: `Remove ${c.name}?`, message: "Its account is deleted from the domain. The computer itself is not touched, but it can no longer sign people in with domain accounts.", confirm: "Remove", danger: true })) act("Remove this computer from the domain.", (pw) => api("/api/directory/computers/delete", { admin_password: pw, name: c.name }), "Removed."); } }, icon("trash", 14), "Remove")))))) :
        h("div", { class: "dir-empty" }, intro ? h("span", { class: "spin sm" }) : null, h("span", {}, "None yet. Do the steps above on a computer and it appears here by itself.")));
  }
  const lazy = (key, title, helpText, build) => {
    const d = h("details", { class: "card dir-lazy", open: !!open[key], ontoggle: async (e) => { open[key] = e.target.open; if (e.target.open) { await build(box, true); } } });
    const box = h("div", { class: "dir-lazybox" });
    d.append(h("summary", {}, h("h3", {}, title), helpText ? tip(helpText, title) : null), box);
    if (open[key]) build(box, false);
    return d;
  };
  async function usersBody(box) {
    clear(box).append(h("span", { class: "spin sm" }));
    let users = [], groups = [], bind = { machines: [], assignments: [] };
    try { [users, groups] = [(await api("/api/directory/users")).users, (await api("/api/directory/groups")).groups]; } catch (e) { return clear(box).append(note("bad", e.message)); }
    try { bind = await api("/api/directory/binding"); } catch { /* the list works without it */ }
    const asg = Object.fromEntries((bind.assignments || []).map((a) => [a.user.toLowerCase(), a]));
    const held = ["administrator", "krbtgt", "guest"];
    const compCell = (u) => { const a = asg[u.name.toLowerCase()]; return a ? h("span", { class: "chip", title: "The computer this person is shown when they sign in to the Yado One portal" }, icon("monitor", 13), a.vm_name,
      h("button", { class: "x", "aria-label": `Take ${a.vm_name} away from ${u.name}`, onclick: async () => { const r = await act(`Take the computer ${a.vm_name} away from ${u.name}. They are signed out of the Yado One portal.`, (p) => api("/api/directory/assign", { admin_password: p, user: u.name, vm: "" }), "Done."); if (r) refreshPeople(); } }, "×")) : h("span", { class: "hint" }, held.includes(u.name.toLowerCase()) ? "runs the domain" : "none"); };
    const nm = h("input", { class: "input", placeholder: "sign-in name, for example alice", maxlength: 20, "aria-label": "New user's sign-in name" }), pw = h("input", { class: "input", type: "password", autocomplete: "new-password", placeholder: "first password", "aria-label": "New user's password" });
    const gv = h("input", { class: "input", placeholder: "first name (optional)", "aria-label": "First name" }), sv = h("input", { class: "input", placeholder: "last name (optional)", "aria-label": "Last name" });
    const must = h("input", { type: "checkbox", checked: true });
    const add = async () => { if (!nm.value || !pw.value) return toast("Type a name and a first password.", "error"); const r = await act(`Create the user ${nm.value}.`, (a) => api("/api/directory/users", { admin_password: a, name: nm.value.trim(), password: pw.value, given: gv.value, surname: sv.value, must_change: must.checked }), "User created."); if (r) usersBody(box); };
    const mk = (u) => h("tr", { class: u.disabled ? "off" : "" }, h("td", {}, h("b", {}, u.name), u.display ? h("small", {}, u.display) : null), h("td", {}, u.locked ? h("span", { class: "chip bad" }, "locked") : u.disabled ? h("span", { class: "chip" }, "disabled") : h("span", { class: "chip ok" }, "active")),
      h("td", {}, compCell(u)),
      h("td", { class: "acts" },
        h("button", { class: "btn sm ghost", onclick: async () => { const p = await passwordModal(`New password for ${u.name}.`); if (p) { const r = await act(`Change ${u.name}'s password.`, (a) => api("/api/directory/users/password", { admin_password: a, name: u.name, password: p, must_change: false }), "Password changed."); if (r) usersBody(box); } } }, icon("key", 14), "Password"),
        u.name.toLowerCase() === "administrator" ? null : h("button", { class: "btn sm ghost", onclick: async () => { const r = await act(`${u.disabled ? "Enable" : "Disable"} ${u.name}.`, (a) => api("/api/directory/users/state", { admin_password: a, name: u.name, enable: !!u.disabled }), u.disabled ? "Enabled." : "Disabled."); if (r) usersBody(box); } }, u.disabled ? "Enable" : "Disable"),
        u.name.toLowerCase() === "administrator" || u.name.toLowerCase() === "krbtgt" || u.name.toLowerCase() === "guest" ? null : h("button", { class: "btn sm ghost", onclick: async () => { if (await confirmDialog({ title: `Delete ${u.name}?`, message: "The account is removed from the domain for good.", confirm: "Delete", danger: true })) { const r = await act(`Delete ${u.name}.`, (a) => api("/api/directory/users/delete", { admin_password: a, name: u.name }), "Deleted."); if (r) usersBody(box); } } }, icon("trash", 14))));
    function giveBlock() {
      const bound = (bind.machines || []).filter((m) => m.bound);
      const who = users.filter((u) => !u.disabled && !held.includes(u.name.toLowerCase()));
      const head = h("b", {}, "Give a user a computer", tip("Only a computer of the domain can be given to a domain user, and only a domain user can be given one. When the person signs in to the Yado One portal with their domain name and password, this is the computer they are shown, and they sign in to the domain on it. One computer each: giving a new one replaces the old. The people who run Yado One reach every computer from the admin console and use a domain administrator account on it.", "Give a computer"));
      if (!bound.length) return h("div", { class: "dir-add" }, head, note("info", "No machine is a computer of the domain yet. Join one to the domain (the steps are on the Directory tab): it is bound by itself when its Yado One name is the computer's name. If the names differ, bind it by hand in the list below."));
      if (!who.length) return h("div", { class: "dir-add" }, head, note("info", "Add a domain user first, then give them a computer here."));
      const gu = h("select", { class: "input", "aria-label": "Domain user" }, who.map((u) => h("option", { value: u.name }, u.display ? `${u.name} (${u.display})` : u.name)));
      const gm = h("select", { class: "input", "aria-label": "Computer of the domain" }, bound.map((m) => h("option", { value: m.id }, m.name === m.bound ? m.name : `${m.name} (${m.bound})`)));
      const go = async () => { const nm = gm.options[gm.selectedIndex].textContent; const r = await act(`Give ${gu.value} the computer ${nm}.`, (p) => api("/api/directory/assign", { admin_password: p, user: gu.value, vm: gm.value }), `${gu.value} is shown ${nm} when they sign in to the portal.`); if (r) refreshPeople(); };
      return h("div", { class: "dir-add" }, head, h("div", { class: "row" }, gu, h("span", { class: "hint" }, "gets"), gm, h("button", { class: "btn primary", onclick: go }, icon("monitor", 15), "Give computer")));
    }
    const gsel = h("select", { class: "input", "aria-label": "Group" }, groups.filter((g) => !g.builtin || /admins|users|operators/i.test(g.name)).map((g) => h("option", { value: g.name }, `${g.name} (${g.members})`)));
    const gmem = h("div", { class: "dir-members" });
    const showMem = async () => { clear(gmem).append(h("span", { class: "spin sm" })); try { const m = (await api(`/api/directory/groups/${encodeURIComponent(gsel.value)}/members`)).members; clear(gmem).append(...(m.length ? m.map((x) => h("span", { class: "chip" }, x, h("button", { class: "x", "aria-label": `Remove ${x} from ${gsel.value}`, onclick: async () => { const r = await act(`Remove ${x} from ${gsel.value}.`, (a) => api("/api/directory/groups/member", { admin_password: a, group: gsel.value, member: x, add: false }), "Removed from the group."); if (r) showMem(); } }, "×"))) : [h("span", { class: "muted" }, "Nobody yet.")]), (() => { const i = h("input", { class: "input", placeholder: "add a user to this group", maxlength: 20, style: { maxWidth: "220px" }, "aria-label": "User to add" }); return h("span", { class: "row" }, i, h("button", { class: "btn sm", onclick: async () => { if (!i.value) return; const r = await act(`Add ${i.value} to ${gsel.value}.`, (a) => api("/api/directory/groups/member", { admin_password: a, group: gsel.value, member: i.value.trim(), add: true }), "Added to the group."); if (r) showMem(); } }, "Add")); })()); } catch (e) { clear(gmem).append(note("bad", e.message)); } };
    gsel.onchange = showMem;
    const ng = h("input", { class: "input", placeholder: "new group name", maxlength: 60, style: { maxWidth: "220px" }, "aria-label": "New group name" });
    clear(box).append(
      h("table", { class: "dir-table" }, h("thead", {}, h("tr", {}, ["User", "State", "Computer", ""].map((x) => h("th", {}, x)))), h("tbody", {}, users.map(mk))),
      giveBlock(),
      h("div", { class: "dir-add" }, h("b", {}, "Add a user"), h("div", { class: "dir-grid" }, nm, pw, gv, sv), h("label", { class: "row" }, must, h("span", {}, "Ask them to choose their own password at first sign-in"), tip("The first password you type is only for the first sign-in; the person is asked to replace it straight away.", "First sign-in")), h("div", {}, h("button", { class: "btn primary", onclick: add }, icon("plus", 16), "Add user"))),
      h("div", { class: "dir-add" }, h("b", {}, "Groups"), h("div", { class: "row" }, gsel, h("span", { class: "hint" }, "Choose a group to see and change who is in it."), h("span", { class: "spacer" }), ng, h("button", { class: "btn sm", onclick: async () => { if (!ng.value) return; const r = await act(`Create the group ${ng.value}.`, (a) => api("/api/directory/groups", { admin_password: a, group: ng.value.trim() }), "Group created."); if (r) usersBody(box); } }, "New group")), gmem));
    showMem();
  }
  function updatesCard() {
    const im = st.image || {}, sec = st.security || {}, u = sec.updates || {}, b = st.build || {}, c = st.conf;
    const build = () => act("Build a newer system disc for the directory server. This takes 10 to 25 minutes and does not interrupt it.", (pw) => api("/api/directory/build", { admin_password: pw }), "The build has started.");
    const upd = () => act("Switch the directory to the newer system. It restarts for a minute or two and is tested; if it fails, the old one comes back.", (pw) => api("/api/directory/update", { admin_password: pw }));
    const setOpt = (o) => act("Change the update settings.", (pw) => api("/api/directory/options", { admin_password: pw, ...o }), "Saved.");
    return h("div", { class: "card" }, h("div", { class: "row" }, h("h3", {}, "Updates"), tip("The directory server runs from a read-only system disc made from Ubuntu's own packages. To update it, Yado One builds a new disc, saves a restore point of the data, switches over, tests the result, and goes back automatically if the test fails.", "Updates")),
      h("div", { class: "dir-facts" }, [["System built", im.built ? fmtDate(Date.parse(im.built) / 1000) : "–"], ["Samba", (im.samba || "").replace(/^\d+:/, "").replace(/\+dfsg.*/, "")], ["Updates waiting", u.count != null ? u.count : "–"], ["Security updates", u.security_count != null ? u.security_count : "–"]].map(([k, v]) => h("div", {}, h("small", {}, k), h("b", {}, String(v))))),
      b.state === "running" ? note("info", h("b", {}, "Building a newer system disc… "), b.step || "") : null, b.state === "failed" ? note("warn", b.message) : null,
      im.newer ? note("info", "A newer system disc is ready (built " + fmtDate(Date.parse(im.newer_built) / 1000) + ").") : null, u.error ? note("warn", u.error) : null,
      h("div", { class: "row" }, im.newer ? h("button", { class: "btn primary", onclick: upd }, icon("download", 16), "Switch to the newer system") : null, h("button", { class: "btn", disabled: b.state === "running", onclick: build }, icon("refresh", 16), "Build a new system disc"),
        h("label", { class: "row" }, h("input", { type: "checkbox", checked: c.auto_update, onchange: (e) => setOpt({ auto_update: e.target.checked }) }), h("span", {}, `Install fixes by themselves (at ${c.window})`))));
  }
  function snapsCard() {
    const list = st.snapshots || [];
    return h("details", { class: "card dir-lazy", open: open.snaps, ontoggle: (e) => { open.snaps = e.target.open; } }, h("summary", {}, h("h3", {}, "Restore points"), tip("The directory's disk can be put back to how it was at an earlier moment, like restore points of a machine. One is saved every day and before every update. Putting one back restarts the directory and undoes every change made since.", "Restore points")),
      list.length ? h("ul", { class: "dir-snaps" }, list.map((s) => h("li", {}, h("span", {}, fmtDate(s.at)), h("span", { class: "chip" }, { auto: "daily", manual: "saved by you", "pre-patch": "before an update" }[s.kind] || s.kind), h("span", { class: "spacer" }),
        h("button", { class: "btn sm ghost", onclick: async () => { if (await confirmDialog({ title: "Go back to this moment?", message: `Everything changed in the directory after ${fmtDate(s.at)} is undone: new users, password changes, computers that joined. The directory restarts.`, confirm: "Go back", danger: true })) act("Put the directory's data back to this restore point.", (pw) => api("/api/directory/snapshots/restore", { admin_password: pw, id: s.id })); } }, "Go back to this")))) : h("p", { class: "muted" }, "No restore point yet. The first one is made within a day."),
      h("button", { class: "btn", onclick: () => act("Save a restore point of the directory now.", (pw) => api("/api/directory/snapshots", { admin_password: pw }), "Saved.") }, icon("rewind", 16), "Save one now"));
  }
  function adminCard() {
    const c = st.conf, pol = c.policy;
    return h("details", { class: "card dir-lazy", open: open.admin, ontoggle: (e) => { open.admin = e.target.open; } }, h("summary", {}, h("h3", {}, "Administrator and hardening")),
      h("div", { class: "dir-actions" },
        h("div", {}, h("b", {}, "Reset the Administrator password"), h("p", { class: "muted" }, "Use this if the password was lost, or someone who knew it left."), h("button", { class: "btn", onclick: async () => { const p = await passwordModal(`Type the new Administrator password (at least ${pol.min_len} characters).`); if (p) act("Reset the Administrator password.", (pw) => api("/api/directory/administrator", { admin_password: pw, password: p }), "The Administrator password was changed."); } }, icon("key", 16), "Reset password")),
        h("div", {}, h("b", {}, "Renew the ticket-signing key"), tip("Every sign-in ticket in the domain is signed with one key (the “krbtgt” account). If it ever leaked, tickets could be forged for years. Renewing it twice makes every old ticket useless. Do it once a year, or at once after a suspected break-in. People may be asked to sign in again.", "Ticket-signing key"), h("p", { class: "muted" }, "Recommended once a year."), h("button", { class: "btn", onclick: async () => { if (await confirmDialog({ title: "Renew the ticket-signing key?", message: "Everyone's sign-in tickets stop working. People sign in again, which is automatic for most programs. Do this at a quiet time.", confirm: "Renew" })) act("Renew the ticket-signing key.", (pw) => api("/api/directory/krbtgt", { admin_password: pw }), "Renewed."); } }, icon("refresh", 16), "Renew now")),
        h("div", {}, h("b", {}, "Powerful groups"), tip("Domain Admins, Enterprise Admins, Schema Admins and Administrators can do anything. Yado One remembers who is in them and raises an alarm if someone is added by any other way than this page. If you changed them with the Windows tools on purpose, accept the change here.", "Powerful groups"), h("p", { class: "muted" }, "Accept who is in them now as correct."), h("button", { class: "btn", onclick: () => act("Accept the current members of the powerful groups.", (pw) => api("/api/directory/groups/accept", { admin_password: pw }), "Accepted.") }, icon("check", 16), "Accept as correct"))));
  }
  function dangerCard() {
    return h("details", { class: "card dir-lazy danger", open: open.off, ontoggle: (e) => { open.off = e.target.open; } }, h("summary", {}, h("h3", {}, "Switch off or remove")),
      h("p", { class: "muted" }, "Switching it off stops the directory server and closes its network zone. Joined computers keep working for people who signed in before (cached), but nobody new can sign in."),
      h("div", { class: "row" }, h("button", { class: "btn", onclick: async () => { if (await confirmDialog({ title: "Switch the directory off?", message: "Computers cannot sign in with domain accounts until you turn it back on. Its data is kept, encrypted.", confirm: "Switch off" })) act("Switch the directory off and keep its data.", (pw) => api("/api/directory/off", { admin_password: pw, delete_data: false, confirm: "" }), "Switched off."); } }, icon("power", 16), "Switch off, keep the data"),
        h("button", { class: "btn danger", onclick: () => wipe() }, icon("trash", 16), "Delete it and all its data")));
  }
  async function wipe() {
    const dom = (st.conf && st.conf.domain) || (st.kept && st.kept.domain) || "";
    const inp = h("input", { class: "input", autocomplete: "off", spellcheck: "false", placeholder: dom, "aria-label": "Type the domain name to confirm" });
    const m = modal({ title: "Delete the directory for good?", kind: "danger", body: [h("p", { class: "muted", style: { marginBottom: "10px" } }, "Every user, group and computer account in the domain is deleted and cannot be brought back. Computers that joined can no longer sign people in with domain accounts."), h("p", { style: { marginBottom: "6px" } }, `Type ${dom} to confirm.`), inp],
      actions: [{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Delete everything", kind: "danger", value: "yes", icon: "trash", close: false, onclick: async (e, mm) => { if (inp.value.trim().toLowerCase() !== dom.toLowerCase()) { toast("The name does not match.", "error"); return false; } mm.close("yes"); } }] });
    m.done.then(async (v) => { if (v !== "yes") return; const r = await act("Delete the directory and all its data.", (pw) => api("/api/directory/off", { admin_password: pw, delete_data: true, confirm: inp.value.trim() }), "Deleted."); if (r) { view = "check"; justMade = false; welcomed = false; } });
  }
  /** The dashboard is built once and its live parts are refreshed in place when they change, so a form being typed in, or a card being read, is never torn down by the page's own polling. */
  async function bindingBody(box) {
    clear(box).append(h("span", { class: "spin sm" }));
    let b; try { b = await api("/api/directory/binding"); } catch (e) { return clear(box).append(note("bad", e.message)); }
    const taken = new Set(b.machines.filter((m) => m.bound).map((m) => m.bound.toLowerCase()));
    const free = (b.joined || []).filter((c) => !taken.has(c.name.toLowerCase()));
    const row = (m) => {
      let cell, act_;
      if (m.private) { cell = h("span", { class: "hint" }, "Private to a person: it cannot be a computer of the domain"); act_ = null; }
      else if (m.bound) {
        cell = h("span", {}, h("span", { class: "chip ok" }, icon("check", 13), m.bound), m.auto ? h("small", { class: "hint" }, " found by its name") : null, m.users.length ? h("small", { class: "hint" }, ` · for ${m.users.join(", ")}`) : null);
        act_ = h("button", { class: "btn sm ghost", onclick: async () => { if (await confirmDialog({ title: `Stop treating ${m.name} as ${m.bound}?`, message: m.users.length ? `${m.users.join(", ")} will lose this computer and be signed out of the Yado One portal. The machine itself is not touched.` : "The machine itself is not touched. It can be bound again later.", confirm: "Unbind", danger: true })) { const r = await act(`Unbind ${m.name} from ${m.bound}.`, (p) => api("/api/directory/binding/unbind", { admin_password: p, vm: m.id }), "Unbound."); if (r) refreshPeople(); } } }, "Unbind");
      } else if (!free.length) { cell = h("span", { class: "hint" }, "Not joined to the domain"); act_ = null; }
      else {
        const sel = h("select", { class: "input", style: { maxWidth: "200px" }, "aria-label": `Computer for ${m.name}` }, [h("option", { value: "" }, m.suggest ? `${m.suggest} (same name)` : "Choose the computer…"), ...free.filter((c) => c.name !== m.suggest).map((c) => h("option", { value: c.name }, c.name))]);
        if (m.suggest) sel.value = ""; cell = sel;
        act_ = h("button", { class: "btn sm", onclick: async () => { const comp = sel.value || m.suggest; if (!comp) return toast("Choose the computer this machine is.", "error"); const r = await act(`Treat ${m.name} as the domain computer ${comp}.`, (p) => api("/api/directory/binding/bind", { admin_password: p, vm: m.id, computer: comp }), `${m.name} is the domain computer ${comp}.`); if (r) refreshPeople(); } }, "Bind");
      }
      return h("tr", {}, h("td", {}, h("b", {}, m.name)), h("td", {}, cell), h("td", { class: "acts" }, act_));
    };
    clear(box).append(b.machines.length ? h("table", { class: "dir-table" }, h("thead", {}, h("tr", {}, ["Machine", "Computer of the domain", ""].map((x) => h("th", {}, x)))), h("tbody", {}, b.machines.map(row)))
      : h("div", { class: "dir-empty" }, h("span", {}, "There are no machines yet.")));
  }
  /** The Users and groups tab. The directory's own part only exists while the directory runs; local accounts are always here, with or without a directory. */
  function peoplePanel() {
    if (!pp) {
      pp = { el: h("div", { class: "stack", style: { gap: "20px" } }), dom: h("div", { class: "stack", style: { gap: "20px" } }), loc: h("div") };
      pp.el.append(pp.dom, pp.loc);
      import("./dirlocal.js").then((m) => { if (!dead && !localApi) localApi = m.mountLocal(pp.loc); }).catch((e) => pp.loc.append(note("bad", e.message)));
    }
    const live = st.phase === "ready" || st.phase === "paused";
    if ((live ? "live" : "none") !== ppKey) {
      ppKey = live ? "live" : "none"; clear(pp.dom);
      if (live) {
        const ub = h("div"), bb = h("div");
        pp.dom.append(h("div", { class: "card" }, h("div", { class: "row" }, h("h2", {}, "Domain users and groups"), tip("The people (and groups of people) who can sign in to computers in the domain. Add, disable or remove them here, or use the Windows administration tools: both work on the same directory. A domain user can also sign in to the Yado One portal, where they are shown the computer you give them.", "Domain users")), ub),
          h("div", { class: "card" }, h("div", { class: "row" }, h("h2", {}, "Computers of the domain"), tip("A machine is a computer of the domain when it has joined it. Yado One binds it by itself when the machine's name is the joined computer's name; bind one by hand if the names differ. A computer of the domain can only be given to domain users, never to a local account.", "Computers of the domain")), bb));
        refreshPeople = () => { usersBody(ub); bindingBody(bb); };           // binding a computer changes what the give-a-computer box offers, and the other way round
        refreshPeople();
      } else pp.dom.append(h("div", { class: "card" }, h("h2", {}, "Domain users"), note("info", "Domain users, and the computers they are given, appear here once your directory is running. ", h("button", { class: "btn sm", type: "button", onclick: () => { section = "dir"; draw(); } }, "Set up the directory")), h("p", { class: "hint" }, "Local accounts, below, work without a directory.")));
    }
    return pp.el;
  }
  function paintPeople() {
    clear(top).append(head());
    const p = peoplePanel();
    if (el.childNodes.length !== 2 || el.childNodes[0] !== top || el.childNodes[1] !== p) el.replaceChildren(top, p);       // not touched when it is already in place: a field being typed in keeps its cursor
  }
  /** The Policy tab: Group Policy for the domain's computers. It needs the running directory; before that there is only a pointer back to the set-up. */
  function paintPolicy() {
    clear(top).append(head());
    const live = st.phase === "ready" || st.phase === "paused";
    if ((live ? "live" : "none") !== polKey || !pol) {
      polKey = live ? "live" : "none";
      if (pol && pol.api) pol.api.destroy();
      pol = { el: h("div", { class: "stack", style: { gap: "20px" } }), api: null };
      if (live) import("./dirpolicy.js").then((m) => { if (!dead && pol && pol && !pol.api) pol.api = m.mountPolicy(pol.el, { goDirectory: () => { section = "dir"; draw(); scrollTo(0, 0); } }); }).catch((e) => pol.el.append(note("bad", e.message)));
      else pol.el.append(h("div", { class: "card" }, h("h2", {}, "Directory Services Policy"), note("info", "Policies are rules for the computers of the domain. They can be made here once your directory is running. ", h("button", { class: "btn sm", type: "button", onclick: () => { section = "dir"; draw(); } }, "Set up the directory"))));
    }
    if (el.childNodes.length !== 2 || el.childNodes[0] !== top || el.childNodes[1] !== pol.el) el.replaceChildren(top, pol.el);
  }
  /** Advanced Services: DNS, auditing and the other less-common corners of Active Directory, each its own wizard. Needs the running directory first. */
  function paintAdvanced() {
    clear(top).append(head());
    const live = st.phase === "ready" || st.phase === "paused";
    if ((live ? "live" : "none") !== advKey || !adv) {
      advKey = live ? "live" : "none";
      if (adv && adv.api) adv.api.destroy();
      adv = { el: h("div", { class: "stack", style: { gap: "20px" } }), api: null };
      if (live) import("./diradvanced.js").then((m) => { if (!dead && adv && !adv.api) adv.api = m.mountAdvanced(adv.el, { goDirectory: () => { section = "dir"; draw(); scrollTo(0, 0); } }); }).catch((e) => adv.el.append(note("bad", e.message)));
      else adv.el.append(h("div", { class: "card" }, h("h2", {}, "Advanced Services"), note("info", "These are the more specialised corners of Active Directory — DNS, auditing and more. They can be used here once your directory is running. ", h("button", { class: "btn sm", type: "button", onclick: () => { section = "dir"; draw(); } }, "Set up the directory"))));
    }
    if (el.childNodes.length !== 2 || el.childNodes[0] !== top || el.childNodes[1] !== adv.el) el.replaceChildren(top, adv.el);
  }
  /** Terminal: Bash and PowerShell windows for the directory, with ready-made maintenance commands. Needs the running directory first. */
  function paintTerminal() {
    clear(top).append(head());
    const live = st.phase === "ready" || st.phase === "paused";
    if ((live ? "live" : "none") !== termKey || !term) {
      termKey = live ? "live" : "none";
      if (term && term.api) term.api.destroy();
      term = { el: h("div", { class: "stack", style: { gap: "20px" } }), api: null };
      if (live) import("./dirshell.js").then((m) => { if (!dead && term && !term.api) term.api = m.mountShell(term.el); }).catch((e) => term.el.append(note("bad", e.message)));
      else term.el.append(h("div", { class: "card" }, h("h2", {}, "Terminal"), note("info", "The terminal can be used once your directory is running. ", h("button", { class: "btn sm", type: "button", onclick: () => { section = "dir"; draw(); } }, "Set up the directory"))));
    }
    if (el.childNodes.length !== 2 || el.childNodes[0] !== top || el.childNodes[1] !== term.el) el.replaceChildren(top, term.el);
  }
  function dashboard() {
    if (!dash) {
      const slots = {};
      const mk = (name, build, key) => { const el = h("div", { class: "dir-slot" }); slots[name] = { el, build, key, last: null }; return el; };
      const root = h("div", { class: "stack" },
        mk("status", statusCard, () => JSON.stringify([st.phase, st.level, st.conf, st.guest, st.vm && [st.vm.up, st.vm.ip, st.vm.error, Math.floor((st.vm.uptime || 0) / 60)]])),
        mk("alerts", alertsCard, () => JSON.stringify([st.security, st.level])),
        h("h3", { class: "dir-h" }, "Connect a computer"),
        mk("join", joinSteps, () => JSON.stringify([tab, st.join, st.conf && st.conf.client_zones])),
        mk("joined", () => joinedCard(false), () => JSON.stringify(st.joined)),
        mk("test", selftestCard, () => JSON.stringify(st.selftest)),
        mk("updates", updatesCard, () => JSON.stringify([st.image, st.build, st.security && st.security.updates, st.conf && [st.conf.auto_update, st.conf.window]])),
        h("div", { class: "card row" }, icon("user", 20), h("div", { style: { flex: 1 } }, h("b", {}, "Users, groups and computers"), h("p", { class: "muted" }, "Add domain users, give them a computer, and manage local accounts on the Users and groups tab.")), h("button", { class: "btn", onclick: () => { section = "people"; draw(); scrollTo(0, 0); } }, "Open Users and groups")),
        mk("snaps", snapsCard, () => JSON.stringify(st.snapshots)), adminCard(), dangerCard());
      dash = { root, slots };
    }
    for (const sl of Object.values(dash.slots)) { const k = sl.key(); if (k !== sl.last) { sl.last = k; clear(sl.el).append(sl.build()); } }
    return dash.root;
  }

  load();
  return { el, update() { /* the page polls on its own */ }, destroy() { dead = true; clearTimeout(timer); clearTimeout(nameTimer); if (tourApi) tourApi.destroy(); if (localApi) localApi.destroy(); if (pol && pol.api) pol.api.destroy(); if (adv && adv.api) adv.api.destroy(); if (term && term.api) term.api.destroy(); } };
}
