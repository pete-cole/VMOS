import { $, h, icon, mark, clear, toast, modal, confirmDialog } from "./dom.js";
import { api } from "./api.js";

const root = $("#root");
let view = "", timer = null, tick = null, secure = true;
let rfb = null, up = false, shown = null, gen = 0, fit = true;
let last = null, idleLeft = 0, lastPing = 0, ui = null;

const fmtMem = (mb) => `${(mb / 1024).toFixed(mb % 1024 ? 1 : 0)} GB`;
const mmss = (s) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;

/* ---------- plumbing ---------- */
function stopAll() { clearInterval(timer); clearInterval(tick); timer = tick = null; teardown(); }
function teardown() { gen++; if (rfb && up) { try { rfb.disconnect(); } catch { /* closed */ } } rfb = null; up = false; shown = null; }

async function boot() {
  stopAll(); view = "";
  let info;
  try { info = await api("/api/portal/info"); } catch (e) { return fatal(e.message); }
  secure = info.secure;
  if (!info.open) return sealed();
  try { render(await api("/api/portal/me")); } catch (e) { if (e.status === 401) return login(); fatal(e.message); }
}
async function poll() {
  try { render(await api("/api/portal/me")); }
  catch (e) { if (e.status === 401) { toast("You were signed out.", "info"); boot(); } else if (e.status === 0) { /* server restarting: keep trying */ } }
}
function render(st) {
  last = st;
  if (st.locked) return locked(st.user.name);
  app(st);
}
function card(...kids) { clear(root).append(h("div", { class: "lockcard" }, h("div", { style: { display: "grid", placeItems: "center", marginBottom: "18px" } }, mark(64, 4)), ...kids)); }
function fatal(msg) { stopAll(); card(h("h1", {}, "Can't reach VMOS"), h("p", { class: "muted", style: { margin: "8px 0 18px" } }, msg), h("button", { class: "btn primary", onclick: boot }, icon("refresh", 17), "Try again")); }

/* ---------- sealed, sign in, locked ---------- */
function sealed() {
  view = "sealed"; stopAll();
  card(h("h1", {}, "Not open yet"), h("p", { class: "muted", style: { margin: "8px 0 20px" } }, "This system is sealed. The person who runs it needs to unlock it before anyone can sign in."),
    h("button", { class: "btn primary", onclick: boot }, icon("refresh", 17), "Check again"));
  timer = setInterval(async () => { try { if ((await api("/api/portal/info")).open) boot(); } catch { /* keep waiting */ } }, 5000);
}
function login() {
  view = "login"; stopAll();
  const err = h("div", { class: "err", role: "alert" }), btn = h("button", { class: "btn primary block", type: "submit" }, icon("arrow", 18), "Sign in");
  const name = h("input", { class: "input", autocomplete: "username", "aria-label": "User name", autofocus: true, style: { height: "48px" } });
  const pw = h("input", { class: "input", type: "password", autocomplete: "current-password", "aria-label": "Password", style: { height: "48px" } });
  const form = h("form", { onsubmit: async (e) => {
    e.preventDefault(); if (!name.value || !pw.value) return; btn.disabled = true; err.textContent = "";
    try { render(await api("/api/portal/login", { name: name.value, password: pw.value })); pw.value = ""; }
    catch (er) { err.textContent = er.message; form.classList.remove("shake"); void form.offsetWidth; form.classList.add("shake"); btn.disabled = false; pw.select(); }
  } }, h("div", { class: "field", style: { textAlign: "left" } }, h("label", {}, "User name"), name), h("div", { class: "field", style: { textAlign: "left" } }, h("label", {}, "Password"), pw), btn, err);
  card(h("h1", {}, "Sign in"), h("p", { class: "muted", style: { margin: "6px 0 22px" } }, "You will land on your own machine."), form,
    !secure ? h("div", { class: "chip warn", style: { marginTop: "18px", whiteSpace: "normal", textAlign: "left", borderRadius: "14px", padding: "10px 12px" } }, icon("alert", 15), "This connection isn't encrypted. Don't type your password until your administrator gives you an https:// address.") : null);
  setTimeout(() => name.focus(), 30);
}
function locked(who) {
  if (view === "locked") return;
  stopAll(); view = "locked";
  const err = h("div", { class: "err", role: "alert" }), btn = h("button", { class: "btn primary block", type: "submit" }, icon("unlock", 18), "Unlock");
  const pw = h("input", { class: "input", type: "password", autocomplete: "current-password", "aria-label": "Password", style: { height: "52px", fontSize: "17px", textAlign: "center" } });
  const form = h("form", { onsubmit: async (e) => {
    e.preventDefault(); if (!pw.value) return; btn.disabled = true; err.textContent = "";
    try { const st = await api("/api/portal/unlock", { password: pw.value }); pw.value = ""; view = ""; render(st); }
    catch (er) { err.textContent = er.status === 401 && /sign in/i.test(er.message) ? "Your session ended. Please sign in again." : er.message; if (er.status === 401 && /sign in/i.test(er.message)) return setTimeout(boot, 1200); btn.disabled = false; pw.select(); }
  } }, h("div", { class: "field" }, pw), btn, err);
  card(h("h1", {}, "Locked"), h("p", { class: "muted", style: { margin: "6px 0 22px" } }, `${who}, your machine is frozen exactly as you left it. Type your password to carry on.`), form,
    h("button", { class: "btn ghost", style: { marginTop: "14px" }, onclick: signOut }, "Sign out instead"));
  setTimeout(() => pw.focus(), 30);
  timer = setInterval(async () => { try { const st = await api("/api/portal/me"); if (!st.locked) { view = ""; render(st); } } catch (e) { if (e.status === 401) boot(); } }, 5000);
}

/* ---------- the signed-in page ---------- */
async function signOut() {
  if (!(await confirmDialog({ title: "Sign out?", message: "Your machine is frozen exactly as it is and its key is forgotten. Next time you sign in, it picks up where you left off.", confirm: "Sign out" }))) return;
  try { await api("/api/portal/logout", {}); } catch { /* already out */ }
  boot();
}
async function lockNow() { try { await api("/api/portal/lock", {}); } catch { /* ignore */ } view = ""; teardown(); locked(last?.user?.name || "You"); }
function changePassword() {
  const o = h("input", { class: "input", type: "password", autocomplete: "current-password", "aria-label": "Current password" }), n = h("input", { class: "input", type: "password", autocomplete: "new-password", "aria-label": "New password" });
  const m = modal({ title: "Change your password", body: [h("div", { class: "field" }, h("label", {}, "Current password"), o), h("div", { class: "field" }, h("label", {}, "New password"), n),
    h("p", { class: "hint" }, "At least 12 characters with upper and lower case, a digit and a symbol. Your machine's key stays yours: nothing is lost by changing it.")],
    actions: [{ label: "Cancel", kind: "ghost" }, { label: "Change password", kind: "primary", close: false, onclick: async () => { try { await api("/api/portal/password", { old_password: o.value, new_password: n.value }); m.close("ok"); toast("Password changed.", "ok"); } catch (e) { toast(e.message, "error"); } } }] });
}
function activity() { const t = Date.now(); if (view === "app" && t - lastPing > 15000) { lastPing = t; api("/api/portal/active", {}).catch(() => {}); } }
for (const ev of ["keydown", "pointerdown", "pointermove", "wheel", "touchstart"]) addEventListener(ev, activity, { capture: true, passive: true });

function app(st) {
  if (view !== "app") {
    stopAll(); view = "app"; lastPing = 0;
    const idle = h("span", { class: "chip", title: "Your machine freezes if you stop typing for a while" }), nm = h("span", {});
    const main = h("div", { class: "pmain" });
    ui = { idle, main, nm, key: "" };
    clear(root).append(h("div", { class: "pshell" }, h("header", { class: "ptop" }, h("div", { class: "brand", style: { padding: 0 } }, mark(28, 4), h("span", {}, "VMOS")), h("span", { class: "spacer" }), idle,
      h("span", { class: "chip" }, icon("user", 14), nm),
      h("button", { class: "btn sm", onclick: changePassword }, icon("key", 15), "Password"), h("button", { class: "btn sm", onclick: lockNow }, icon("lock", 15), "Lock"), h("button", { class: "btn sm", onclick: signOut }, "Sign out")), main));
    timer = setInterval(poll, 2500);
    tick = setInterval(() => { idleLeft = Math.max(0, idleLeft - 1); paintIdle(); }, 1000);
  }
  ui.nm.textContent = st.user.name; idleLeft = st.idle_left; paintIdle();
  if (st.awake) return console_(st);
  if (shown) teardown();
  const key = JSON.stringify([st.machines, st.waiting, st.note, st.pool]);
  if (key === ui.key) return;
  ui.key = key; list(st);
}
function paintIdle() {
  if (!ui) return;
  ui.idle.className = `chip ${idleLeft < 60 ? "warn" : ""}`;
  clear(ui.idle).append(icon("clock", 14), idleLeft < 120 ? `Locks in ${mmss(idleLeft)}` : `Locks after ${Math.round((last?.idle_s || 600) / 60)} min idle`);
}

function list(st) {
  const body = [h("div", { class: "page-head" }, h("div", {}, h("h1", {}, `Hello, ${st.user.name}`), h("p", {}, st.machines.length ? "Your machine is private to you. Wake it and its screen appears here." : "Nothing is assigned to you yet. Ask the person who runs this system to set up a machine for you.")))];
  if (st.note) body.push(h("div", { class: "chip warn", style: { whiteSpace: "normal", borderRadius: "14px", padding: "10px 12px", marginBottom: "16px" } }, icon("alert", 15), st.note));
  if (st.waiting) {
    const n = st.waiting.ahead;
    body.push(h("div", { class: "card", style: { marginBottom: "16px" } }, h("div", { class: "row" }, h("div", { class: "spin" }), h("div", { style: { flex: 1 } }, h("b", {}, "Waiting for the next free slot"),
      h("p", { class: "muted" }, `This system can keep one machine awake at a time. ${n ? `${n} ${n === 1 ? "person is" : "people are"} ahead of you.` : "You are next."} Your machine wakes by itself the moment it's free; you can leave this page open.`)),
      h("button", { class: "btn", onclick: async () => { try { render(await api("/api/portal/cancel", {})); } catch (e) { toast(e.message, "error"); } } }, "Stop waiting"))));
  }
  const grid = h("div", { class: "grid gauto" });
  for (const m of st.machines) {
    const chip = m.state === "asleep" ? h("span", { class: "chip ice" }, h("span", { class: "dot ice" }), "Frozen, ready to resume") : h("span", { class: "chip" }, h("span", { class: "dot" }), "Off");
    const waitingHere = st.waiting && st.waiting.vm === m.id;
    grid.append(h("div", { class: "card" }, h("div", { class: "row", style: { flexWrap: "nowrap" } }, icon("monitor", 22), h("h3", { style: { flex: 1 } }, m.name), chip),
      h("p", { class: "hint", style: { margin: "8px 0 14px" } }, `${m.cpus} CPU${m.cpus > 1 ? "s" : ""} · ${fmtMem(m.mem_mb)} memory`),
      h("button", { class: "btn primary block", disabled: !!waitingHere, onclick: () => wake(m) }, icon("play", 16), waitingHere ? "In line…" : m.state === "asleep" ? "Resume" : "Start")));
  }
  body.push(grid);
  clear(ui.main).append(...body);
}
async function wake(m) {
  try { const st = await api("/api/portal/enter", { vm: m.id }); ui.key = ""; render(st); } catch (e) { toast(e.message, "error"); }
}

/* ---------- the screen ---------- */
async function console_(st) {
  const m = st.machines.find((x) => x.id === st.awake);
  if (shown === st.awake) return;
  teardown(); shown = st.awake; ui.key = ""; const my = gen;
  const cover = h("div", { class: "cover" }, h("div", {}, h("div", { class: "spin" }), h("p", { style: { marginTop: "12px" } }, "Connecting to your screen…")));
  const screen = h("div", { "aria-label": `${m ? m.name : "Your machine"} screen` });
  const box = h("div", { class: "screenbox" }, screen, cover);
  const tool = h("div", { class: "ctool" }, h("b", {}, m ? m.name : "Your machine"), h("span", { class: "spacer" }),
    h("button", { class: "btn sm", onclick: () => rfb && up && rfb.sendCtrlAltDel() }, icon("keyboard", 16), "Ctrl+Alt+Del"),
    h("button", { class: "btn sm", onclick: (e) => { fit = !fit; if (rfb && up) { rfb.scaleViewport = fit; rfb.clipViewport = !fit; rfb.dragViewport = !fit; } e.currentTarget.lastChild.textContent = fit ? "Fit to window" : "Actual size"; } }, icon("max", 16), "Fit to window"),
    h("button", { class: "btn sm", onclick: () => box.requestFullscreen && box.requestFullscreen() }, icon("max", 16), "Full screen"),
    h("button", { class: "btn sm", onclick: pasteDialog }, icon("clip", 16), "Paste text"));
  clear(ui.main).append(h("div", { class: "cwrap pcon" }, tool, box));
  function pasteDialog() {
    const t = h("textarea", { class: "input", placeholder: "Text to put on your machine's clipboard" });
    modal({ title: "Paste text into your machine", body: [h("p", { class: "muted", style: { marginBottom: "10px" } }, "This puts the text on the machine's clipboard. Then paste inside it as usual."), t],
      actions: [{ label: "Cancel", kind: "ghost" }, { label: "Send to clipboard", kind: "primary", onclick: () => { if (rfb && up) rfb.clipboardPasteFrom(t.value); toast("Sent. Press Ctrl+V inside the machine.", "ok"); } }] });
  }
  const cov = (title, text, ...btns) => { clear(cover).append(h("div", {}, h("h3", {}, title), h("p", { style: { margin: "6px 0 14px", opacity: 0.8 } }, text), h("div", { class: "row", style: { justifyContent: "center" } }, btns))); cover.style.display = ""; };
  try {
    const [{ default: RFB }, con] = await Promise.all([import("/static/vendor/novnc/core/rfb.js"), api("/api/portal/console")]);
    if (my !== gen) return;
    if (!con.vm) throw new Error("Your machine is no longer awake.");
    rfb = new RFB(screen, `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/api/portal/console/ws`, { credentials: { password: con.password }, wsProtocols: ["binary"] });
    rfb.scaleViewport = true; rfb.resizeSession = false; rfb.showDotCursor = true; rfb.focusOnClick = true; rfb.qualityLevel = 7; rfb.compressionLevel = 2;
    rfb.addEventListener("connect", () => { up = true; cover.style.display = "none"; rfb.focus(); });
    rfb.addEventListener("credentialsrequired", () => rfb.sendCredentials({ password: con.password }));
    rfb.addEventListener("securityfailure", (e) => cov("The screen refused the connection", e.detail.reason || "Authentication failed.", h("button", { class: "btn primary", onclick: () => { shown = null; poll(); } }, "Try again")));
    rfb.addEventListener("disconnect", (e) => { up = false; if (my !== gen) return; cov(e.detail.clean ? "The screen was closed" : "The screen connection dropped", e.detail.clean ? "Your machine may have been frozen." : "The link to your machine's display was lost.", h("button", { class: "btn primary", onclick: () => { shown = null; poll(); } }, icon("refresh", 16), "Reconnect")); });
  } catch (e) { cov("Can't show the screen", e.message, h("button", { class: "btn primary", onclick: () => { shown = null; poll(); } }, "Try again")); }
}

boot();
