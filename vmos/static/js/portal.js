import { $, h, icon, mark, clear, toast, modal, confirmDialog, BRAND_NOTE, HERO_MARK, wordmark } from "./dom.js";
import { api } from "./api.js";
import { attachPaste } from "./clip.js";
import { loadViewer, stageWriter, watchStall, facts } from "./screenload.js";
import { fullScreen } from "./fullscreen.js";
import { attachDrop } from "./drop.js";
import { attachSoftKeys, wantsSoftKeys } from "./softkeys.js";
import { guideLinks, setHowto, floatingGuide, removeFloatingGuide } from "./guide.js";
import { welcomeLine, commentsButton, countdown } from "./previewnote.js";
import { attachBurstQuality } from "./burstquality.js";
import { getAppCard } from "./getapp.js";

const root = $("#root");
let view = "", timer = null, tick = null, secure = true;
let rfb = null, up = false, shown = null, gen = 0, paste = null, burstQ = null;
let last = null, idleLeft = 0, lastPing = 0, ui = null, autoStarted = false;
let didAct = false;                                                  // any input since the last Public Preview heartbeat (for the idle kick)

const fmtMem = (mb) => `${(mb / 1024).toFixed(mb % 1024 ? 1 : 0)} GB`;
const mmss = (s) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;

/* ---------- plumbing ---------- */
function stopAll() { clearInterval(timer); clearInterval(tick); timer = tick = null; teardown(); }
let stopWatch = null, full = null, soft = null, drop = null;
function teardown() { gen++; if (drop) { drop.destroy(); drop = null; } if (soft) { soft.destroy(); soft = null; } if (full) { full.destroy(); full = null; } if (stopWatch) { stopWatch(); stopWatch = null; } if (paste) { paste.destroy(); paste = null; } if (burstQ) { burstQ(); burstQ = null; } if (rfb) { try { rfb.disconnect(); } catch { /* closed */ } } rfb = null; up = false; shown = null; }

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
  if (st.must_change) return first(st);
  app(st);
}
function card(...kids) { clear(root).append(h("div", { class: "lockcard" }, h("div", { title: BRAND_NOTE, style: { display: "grid", placeItems: "center", marginBottom: "18px" } }, mark(HERO_MARK)), ...kids)); floatingGuide("signin", "signing in"); }
function fatal(msg) { stopAll(); card(h("h1", {}, "Can't reach Yado One"), h("p", { class: "muted", style: { margin: "8px 0 18px" } }, msg), h("button", { class: "btn primary", onclick: boot }, icon("refresh", 17), "Try again")); floatingGuide("index", "Yado One"); }

/* ---------- sealed, sign in, locked ---------- */
function sealed() {
  view = "sealed"; stopAll();
  card(h("h1", {}, "Not open yet"), h("p", { class: "muted", style: { margin: "8px 0 20px" } }, "This system is sealed. The person who runs it needs to unlock it before anyone can sign in."),
    h("button", { class: "btn primary", onclick: boot }, icon("refresh", 17), "Check again"),
    h("p", { class: "hint", style: { marginTop: "18px" } }, "If you run this system, unlock it with the volume password at ", h("a", { href: "/" }, location.origin + "/"), "."));
  timer = setInterval(async () => { try { if ((await api("/api/portal/info")).open) boot(); } catch { /* keep waiting */ } }, 5000);
}
async function login() {
  view = "login"; stopAll(); autoStarted = false;
  let pg = {};
  try { pg = await api("/api/preview/page"); } catch { /* preview state unknown: fall through to the normal sign-in */ }
  if (view !== "login") return;                                   // boot moved us elsewhere while we waited
  if (pg && pg.open === false) return previewSoon();              // Public Preview isn't open yet: show the countdown, not a sign-in box
  const err = h("div", { class: "err", role: "alert" }), btn = h("button", { class: "btn primary block", type: "submit" }, icon("arrow", 18), "Sign in");
  const name = h("input", { class: "input", autocomplete: "username", "aria-label": "User name", autofocus: true, style: { height: "48px" } });
  const pw = h("input", { class: "input", type: "password", autocomplete: "current-password", "aria-label": "Password", style: { height: "48px" } });
  const form = h("form", { onsubmit: async (e) => {
    e.preventDefault(); if (!name.value || !pw.value) return; btn.disabled = true; err.textContent = "";
    try { const st = await api("/api/portal/login", { name: name.value, password: pw.value }); pw.value = ""; if (toAdmin(st)) return; render(st); }
    catch (er) { err.textContent = er.message; form.classList.remove("shake"); void form.offsetWidth; form.classList.add("shake"); btn.disabled = false; pw.select(); }
  } }, h("div", { class: "field", style: { textAlign: "left" } }, h("label", {}, "User name"), name), h("div", { class: "field", style: { textAlign: "left" } }, h("label", {}, "Password"), pw), btn, err);
  const pvJoin = h("div", { class: "pv-join" });
  card(h("h1", {}, "Sign in"), h("p", { class: "muted", style: { margin: "6px 0 22px" } }, "You will land on your own machine."), form, pvJoin,
    h("p", { class: "hint", style: { marginTop: "14px" } }, "Do you sign in with a domain account? Type it just as you do at your computer, for example ", h("b", {}, "CORP\\yourname"), ", and your domain password."),
    location.protocol === "https:" ? h("p", { class: "hint", style: { marginTop: "16px" } }, "Does your browser warn about the certificate? ", h("a", { href: "/trust" }, "Trust this server on your PC"), ".") : null,
    !secure ? h("div", { class: "chip warn", style: { marginTop: "18px", whiteSpace: "normal", textAlign: "left", borderRadius: "14px", padding: "10px 12px" } }, icon("alert", 15), "This connection isn't encrypted. Don't type your password until your administrator gives you an https:// address.") : null);
  setTimeout(() => name.focus(), 30);
  getAppCard().then((c) => { if (c && view === "login" && !$(".getapp", root)) $(".lockcard", root).append(c); });          // "Install as an app" on the sign-in page (PWA; the downloadable Windows/Ubuntu apps were retired)
  // Just looking around, no account yet? Only shown once e-mail sign-up is actually open (reuses the preview state fetched above, so a closed or unreachable Preview never shows a dead button).
  if (pg.signup && view === "login") clear(pvJoin).append(h("a", { class: "btn ghost block", href: "/preview#join", style: { marginTop: "10px" } }, icon("key", 16), "Create a Public Preview Account"));
}

/* Before the Public Preview opens, the portal is a friendly countdown instead of a sign-in box (the Login option is removed while the Public Preview is disabled). */
function previewSoon() {
  view = "login"; stopAll();
  card(
    h("div", { style: { display: "inline-block", background: "#F2A33C1f", color: "#F2A33C", border: "1px solid #F2A33C55", borderRadius: "999px", padding: "5px 15px", fontWeight: "700", fontSize: "12px", letterSpacing: ".06em" } }, "✨ COMING SOON"),
    h("h1", { style: { margin: "16px 0 2px", lineHeight: "1.15" } }, "Public Preview Opens"),
    h("div", { style: { fontSize: "32px", fontWeight: "800", color: "#F2A33C", letterSpacing: "-.5px", margin: "2px 0 4px" } }, "January 5th 🎉"),
    h("p", { class: "muted", style: { margin: "16px 0 6px", lineHeight: "1.6" } }, "We're putting the finishing touches on ", h("b", {}, "Yado One"), " — your whole IT department, end-to-end encrypted, on a single server you control."),
    h("p", { class: "hint", style: { marginTop: "16px" } }, "Come back on the 5th to create your account and take it for a spin. See you then! 😀"));
}
/* A new person's first sign-in: choose their own password. Nothing else is open until they do. */
function first(st) {
  if (view === "first") return;
  stopAll(); view = "first";
  const err = h("div", { class: "err", role: "alert" }), btn = h("button", { class: "btn primary block", type: "submit" }, icon("key", 18), "Set my password");
  const mk = (label, ac) => h("input", { class: "input", type: "password", autocomplete: ac, "aria-label": label, style: { height: "48px" } });
  const old = mk("The password you were given", "current-password"), n1 = mk("Your new password", "new-password"), n2 = mk("Your new password again", "new-password");
  const form = h("form", { onsubmit: async (e) => {
    e.preventDefault(); err.textContent = "";
    if (n1.value !== n2.value) { err.textContent = "The two new passwords are not the same."; return n2.select(); }
    btn.disabled = true;
    try { const r = await api("/api/portal/first-password", { old_password: old.value, new_password: n1.value }); old.value = n1.value = n2.value = ""; view = ""; if (toAdmin(r)) return; render(r); }
    catch (er) { err.textContent = er.message; form.classList.remove("shake"); void form.offsetWidth; form.classList.add("shake"); btn.disabled = false; }
  } }, h("div", { class: "field", style: { textAlign: "left" } }, h("label", {}, "The password you were given"), old), h("div", { class: "field", style: { textAlign: "left" } }, h("label", {}, "Choose your own password"), n1),
    h("div", { class: "field", style: { textAlign: "left" } }, h("label", {}, "Type it again"), n2), btn, err);
  card(h("h1", {}, `Welcome, ${st.user.name}`), h("p", { class: "muted", style: { margin: "6px 0 18px" } }, "Choose a password of your own. The one you were given only gets you this far."), form,
    h("p", { class: "hint", style: { marginTop: "16px", textAlign: "left" } }, "At least 12 characters, with upper and lower case, a digit and a symbol. Your password locks your machine's key, so nobody, including your administrator, can reset it for you. Keep it somewhere safe."),
    h("button", { class: "btn ghost", style: { marginTop: "6px" }, onclick: async () => { try { await api("/api/portal/logout", {}); } catch { /* already out */ } boot(); } }, "Sign out"));
  setTimeout(() => old.focus(), 30);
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
async function shutDown(force = false) {
  if (!force && !(await confirmDialog({ title: "Shut down your machine?", message: "It is switched off, like pressing its power button, and its key is forgotten. Anything you haven't saved inside it is lost. Next time it starts from scratch.", confirm: "Shut down", danger: true }))) return;
  try { await api("/api/portal/shutdown", { force }); toast("Your machine is off.", "ok"); view = ""; teardown(); boot(); }
  catch (e) {
    if (e.status === 401) return boot();
    if (!force && /Force off/.test(e.message) && (await confirmDialog({ title: "It didn't switch itself off", message: "Force it off now? Anything you haven't saved inside it is lost.", confirm: "Force off", danger: true }))) return shutDown(true);
    toast(e.message, "error");
  }
}
async function lockNow() { try { await api("/api/portal/lock", {}); } catch { /* ignore */ } view = ""; teardown(); locked(last?.user?.name || "You"); }
function changePassword() {
  const o = h("input", { class: "input", type: "password", autocomplete: "current-password", "aria-label": "Current password" }), n = h("input", { class: "input", type: "password", autocomplete: "new-password", "aria-label": "New password" });
  const m = modal({ title: "Change your password", body: [h("div", { class: "field" }, h("label", {}, "Current password"), o), h("div", { class: "field" }, h("label", {}, "New password"), n),
    h("p", { class: "hint" }, "At least 12 characters with upper and lower case, a digit and a symbol. Your machine's key stays yours: nothing is lost by changing it.")],
    actions: [{ label: "Cancel", kind: "ghost" }, { label: "Change password", kind: "primary", close: false, onclick: async () => { try { await api("/api/portal/password", { old_password: o.value, new_password: n.value }); m.close("ok"); toast("Password changed.", "ok"); } catch (e) { toast(e.message, "error"); } } }] });
}
function activity() { didAct = true; const t = Date.now(); if (view === "app" && t - lastPing > 15000) { lastPing = t; api("/api/portal/active", {}).catch(() => {}); } }
for (const ev of ["keydown", "pointerdown", "pointermove", "wheel", "touchstart"]) addEventListener(ev, activity, { capture: true, passive: true });
async function heartbeat() {                                         // Public Preview: hold our slot (seen) and report whether we did anything (act, for the idle kick); if our slot was lost and there is no room we are sent to the queue
  const act = didAct; didAct = false;
  try { const r = await api("/api/preview/heartbeat", { active: act }); if (r && r.full) location.replace("/preview"); }
  catch (e) { /* a network blip: the next beat */ }
}
setInterval(heartbeat, 7000);                                        // runs for the life of the page; the endpoint does nothing for anyone who is not a Public Preview visitor

function app(st) {
  if (view !== "app") {
    stopAll(); view = "app"; lastPing = 0; removeFloatingGuide();
    const idle = h("span", { class: "chip", title: "Your machine freezes if you stop typing for a while" }), nm = h("span", {});
    const main = h("div", { class: "pmain" });
    const shut = h("button", { class: "btn sm", style: { display: "none" }, title: "Switch your machine off", onclick: () => shutDown() }, icon("power", 15), "Shut down");
    const pwBtn = h("button", { class: "btn sm", onclick: changePassword, style: { display: st.domain || (st.preview && st.preview.you) ? "none" : "" } }, icon("key", 15), "Password");
    const left = h("span", {});
    ui = { idle, main, nm, key: "", shut, left };
    clear(root).append(h("div", { class: "pshell" }, h("header", { class: "ptop" }, h("div", { class: "brand", style: { padding: 0 }, title: BRAND_NOTE }, mark(28, 4), wordmark()), h("span", { class: "spacer" }), left, idle,
      h("span", { class: "chip" }, icon("user", 14), nm),
      pwBtn, h("button", { class: "btn sm", onclick: lockNow }, icon("lock", 15), "Lock"), shut, h("button", { class: "btn sm", onclick: signOut }, "Sign out"), guideLinks()), main));
    timer = setInterval(poll, 2500);
    tick = setInterval(() => { idleLeft = Math.max(0, idleLeft - 1); paintIdle(); }, 1000);
  }
  setHowto(st.user.kind === "auditor" ? "sec-log" : st.domain ? "directory" : "portal", st.user.kind === "auditor" ? "the activity log" : st.domain ? "signing in with a domain account" : "your machine");
  ui.nm.textContent = st.user.name; idleLeft = st.idle_left; paintIdle(); ui.shut.style.display = st.awake ? "" : "none";
  const mine = st.machines.find((m) => m.until), end = mine ? mine.until : 0;                 // a visitor's own machine: the time it has left stays in the bar, also over its screen
  if (ui.end !== end) { ui.end = end; clear(ui.left); if (end) ui.left.append(countdown(end, st.now - Date.now() / 1000, "Your machine is deleted in")); }
  if (st.user.kind === "auditor") return audit();
  if (st.awake) return console_(st);
  if (shown) teardown();
  const key = JSON.stringify([st.machines, st.waiting, st.note, st.pool, st.provision, st.user.kind, st.domain]);
  if (key === ui.key) return;
  ui.key = key; list(st);
  if (st.domain && !autoStarted && st.machines.length === 1 && !st.waiting && !st.note && st.machines[0].state !== "awake") { autoStarted = true; wake(st.machines[0]); }      // their computer is the one they are shown: it starts by itself
}
function paintIdle() {
  if (!ui) return;
  ui.idle.className = `chip ${idleLeft < 60 ? "warn" : ""}`;
  clear(ui.idle).append(icon("clock", 14), idleLeft < 120 ? `Locks in ${mmss(idleLeft)}` : `Locks after ${Math.round((last?.idle_s || 600) / 60)} min idle`);
}

function domainList(st) {
  const sign = st.domain.sign_in, m = st.machines[0];
  const body = [h("div", { class: "page-head" }, h("div", {}, h("h1", {}, `Hello, ${st.user.name}`),
    h("p", {}, m ? `This is your computer. Start it, then sign in to the domain on its screen as ${sign}, with the password you just typed.` : "No computer has been given to you yet. Ask the person who runs this system.")))];
  if (st.note) body.push(h("div", { class: "chip warn", style: { whiteSpace: "normal", borderRadius: "14px", padding: "10px 12px", marginBottom: "16px" } }, icon("alert", 15), st.note));
  if (st.waiting) {
    const n = st.waiting.ahead;
    body.push(h("div", { class: "card", style: { marginBottom: "16px" } }, h("div", { class: "row" }, h("div", { class: "spin" }), h("div", { style: { flex: 1 } }, h("b", {}, "Waiting for your computer to have room to start"),
      h("p", { class: "muted" }, `${n ? `${n} ${n === 1 ? "person is" : "people are"} ahead of you.` : "You are next."} It starts by itself the moment there is room; you can leave this page open.`)),
      h("button", { class: "btn", onclick: async () => { try { render(await api("/api/portal/cancel", {})); } catch (e) { toast(e.message, "error"); } } }, "Stop waiting"))));
  }
  if (m) {
    const chip = m.state === "asleep" ? h("span", { class: "chip ice" }, h("span", { class: "dot ice" }), "Frozen, ready to resume") : h("span", { class: "chip" }, h("span", { class: "dot" }), "Off");
    const waitingHere = st.waiting && st.waiting.vm === m.id;
    body.push(h("div", { class: "grid gauto" }, h("div", { class: "card" }, h("div", { class: "row", style: { flexWrap: "nowrap" } }, icon("monitor", 22), h("h3", { style: { flex: 1 } }, m.name), chip),
      h("p", { class: "hint", style: { margin: "8px 0 14px" } }, `${m.cpus} CPU${m.cpus > 1 ? "s" : ""} · ${fmtMem(m.mem_mb)} memory · domain ${st.domain.netbios || st.domain.realm}`),
      h("button", { class: "btn primary block", disabled: !!waitingHere, onclick: () => wake(m) }, icon("play", 16), waitingHere ? "In line…" : m.state === "asleep" ? "Resume" : "Start"))));
  }
  clear(ui.main).append(...body);
}
/** The heading of the machine list. For the Public Preview person (while the Preview is on) it also says welcome and offers the comments window. */
function heading(st, title) {
  if (!(st.preview && st.preview.on && st.preview.you)) return [h("h1", {}, title)];
  return [h("div", { class: "pv-head" }, h("h1", {}, title), welcomeLine()), h("div", { class: "pv-under" }, commentsButton("/api/portal/comments", "Sign-in page"))];
}
/** Signing in as an administrator opens the admin page (its own sign-in came with this one). The portal is still one click away, from "My machines" in the console's top bar. */
function toAdmin(st) {
  if (!st || !st.user || st.user.kind !== "admin" || st.must_change || st.domain) return false;
  location.href = "/admin";
  return true;
}
function list(st) {
  if (st.domain) return domainList(st);
  const isAdmin = st.user.kind === "admin", pv = st.provision, building = pv && (pv.status === "queued" || pv.status === "copying");
  const body = [h("div", { class: "page-head" }, h("div", {}, ...heading(st, `Hello, ${st.user.name}`), h("p", {}, st.machines.length ? (isAdmin ? "Your own machines are private to you. Pick one to start for this session, or open the admin console." : st.preview && st.preview.you ? "Pick a machine to start, and its screen appears here." : "Your machine is private to you. Wake it and its screen appears here.")
    : building ? "Your machine is being prepared." : isAdmin ? "You have no machine of your own. The admin console is open to you." : st.preview && st.preview.you ? "You have no machine yet. Open the admin page, choose Machines, then New machine." : "Nothing is assigned to you yet. Ask the person who runs this system to set up a machine for you.")))];
  if (isAdmin) body.push(h("div", { class: "card", style: { marginBottom: "16px", borderColor: "color-mix(in srgb,var(--admin) 45%,var(--line))" } }, h("div", { class: "row", style: { flexWrap: "nowrap" } }, icon("key", 22), h("div", { style: { flex: 1 } }, h("b", {}, "Administrator"), h("p", { class: "muted" }, "People, roles, templates, machines and the audit log. Sensitive actions ask for your admin password.")),
    h("a", { class: "btn primary", href: "/admin" }, icon("arrow", 16), "Open the admin console"))));
  if (st.preview && st.preview.on && st.preview.you) body.push(h("div", { class: "card", style: { marginBottom: "16px", borderColor: "color-mix(in srgb,var(--admin) 45%,var(--line))" } }, h("div", { class: "row", style: { flexWrap: "nowrap" } }, icon("key", 22), h("div", { style: { flex: 1 } },
    h("b", {}, "The admin page, with some parts locked"), h("p", { class: "muted" }, "Look at how Yado One is run, and try it on machines of your own: make one on the Machines screen and start it there or from this page. It is yours alone, and it is switched off and deleted 20 minutes after it is ready. Settings can be looked at but not changed, and nothing that could harm the site is allowed.")),
    h("a", { class: "btn primary", href: "/admin" }, icon("arrow", 16), "Open the admin page"))));
  if (building) body.push(h("div", { class: "card", style: { marginBottom: "16px" } }, h("div", { class: "row", style: { flexWrap: "nowrap" } }, h("div", { class: "spin" }), h("div", { style: { flex: 1 } }, h("b", {}, pv.status === "queued" ? "Waiting for its turn…" : `Preparing your machine… ${pv.pct}%`),
    h("p", { class: "muted" }, "It is being copied from your role's template and sealed with a key only you hold. You can leave this page open: it appears here when it is ready.")), ), h("div", { class: "meter", style: { marginTop: "10px" } }, h("i", { style: { width: `${pv.pct || 3}%` } }))));
  if (pv && pv.status === "error" && !st.machines.length) body.push(h("div", { class: "chip warn", style: { whiteSpace: "normal", borderRadius: "14px", padding: "10px 12px", marginBottom: "16px" } }, icon("alert", 15), pv.error, " Tell your administrator."));
  if (st.note) body.push(h("div", { class: "chip warn", style: { whiteSpace: "normal", borderRadius: "14px", padding: "10px 12px", marginBottom: "16px" } }, icon("alert", 15), st.note));
  if (st.waiting) {
    const n = st.waiting.ahead;
    body.push(h("div", { class: "card", style: { marginBottom: "16px" } }, h("div", { class: "row" }, h("div", { class: "spin" }), h("div", { style: { flex: 1 } }, h("b", {}, st.waiting.room ? "Waiting for room on the server" : "Waiting for the next free slot"),
      h("p", { class: "muted" }, st.waiting.room
        ? "The server is running as many machines as it can for now. Your machine wakes by itself the moment there is room; you can leave this page open."
        : `${st.pool && st.pool.several ? "The server is busy with other machines." : "This system can keep one machine awake at a time."} ${n ? `${n} ${n === 1 ? "person is" : "people are"} ahead of you.` : "You are next."} Your machine wakes by itself the moment it's free; you can leave this page open.`)),
      h("button", { class: "btn", onclick: async () => { try { render(await api("/api/portal/cancel", {})); } catch (e) { toast(e.message, "error"); } } }, "Stop waiting"))));
  }
  const grid = h("div", { class: "grid gauto" });
  for (const m of st.machines) {
    const chip = m.state === "asleep" ? h("span", { class: "chip ice" }, h("span", { class: "dot ice" }), "Frozen, ready to resume") : h("span", { class: "chip" }, h("span", { class: "dot" }), "Off");
    const waitingHere = st.waiting && st.waiting.vm === m.id;
    grid.append(h("div", { class: "card" }, h("div", { class: "row", style: { flexWrap: "nowrap" } }, icon("monitor", 22), h("h3", { style: { flex: 1 } }, m.name), chip),
      h("p", { class: "hint", style: { margin: "8px 0 14px" } }, `${m.cpus} CPU${m.cpus > 1 ? "s" : ""} · ${fmtMem(m.mem_mb)} memory${st.preview && st.preview.you ? (m.until ? " · only you can see it" : " · shared by every visitor") : ""}`),
      m.until ? h("div", { style: { margin: "0 0 12px" } }, countdown(m.until, st.now - Date.now() / 1000)) : null,
      h("button", { class: "btn primary block", disabled: !!waitingHere, onclick: () => wake(m) }, icon("play", 16), waitingHere ? "In line…" : m.state === "asleep" ? "Resume" : "Start")));
  }
  body.push(grid);
  clear(ui.main).append(...body);
}
async function wake(m) {
  try { const st = await api("/api/portal/enter", { vm: m.id }); ui.key = ""; render(st); } catch (e) { toast(e.message, "error"); }
}

/* ---------- the audit log: what an auditor sees ---------- */
async function audit() {
  if (ui.key === "audit") return;
  ui.key = "audit"; shown && teardown();
  const body = h("div", {}), chip = h("span", { class: "chip" });
  clear(ui.main).append(h("div", { class: "page-head" }, h("div", { style: { flex: 1 } }, h("h1", {}, "Audit log"), h("p", {}, "Every sign-in, lock, machine start, grant and change, in order. Each entry is chained to the one before it, so a removed or altered line shows up. Newest first.")), chip,
    h("button", { class: "btn", onclick: () => { ui.key = ""; audit(); } }, icon("refresh", 16), "Refresh")), body);
  try {
    const r = await api("/api/portal/audit"); if (ui.key !== "audit") return;
    chip.className = `chip ${r.chain_ok ? "ok" : "bad"}`; chip.append(icon(r.chain_ok ? "check" : "alert", 14), r.chain_ok ? "Chain intact" : `Chain broken at line ${r.bad_line}`);
    const rows = r.events.slice().reverse().map((e) => {
      const { ts, event, actor, actor_name, ...rest } = e;
      const more = Object.entries(rest).filter(([k]) => !k.endsWith("_name")).map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : v}`).join("  ");
      return h("tr", {}, h("td", { style: { whiteSpace: "nowrap" } }, new Date(ts * 1000).toLocaleString()), h("td", {}, h("b", {}, event)), h("td", {}, actor_name || (actor ? String(actor).slice(0, 10) : "")), h("td", { class: "m" }, more));
    });
    clear(body).append(h("div", { class: "card", style: { padding: 0, overflowX: "auto" } }, h("table", { class: "audit" }, h("thead", {}, h("tr", {}, ["When", "What", "Who", "Details"].map((t) => h("th", {}, t)))), h("tbody", {}, rows))));
  } catch (e) { body.append(h("p", { class: "muted" }, e.message)); }
}

/* ---------- the screen ---------- */
async function console_(st) {
  const m = st.machines.find((x) => x.id === st.awake);
  if (shown === st.awake) return;
  teardown(); shown = st.awake; ui.key = ""; const my = gen;
  const cover = h("div", { class: "cover" }, h("div", {}, h("div", { class: "spin" }), h("p", { style: { marginTop: "12px" } }, "Connecting to your screen…")));
  const say = stageWriter(cover); let stage = "starting";
  const screen = h("div", { "aria-label": `${m ? m.name : "Your machine"} screen` });
  const box = h("div", { class: "screenbox" }, screen, cover);
  full = fullScreen(box, { extra: () => (wantsSoftKeys() ? [h("button", { class: "btn sm", onclick: () => soft && soft.toggle() }, icon("keyboard", 16), "Keyboard")] : []) });
  drop = attachDrop({ host: box, getRfb: () => (rfb && up ? rfb : null), base: "/api/portal" });
  paste = attachPaste({ host: box, getRfb: () => (rfb && up ? rfb : null), onFiles: (f) => drop.send(f) });
  soft = attachSoftKeys({ host: box, getRfb: () => (rfb && up ? rfb : null), paste });
  const tool = h("div", { class: "ctool" }, h("b", {}, m ? m.name : "Your machine"), h("span", { class: "spacer" }),
    h("button", { class: "btn sm", onclick: () => rfb && up && rfb.sendCtrlAltDel() }, icon("keyboard", 16), "Ctrl+Alt+Del"),
    h("button", { class: "btn sm", onclick: () => full && full.toggle() }, icon("max", 16), "Full screen"),
    soft.el);
  clear(ui.main).append(h("div", { class: "cwrap pcon" }, st.domain ? h("div", { class: "chip", style: { margin: "0 0 8px", whiteSpace: "normal", borderRadius: "14px", padding: "8px 12px" } }, icon("user", 14), `Sign in to the domain on this screen as ${st.domain.sign_in}, with the password you typed here.`) : null, tool, box));
  const cov = (title, text, ...btns) => { clear(cover).append(h("div", {}, h("h3", {}, title), h("p", { style: { margin: "6px 0 14px", opacity: 0.8 } }, text), h("div", { class: "row", style: { justifyContent: "center" } }, btns))); cover.style.display = ""; };
  try {
    say("Loading the screen viewer…"); stage = "loading the screen viewer";
    const [{ default: RFB }, con] = await Promise.all([loadViewer(), api("/api/portal/console")]);
    if (my !== gen) return;
    if (!con.vm) throw new Error("Your machine is no longer awake.");
    say("Opening the link to your machine's display…"); stage = "opening the link to your machine's display";
    stopWatch = watchStall(25000, () => up, () => { if (my === gen) cov("The screen is not answering", `It stopped while ${stage}. (${facts()})`, h("button", { class: "btn primary", onclick: () => { shown = null; poll(); } }, icon("refresh", 16), "Try again")); });
    rfb = new RFB(screen, `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/api/portal/console/ws`, { credentials: { password: con.password }, wsProtocols: ["binary"] });
    rfb.scaleViewport = true; rfb.resizeSession = true; rfb.showDotCursor = true; rfb.focusOnClick = true; rfb.qualityLevel = 5; rfb.compressionLevel = 6;    // smaller pictures over the wire, not sharper ones: the server has spare processors to spend compressing, a slow or jittery link does not
    burstQ = attachBurstQuality(rfb);    // a moment of rougher, smaller pictures only while a lot of the screen is changing at once; back to the setting above once it's quiet
    rfb.addEventListener("connect", () => { up = true; if (stopWatch) stopWatch(); cover.style.display = "none"; rfb.focus(); });
    rfb.addEventListener("credentialsrequired", () => { stage = "signing in to your machine's display"; say("Signing in to your machine's display…"); rfb.sendCredentials({ password: con.password }); });
    rfb.addEventListener("securityfailure", (e) => cov("The screen refused the connection", e.detail.reason || "Authentication failed.", h("button", { class: "btn primary", onclick: () => { shown = null; poll(); } }, "Try again")));
    rfb.addEventListener("disconnect", (e) => { up = false; if (stopWatch) stopWatch(); if (my !== gen) return; cov(e.detail.clean ? "The screen was closed" : "The screen connection dropped", e.detail.clean ? "Your machine may have been frozen." : `The link to your machine's display was lost. It stopped while ${stage}. (${facts()})`, h("button", { class: "btn primary", onclick: () => { shown = null; poll(); } }, icon("refresh", 16), "Reconnect")); });
  } catch (e) { cov("Can't show the screen", `${e.message} (${facts()})`, h("button", { class: "btn primary", onclick: () => { shown = null; poll(); } }, "Try again")); }
}

boot();
