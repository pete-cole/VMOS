import { $, h, icon, mark, brandMark, clear, toast, modal, confirmDialog, BRAND_NOTE, wordmark } from "./dom.js";
import { api, bus, mode } from "./api.js";
import { S, refreshCore, refreshExtra, refreshImages, startPolling, stopPolling, active } from "./store.js";
import { go, here } from "./nav.js";
import { mountUnlock } from "./unlock.js";
import { mountSetup } from "./setup.js";
import { startTour, tourChooser } from "./tour.js";
import { previewIntro } from "./previewintro.js";
import { mountHowtoHint } from "./howtohint.js";
import { wake } from "./actions.js";
import { windowButton } from "./adminwin.js";
import { maybeAlert } from "./valert.js";
import { maybeSmartAlert } from "./smartalert.js";
import { countdown, commentsDialog } from "./previewnote.js";
import { guideLinks, setHowto, floatingGuide, removeFloatingGuide, ROUTE_GUIDE, PAGE_GUIDE } from "./guide.js";

const ROUTES = [["home", "Home", "home"], ["machines", "Machines", "cube"], ["directory", "Directory Services", "key"], ["templates", "Templates", "box"], ["console", "Screen", "monitor"], ["files", "Find files", "search"], ["restore", "Restore points", "rewind"], ["share", "Firewall", "share"], ["databases", "Databases", "db"], ["storage", "Storage", "drive"], ["vmbackup", "Backup and Disaster Recovery", "disc"], ["security", "Vulnerability Patching", "shield", "Patching"], ["smartsec", "SmartSecurity", "eye", "Smart"], ["vmcare", "VM Care", "cross", "Care"], ["performance", "Performance", "chip"], ["jobs", "Jobs", "clock"], ["system", "System", "pulse"], ["help", "Help", "help"]];
const PV_HIDE = ["smartsec", "storage", "vmbackup", "vmcare", "jobs"];                       // pages kept out of the Public Preview: on a live server they show the administrator's real machines, drives and infrastructure and have no demo data to stand in (unlike Directory and Databases)
let shown = ROUTES;                                                                         // the menu: the Public Preview is given a safe subset (see the preview branch in the render below)
/** Screens that are not in the menu: reached from a button in the top bar. */
const EXTRA = [["app", "Phone app", "phone"], ["transfer", "File transfer", "folder"], ["developers", "Developers", "terminal"]];
const appButton = () => mode.preview ? null : h("a", { class: "btn sm appbtn", id: "app-btn", href: "#/app", title: "Install Yado One on your phone and let it in over Tailscale", "aria-label": "Phone app" }, icon("phone", 16), h("span", { class: "gl" }, "APP"));
const devButton = () => mode.preview ? null : h("a", { class: "btn sm appbtn", id: "dev-btn", href: "#/developers", title: "Developers: try changes in the Hot Staging Zone, publish them, or go back to an earlier version (admin password)", "aria-label": "Developers" }, icon("terminal", 16), h("span", { class: "gl" }, "DEV"));
/** Sign out, the last button in the top bar. The console's sign-in ends and the browser goes to the sign-in page; Yado One stays unlocked (the lock button is for locking it). */
async function signOut() {
  const who = S.info && S.info.person;
  try { await api(who ? "/api/portal/logout" : "/api/logout", {}); } catch { /* already out */ }
  location.href = "/portal";
}
const signOutButton = () => h("button", { class: "btn sm appbtn signout", id: "signout-btn", type: "button", title: "Sign out. You go back to the sign-in page. Yado One stays unlocked and machines keep running; the padlock is for locking Yado One.", "aria-label": "Sign out", onclick: signOut }, icon("logout", 16), h("span", { class: "gl" }, "Sign out"));
// The page the visitor is on right now, by its menu name, so a comment left from here says which page it is about.
const pageLabel = () => { const r = ROUTES.find((x) => x[0] === here()); return r ? r[1] : (here() || "Home"); };
// In the Public Preview, a stand-out button on every page that opens the comments window, tagged with this page.
const commentsTopButton = () => mode.preview ? h("button", { class: "btn sm pv-comments-top", id: "pv-comments-top", type: "button", title: "Leave a comment or suggest an improvement about this page", onclick: () => commentsDialog("/api/preview/comments", pageLabel()) }, icon("spark", 16), "Comments / Improvements") : null;

let leftBeacon = false;                                                                      // a Public Preview visitor who closes the tab or browses away is signed out at once, so their machine and session are freed without waiting for the stale-session sweep
addEventListener("pagehide", () => { if (!leftBeacon && mode.preview) { leftBeacon = true; try { navigator.sendBeacon("/api/portal/logout"); } catch { /* best effort on the way out */ } } });
const root = $("#root");
let cur = null, curId = null;

async function boot() {
  stopPolling(); cur && cur.destroy && cur.destroy(); cur = null;
  let info;
  try { info = await api("/api/system/info"); } catch (e) { return fatal(e.message); }
  S.info = info;
  mode.preview = !!info.preview_self; mode.self = info.preview_self || null;
  shown = mode.preview ? ROUTES.filter((r) => !PV_HIDE.includes(r[0])) : ROUTES;   // the Public Preview reviews every page it can show safely (Directory and Databases run on made-up data); SmartSecurity, Storage, Backup, VM Care and Jobs show the administrator's real machines and hardware with no demo data, so they are kept out until a safe preview view exists; Developers and the phone App are never in this menu
  if (!info.initialised) {                                  // pages without a top bar get the guide links in the corner
    floatingGuide(PAGE_GUIDE.setup, "setting up Yado One");
    return mountSetup(root, info, { done: async (tour) => { await boot(); if (tour) setTimeout(startTour, 400); } });
  }
  if (!info.unlocked) { floatingGuide(PAGE_GUIDE.unlock, "unlocking Yado One"); return mountUnlock(root, info, { done: boot }); }
  removeFloatingGuide();
  try { await Promise.all([refreshCore(), refreshExtra(), refreshImages()]); } catch (e) { return fatal(e.message); }
  shell(); startPolling(); route();
  if (mode.preview) { mountHowtoHint(); setTimeout(() => previewIntro(), 500); }   // a first-time visitor gets the welcome splash and a pointer to per-page help; both remember once seen
  else if (!localStorage.getItem("vmos.tour")) setTimeout(offerTour, 700);
}
function fatal(msg) {
  floatingGuide("index", "Yado One");
  clear(root).append(h("div", { class: "lockcard" }, h("div", { style: { display: "grid", placeItems: "center", marginBottom: "16px" } }, mark(56, 0)), h("h1", {}, "Can't reach Yado One"), h("p", { class: "muted", style: { margin: "8px 0 18px" } }, msg),
    h("p", { class: "hint", style: { marginBottom: "18px" } }, "If you just started it, wait a few seconds. Otherwise check the service is running: ", h("code", {}, "systemctl status vmos")), h("button", { class: "btn primary", onclick: boot }, icon("refresh", 17), "Try again")));
}
function offerTour() {
  const m = modal({ title: "Welcome to Yado One", body: [h("div", { style: { display: "grid", placeItems: "center", margin: "6px 0 14px" } }, mark(64, 4)), h("p", { class: "muted" }, "Want a quick 2-minute tour? It walks you through the screens and shows where everything is. You can always replay it from Help.")],
    actions: [{ label: "Maybe later", kind: "ghost", onclick: () => localStorage.setItem("vmos.tour", "later") }, { label: "Show me around", kind: "primary", icon: "spark", onclick: () => setTimeout(startTour, 200) }] });
}

function shell() {
  const nav = (id, label, ic, cls = "", short = "") => h("a", { class: `nav ${cls}`, id: `${cls ? "tab" : "nav"}-${id}`, href: `#/${id}`, "aria-label": label }, icon(ic, 20), h("span", { class: "lb" }, cls && short ? short : label), id === "console" ? h("span", { class: "dot lit", id: "nav-dot", style: { display: "none" } }) : null, id === "security" ? h("span", { class: "nbadge", id: `${cls ? "tab" : "nav"}-badge`, hidden: true }) : null);
  const resident = h("button", { class: "resident", onclick: () => go("console"), "aria-label": "Awake machine" });
  const theme = h("button", { class: "icon-btn", "aria-label": "Switch light or dark theme", onclick: () => { const t = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark"; document.documentElement.setAttribute("data-theme", t); localStorage.setItem("vmos.theme", t); } }, icon("sun", 19));
  const lock = h("button", { class: "icon-btn", id: "lock-btn", "aria-label": "Lock vault", title: "Lock the whole system", onclick: async () => {
    if (!(await confirmDialog({ title: "Lock the whole system?", message: "Everyone who is signed in is signed out and their machines are frozen. Unlocking it again needs the volume password.", confirm: "Lock it", danger: true }))) return;
    try { await api("/api/lock", {}); } catch { /* already locked */ } if (S.info && S.info.person) location.href = "/portal"; else boot(); } }, icon("lock", 19));
  const who = S.info && S.info.person;
  const pvm = mode.preview;
  const pvChip = pvm ? [h("span", { class: "chip pv-topchip", title: "You are in the Public Preview. Look around and try things on your own machines. Settings can be looked at, and anything that could harm the site is locked." }, icon("spark", 14), "Public Preview")] : [];
  const pvLeft = pvm ? [h("span", { id: "pv-left" })] : [];                              // the time left of the machine this visitor made, on every page
  const person = who ? [h("a", { class: "btn sm", href: "/portal", title: "Start one of your own machines" }, icon("monitor", 15), "My machines")] : [];
  clear(root).append(h("div", { class: "shell" },
    h("aside", { class: "rail", "aria-label": "Main" }, h("div", { class: "brand", title: BRAND_NOTE }, brandMark(64), wordmark()), ...shown.map(([id, l, i, sh]) => nav(id, l, i, "", sh)), h("div", { class: "sp" }), h("div", { class: "hint", style: { padding: "8px 12px" } }, S.overview ? `v${S.overview.version}` : "")),
    h("div", { class: "main" }, h("header", { class: `top ${pvm ? "pvtop" : ""}` }, resident, h("span", { class: "spacer" }), ...pvLeft, ...pvChip, commentsTopButton(), ...person, h("button", { class: "icon-btn", "aria-label": "Take a tour", title: "Take a tour", onclick: () => tourChooser(pvm) }, icon("spark", 19)), theme, ...(pvm ? [] : [windowButton(), lock]), guideLinks("", devButton(), appButton(), signOutButton())), h("main", { class: "page", id: "page", tabindex: "-1" })),
    h("nav", { class: "tabbar", "aria-label": "Main" }, ...shown.map(([id, l, i, sh]) => nav(id, l, i, "tabs", sh)))));
  // The bottom menu bar on a phone is fixed over the page: tell the page how tall it really is, so the last thing on a page always scrolls clear of it.
  tabTips();
  try { const tb = $(".tabbar"), set = () => document.documentElement.style.setProperty("--tabbar-h", `${Math.ceil(tb.getBoundingClientRect().height)}px`); set(); if (window.ResizeObserver) new ResizeObserver(set).observe(tb); else window.addEventListener("resize", set); } catch { /* the page keeps the default room */ }
  paintChrome();
}
/** Phone bottom menu (icons only): a bubble with the icon's name shows when a finger touches it. A quick tap also opens the page; holding for a moment (or sliding along the bar) keeps the bubble and does not open anything. Computers (wide windows) never see this. */
function tabTips() {
  const tb = $(".tabbar"); if (!tb || tb.dataset.tips) return; tb.dataset.tips = "1";
  const phone = () => window.matchMedia("(max-width:760px)").matches;
  const tip = h("div", { class: "tab-tip", role: "status", hidden: true }); document.body.append(tip);
  let timer = 0, hide = 0, held = false, sx = 0, sy = 0, moved = false;
  const show = (a) => { const r = a.getBoundingClientRect(); tip.textContent = a.getAttribute("aria-label") || ""; tip.hidden = false; const w = tip.offsetWidth; tip.style.left = `${Math.max(w / 2 + 6, Math.min(innerWidth - w / 2 - 6, r.left + r.width / 2))}px`; tip.style.top = `${r.top - 8}px`; };
  const off = () => { clearTimeout(timer); clearTimeout(hide); tip.hidden = true; };
  tb.addEventListener("pointerdown", (e) => { const a = e.target.closest(".nav"); if (!a || !phone()) return; held = false; moved = false; sx = e.clientX; sy = e.clientY; off(); show(a); timer = setTimeout(() => { held = true; }, 450); });
  tb.addEventListener("pointermove", (e) => { if (!timer && tip.hidden) return; if (Math.abs(e.clientX - sx) + Math.abs(e.clientY - sy) > 10) { moved = true; clearTimeout(timer); tip.hidden = true; } });
  const up = () => { clearTimeout(timer); timer = 0; clearTimeout(hide); hide = setTimeout(() => { tip.hidden = true; }, held ? 1500 : 900); };
  tb.addEventListener("pointerup", up); tb.addEventListener("pointercancel", () => { off(); timer = 0; });
  tb.addEventListener("click", (e) => { if (held && phone()) { e.preventDefault(); e.stopPropagation(); held = false; } }, true);
  tb.addEventListener("contextmenu", (e) => { if (phone()) e.preventDefault(); });
}
function paintChrome() {
  const vm = active(), r = $(".resident"); if (!r) return;
  r.classList.toggle("on", !!vm); clear(r).append(h("span", { class: `dot ${vm ? "lit" : ""}` }), h("span", { class: "nm" }, vm ? (S.awake.length > 1 ? `${vm.name} is in front · ${S.awake.length} awake` : `${vm.name} is awake`) : "Nothing awake"));
  const d = $("#nav-dot"); if (d) d.style.display = vm ? "" : "none";
  paintBadge();
  paintLeft();
  maybeAlert();
  maybeSmartAlert();
}
let own = null;                                                                              // the machine this visitor made, while it is there
function paintLeft() {
  const box = $("#pv-left"); if (!box) return;
  const v = S.vms.find((x) => x.preview_until) || null;
  if ((v && v.id) !== (own && own.id) || (v && v.preview_until !== own.preview_until) || (v && !box.firstChild)) {
    if (own && !v && Date.now() / 1000 + S.clock >= own.preview_until - 1) toast(`The time of “${own.name}” is over, so it was switched off and deleted. You can make another one.`, "info", 12000);
    clear(box); if (v) box.append(countdown(v.preview_until, S.clock, "Machine deleted in"));
    const tag = $(".pv-topchip"); if (tag) tag.style.display = v ? "none" : "";                 // they share one place: with both, Sign out would be pushed off a narrow window
    own = v;
  }
}
/** A number on the Security and Vulnerabilities menu item: weaknesses being exploited (red), otherwise what can be patched or needs a restart (amber). Nothing when all is well. */
function paintBadge() {
  const v = S.vuln, n = v ? (v.exploited || v.sev.critical || 0) : 0, m = v ? v.fixable + v.restart : 0, k = n ? "bad" : "warn", t = n || m;
  for (const id of ["nav-badge", "tab-badge"]) { const b = document.getElementById(id); if (!b) continue; b.hidden = !t; b.textContent = t > 99 ? "99+" : String(t); b.className = `nbadge ${k}`; b.title = n ? `${n} being exploited or critical` : `${m} to patch or restart`; }
}
/* ---- the other screens are loaded ahead of the click: one at a time while the browser is idle (the Security screen first, it is the biggest), and at once when the pointer, a finger or the keyboard reaches a menu item ---- */
const LATER = ["security", "smartsec", "vmcare", "directory", "databases", "home", "machines", "console", "share", "storage", "vmbackup", "files", "restore", "performance", "jobs", "system", "templates", "help", "app", "transfer", "developers"];
const loading = new Map();
function preload(id) {
  if (!loading.has(id)) loading.set(id, import(`./views/${id}.js`).catch(() => { loading.delete(id); return null; }));
  return loading.get(id);
}
const saving = () => !!(navigator.connection && navigator.connection.saveData);              // the person asked their browser to use less data: nothing is loaded ahead
let warming = false;
function warmUp() {
  if (warming || saving()) return;
  warming = true;
  const idle = () => new Promise((ok) => (window.requestIdleCallback ? requestIdleCallback(ok, { timeout: 4000 }) : setTimeout(ok, 800)));
  (async () => { for (const id of LATER) { await idle(); if (!$("#page")) return; await preload(id); } })();
}
function intent(e) {
  const a = e.target && e.target.closest ? e.target.closest("a.nav, a.appbtn") : null;
  const id = a ? (a.getAttribute("href") || "").replace(/^#\//, "") : "";
  if (!id || id === curId || !LATER.includes(id) || saving()) return;
  preload(id).then((m) => { if (m && m.warm) m.warm(); });                                  // a screen may ask for its own data too
}
for (const ev of ["pointerover", "focusin", "touchstart"]) addEventListener(ev, intent, { passive: true });
async function route() {
  if (here() === "people") { try { sessionStorage.setItem("vmos.dir.section", "people"); } catch { /* private window */ } location.replace("#/directory"); return; }      // the People page is now Users and groups on the Directory page
  if (here() === "roles") { location.replace("#/developers"); return; }      // Roles moved onto the Developers page
  if (mode.preview && ["developers", "app", ...PV_HIDE].includes(here())) { location.replace("#/home"); return; }   // the Public Preview never gets the Developers page or the phone app, nor the pages that would show the administrator's real machines and hardware (PV_HIDE)
  const all = shown.concat(EXTRA), id = all.find((r) => r[0] === here()) ? here() : "home";
  setHowto(ROUTE_GUIDE[id], all.find((r) => r[0] === id)[1]);
  for (const [bid, rid] of [["app-btn", "app"], ["dev-btn", "developers"]]) { const b = document.getElementById(bid); if (b) { b.classList.toggle("on", id === rid); id === rid ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current"); } }          // the "How to use this page" link follows the screen (tabs refine it)
  document.querySelectorAll(".nav").forEach((a) => { const on = a.getAttribute("href") === `#/${id === "transfer" ? "machines" : id}`; a.classList.toggle("on", on); on ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current"); });
  if (id === curId && cur) return;
  cur && cur.destroy && cur.destroy();
  const page = $("#page"); if (!page) return; clear(page); curId = id;
  const mod = await import(`./views/${id}.js`);
  if (curId !== id) return;
  cur = mod.mount(); page.append(cur.el); page.focus({ preventScroll: true }); scrollTo(0, 0);
  maybeAlert();
  setTimeout(warmUp, 1500);
}
addEventListener("hashchange", route);
// An administrator who signed in at the portal is also a person with a session there: real activity here keeps it alive.
let lastPing = 0;
for (const ev of ["keydown", "pointerdown", "wheel", "touchstart"]) addEventListener(ev, () => { const t = Date.now(); if (S.info && S.info.person && t - lastPing > 15000) { lastPing = t; api("/api/portal/active", {}).catch(() => {}); } }, { capture: true, passive: true });
bus.addEventListener("state", () => { paintChrome(); cur && cur.update && cur.update(); });
bus.addEventListener("locked", () => boot());
// Capture phase: when the machine's screen has focus, noVNC forwards every key into the guest. Yado One's own switch shortcut must win.
addEventListener("keydown", async (e) => {
  if (e.altKey && e.shiftKey && e.key === "Tab" && S.vms.length > 1 && $(".shell")) {
    e.preventDefault(); e.stopImmediatePropagation(); const prev = active(), w = wake("Switching machines…", "Freezing the current one, waking the next.");
    try { await api("/api/workspace/cycle", {}); await refreshCore(); go("console"); if (prev && prev.id !== S.active && !S.awake.includes(prev.id)) toast(`${prev.name} was frozen exactly as you left it.`, "info"); } catch (er) { toast(er.message, "error"); } finally { w.remove(); }
  }
}, true);
boot();
