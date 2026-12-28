// DOM helpers, icons, toasts and dialogs. Nothing here ever injects raw HTML: every string is a text node.
// Native append()/replaceChildren() turn null into the text "null". Conditional children are everywhere in this UI, so skip them globally.
import { WINDOW_PW, mode } from "./api.js";
import { LOGO_FULL, LOGO_SMALL, LOGO_WORD, LOGO_TIGHT } from "./logo.js";
for (const m of ["append", "prepend", "replaceChildren"]) {
  const native = Element.prototype[m];
  Element.prototype[m] = function (...kids) { return native.apply(this, kids.flat(Infinity).filter((k) => k != null && k !== false)); };
}
export const $ = (s, r = document) => r.querySelector(s);
export const $$ = (s, r = document) => [...r.querySelectorAll(s)];

export function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "style" && typeof v === "object") Object.assign(el.style, v);
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (["value", "checked", "disabled", "selected", "readOnly"].includes(k)) el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  add(el, kids);
  if (tag === "select" && attrs && attrs.value != null) el.value = attrs.value;
  return el;
}
export function add(el, kids) {
  for (const k of kids.flat(Infinity)) if (k != null && k !== false) el.append(k.nodeType ? k : document.createTextNode(String(k)));
  return el;
}
export const clear = (el) => { el.replaceChildren(); return el; };

const P = {
  home: "M3 11l9-8 9 8M5 10v10h5v-6h4v6h5V10", cube: "M12 2l9 5v10l-9 5-9-5V7zM12 12l9-5M12 12v10M12 12L3 7",
  monitor: "M3 4h18v12H3zM8 20h8M12 16v4", search: "M11 4a7 7 0 100 14 7 7 0 000-14zM21 21l-4.3-4.3",
  rewind: "M3 12a9 9 0 109-9 9 9 0 00-6.4 2.6L3 8M3 3v5h5M12 7v5l3 2", share: "M4 12v7h16v-7M12 3v12M8 7l4-4 4 4",
  shield: "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6zM9 12l2 2 4-4", pulse: "M3 12h4l3-8 4 16 3-8h4", cross: "M9 4h6v5h5v6h-5v5h-6v-5h-5v-6h5z", chip: "M7 7h10v10H7zM10 10h4v4h-4zM9 3v4M15 3v4M9 17v4M15 17v4M3 9h4M3 15h4M17 9h4M17 15h4",
  help: "M12 22a10 10 0 100-20 10 10 0 000 20zM9.5 9a2.5 2.5 0 115 0c0 2-2.5 2-2.5 4M12 17h.01",
  lock: "M6 10V7a6 6 0 1112 0v3M5 10h14v11H5z", unlock: "M6 10V7a6 6 0 0111-3M5 10h14v11H5z", play: "M7 4l13 8-13 8z",
  pause: "M7 4h3v16H7zM14 4h3v16h-3z", power: "M12 2v10M6.3 6.3a8 8 0 1011.4 0", plus: "M12 5v14M5 12h14",
  upload: "M12 16V4M7 9l5-5 5 5M4 20h16", trash: "M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13", sliders: "M4 6h9M17 6h3M4 12h3M11 12h9M4 18h11M19 18h1M15 4v4M9 10v4M17 16v4",
  copy: "M9 9h11v11H9zM5 15V4h11", check: "M4 12l5 5L20 6", x: "M5 5l14 14M19 5L5 19", alert: "M12 3l10 18H2zM12 10v5M12 18h.01",
  info: "M12 22a10 10 0 100-20 10 10 0 000 20zM12 11v6M12 7.5h.01", right: "M9 5l7 7-7 7", down: "M5 9l7 7 7-7", download: "M12 4v12M7 11l5 5 5-5M4 20h16",
  sun: "M12 16a4 4 0 100-8 4 4 0 000 8zM12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.5 1.5M17.5 17.5L19 19M5 19l1.5-1.5M17.5 6.5L19 5",
  moon: "M20 14A8 8 0 1110 4a7 7 0 0010 10z", key: "M8 20a4 4 0 100-8 4 4 0 000 8zM11 13l9-9M16 8l3 3", drive: "M3 14h18v6H3zM3 14l3-9h12l3 9M7 17h.01",
  cpu: "M6 6h12v12H6zM9 9h6v6H9zM9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4", clock: "M12 22a10 10 0 100-20 10 10 0 000 20zM12 7v5l3 2",
  file: "M6 2h8l5 5v15H6zM14 2v5h5", folder: "M3 6h6l2 2h10v12H3z", refresh: "M20 12a8 8 0 11-3-6.2M20 4v5h-5", max: "M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5",
  keyboard: "M3 6h18v12H3zM7 10h.01M11 10h.01M15 10h.01M7 14h10", clip: "M9 4h6v3H9zM7 5H5v16h14V5h-2", spark: "M12 3l2 6 6 2-6 2-2 6-2-6-6-2 6-2z",
  more: "M12 5h.01M12 12h.01M12 19h.01", disc: "M12 22a10 10 0 100-20 10 10 0 000 20zM12 14a2 2 0 100-4 2 2 0 000 4z", arrow: "M5 12h14M13 6l6 6-6 6",
  eye: "M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12zM12 15a3 3 0 100-6 3 3 0 000 6z", eyeoff: "M3 3l18 18M10.6 6.2A9.7 9.7 0 0112 6c6 0 10 6 10 6a17 17 0 01-3 3.6M6.5 7.6C3.9 9.4 2 12 2 12s4 7 10 7c1.6 0 3-.4 4.3-1M9.9 9.9a3 3 0 004.2 4.2",
  phone: "M8 2h8a1 1 0 011 1v18a1 1 0 01-1 1H8a1 1 0 01-1-1V3a1 1 0 011-1zM11 18.5h2",
  terminal: "M4 5h16v14H4zM8 10l3 2-3 2M13 14h3", bolt: "M13 2L4 14h7l-1 8 9-12h-7z", wifi: "M2 9a15 15 0 0120 0M5 12.5a10 10 0 0114 0M8.5 16a5 5 0 017 0M12 19.5h.01",
  globe: "M12 22a10 10 0 100-20 10 10 0 000 20zM2 12h20M12 2c3 3 4.5 6.5 4.5 10S15 19 12 22M12 2C9 5 7.5 8.5 7.5 12S9 19 12 22", net: "M9 3h6v5H9zM3 16h6v5H3zM15 16h6v5h-6zM12 8v4M6 16v-4h12v4", up: "M5 15l7-7 7 7",
  user: "M12 12a4 4 0 100-8 4 4 0 000 8zM4 21a8 8 0 0116 0", logout: "M10 4H6a2 2 0 00-2 2v12a2 2 0 002 2h4M15 8l4 4-4 4M19 12H9", db: "M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3", list: "M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01", box: "M21 8l-9-5-9 5v8l9 5 9-5zM3 8l9 5 9-5M12 13v8",
};
export function icon(name, size = 20, cls = "") {
  const d = (P[name] || P.info).split("M").filter(Boolean).map((s) => `<path d="M${s}"/>`).join("");
  const svg = new DOMParser().parseFromString(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="${size}" height="${size}" class="i ${cls}" aria-hidden="true">${d}</svg>`, "image/svg+xml").documentElement;
  return document.importNode(svg, true);
}

/** The soft hint shown when the mouse rests on the logo: where the name comes from. */
export const BRAND_NOTE = "Yado (宿) is the Japanese word for “inn”: a safe place to stay. Yado One: one safe place for all your IT.";

/** The name beside the logo, as text: “Yado One”, and under it “ONE” spread to the same width, in the same face (the picture of the logo does the same). */
export function wordmark() {
  return h("span", { class: "wm", role: "img", "aria-label": "Yado One" }, h("b", { "aria-hidden": "true" }, "Yado"), h("i", { "aria-hidden": "true" }, ...["O", "N", "E"].map((c) => h("u", {}, c))));
}

/** The Yado One mark: an orange tile with an old Japanese roof over a computer chip. The roof's tile lines turn orange one after another, left to right, and small
 *  beams of orange light run along the chip's wires. Small sizes get a plainer chip so it still reads; from 64 pixels up the word Yado One stands under the house in
 *  black (`word`, on by default from 64, never in the sidebar where the name sits beside it). The logo keeps moving even when the phone or PC is set to remove
 *  animations (app.css exempts it). The pictures are drawn by tools/logo.py. `lit` is no longer used; `dance = false` gives a mark that does not move. */
let logoCount = 0;
function drawMark(pic, size, dance) {
  const src = pic.replaceAll("@", `y${++logoCount}`).replace("<svg ", `<svg xmlns="http://www.w3.org/2000/svg" width="${size}" height="${size}" `);
  const svg = document.importNode(new DOMParser().parseFromString(src, "image/svg+xml").documentElement, true);
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("draggable", "false");                        // the logo is decorative: a WebView otherwise lets you drag it around like an image
  svg.removeAttribute("role"); svg.removeAttribute("aria-label");
  if (!dance) svg.classList.add("still");
  return svg;
}
export function mark(size = 28, lit = 4, dance = true, word = size >= 64) {
  return drawMark(size < 48 ? LOGO_SMALL : word ? LOGO_WORD : LOGO_FULL, size, dance);
}
/** The logo for the corner of the sidebar: the house fills 90% of the tile and the lines are heavier so it stays clear at 64 pixels. It does not move: at this size the
 *  animation is too small to see, so the corner logo is a still picture (the big ones on the lock screen, sign-in and Home page are the moving ones). */
export function brandMark(size = 64) { return drawMark(LOGO_TIGHT, size, false); }

/** The big logo on the lock screen, the sign-in page and the Home page: as wide as the words "Your vault is sealed" in the lock screen's heading (271 pixels at 30 pixel type). */
export const HERO_MARK = 272;

export const fmtBytes = (b) => (b == null ? "–" : b < 1024 ? `${b} B` : b < 1024 ** 2 ? `${(b / 1024).toFixed(0)} KB` : b < 1024 ** 3 ? `${(b / 1024 ** 2).toFixed(b < 1024 ** 2 * 10 ? 1 : 0)} MB` : `${(b / 1024 ** 3).toFixed(b < 1024 ** 3 * 10 ? 1 : 0)} GB`);
export function ago(ts) {
  if (!ts) return "never";
  const s = Date.now() / 1000 - ts;
  if (s < 45) return "just now"; if (s < 3600) return `${Math.round(s / 60)} min ago`; if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  const d = Math.round(s / 86400); return d === 1 ? "yesterday" : `${d} days ago`;
}
export async function copyText(text) {
  try { await navigator.clipboard.writeText(text); } catch {
    const t = h("textarea", { style: { position: "fixed", opacity: 0 } }); t.value = text; document.body.append(t); t.select(); document.execCommand("copy"); t.remove();
  }
  toast("Copied", "ok", 1600);
}

export function toast(msg, kind = "info", ms = 4200) {
  const life = kind === "error" ? Math.max(ms, 7000) : ms;
  const host = $("#toasts");
  const same = typeof msg === "string" && [...host.children].find((c) => c._msg === msg && c._kind === kind);
  if (same) { clearTimeout(same._tmr); same._tmr = setTimeout(() => same.remove(), life); return same; }   // don't stack identical toasts (e.g. several requests failing at once); refresh the one that's showing
  const t = h("div", { class: "toast " + kind }, icon(kind === "error" ? "alert" : kind === "ok" ? "check" : "info", 18), h("div", {}, msg));
  t._msg = msg; t._kind = kind;
  $("#toasts").append(t); t._tmr = setTimeout(() => t.remove(), life); return t;
}

export function modal({ title, body, actions = [], wide = false, kind = "", closable = true } = {}) {
  const dlg = h("dialog", { class: `modal ${wide ? "wide" : ""} ${kind}`, "aria-label": title });
  const bodyEl = h("div", { class: "mb" }, body);
  const foot = h("div", { class: "mf" });
  dlg.append(h("div", { class: "mh" }, h("h2", {}, title), closable ? h("button", { class: "icon-btn", "aria-label": "Close", onclick: () => dlg.close() }, icon("x", 18)) : null), bodyEl, foot);
  const done = new Promise((res) => dlg.addEventListener("close", () => { dlg.remove(); res(dlg.returnValue); }));
  dlg.addEventListener("cancel", (e) => { if (!closable) e.preventDefault(); });
  const api = { el: dlg, body: bodyEl, close: (v = "") => dlg.close(v), done, setActions(list) {
    clear(foot);
    for (const a of list) foot.append(h("button", { class: `btn ${a.kind || ""}`, disabled: a.disabled, onclick: async (e) => { if (a.onclick) { const r = await a.onclick(e, api); if (r === false) return; } if (a.close !== false) api.close(a.value || "ok"); } }, a.icon ? icon(a.icon, 17) : null, a.label));
  } };
  api.setActions(actions);
  document.body.append(dlg); dlg.showModal();
  return api;
}
export function confirmDialog({ title, message, confirm = "Confirm", danger = false, extra }) {
  return new Promise((res) => {
    const m = modal({ title, body: [h("p", { class: "muted" }, message), extra || null], actions: [{ label: "Cancel", kind: "ghost", close: true, value: "no" }, { label: confirm, kind: danger ? "danger" : "primary", value: "yes" }] });
    m.done.then((v) => res(v === "yes"));
  });
}
/** Filled in by adminwin.js: whether this console's admin window is open, and how to open one. (dom.js cannot import it: it would loop.) */
export const adminHook = { open: () => false, start: async () => false, phoneOk: () => false, phone: async () => false, choices: [[15, "15 minutes"], [30, "30 minutes"], [60, "1 hour"], [1440, "24 hours"]] };
/** Admin re-authentication. Resolves to the password, or null if cancelled. While the admin window is open it does not ask and resolves to
 *  WINDOW_PW, which api() sends as an empty password. force: always ask (opening a window needs the real password). choose: offer to open a window from here. */
export function askAdmin(why, { force = false, choose = true } = {}) {
  if (!force && (adminHook.open() || mode.preview)) return Promise.resolve(WINDOW_PW);               // the Public Preview is never asked: what it may do needs no password, and the rest is refused
  return new Promise((res) => {
    const inp = h("input", { class: "input", type: "password", autocomplete: "off", "aria-label": "Admin password", onkeydown: (e) => { if (e.key === "Enter") { e.preventDefault(); go(); } } });   // preventDefault: otherwise the Enter also "presses" the button that gets focus back when this closes, and the question is asked twice
    const keep = choose ? h("select", { class: "input", "aria-label": "After this, stop asking for the admin password", style: { marginTop: "6px" } }, h("option", { value: "0" }, "Just this change"), adminHook.choices.map(([m, t]) => h("option", { value: String(m) }, t))) : null;
    let val = null, viaPhone = false;
    const go = () => { if (inp.value) { val = inp.value; m.close("ok"); } };
    const phone = choose && !force && adminHook.phoneOk() ? h("button", { class: "btn", type: "button", onclick: () => { viaPhone = true; m.close("phone"); } }, icon("phone", 16), "Approve on my phone instead") : null;
    const m = modal({ title: "Admin password", kind: "admin", body: [h("p", { class: "muted", style: { marginBottom: "14px" } }, why), inp,
      keep ? h("div", { class: "field", style: { marginTop: "14px" } }, h("label", {}, "After this, stop asking for"), keep, h("div", { class: "hint" }, "Typing the password once opens an admin window. You can go back to normal from the key button at the top.")) : null,
      phone ? h("div", { style: { marginTop: "12px" } }, phone, h("div", { class: "hint", style: { marginTop: "6px" } }, "Your phone asks for your fingerprint. The length chosen above is used (15 minutes if you chose Just this change).")) : null,
      h("p", { class: "hint", style: { marginTop: "10px" } }, "This is the second password you chose, not the one that unlocks your vault.")],
      actions: [{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Approve", kind: "admin", icon: "key", close: false, onclick: go }] });
    m.done.then(async () => {
      const pw = val, mins = keep ? +keep.value : 0; inp.value = ""; val = null;
      if (viaPhone) return res((await adminHook.phone(mins || 15)) ? WINDOW_PW : null);        // the phone opened the window: the change goes ahead on it
      if (pw && mins && !(await adminHook.start(mins, pw))) return res(null);      // a wrong password is explained by the window, and nothing goes ahead
      res(pw);
    });
    setTimeout(() => inp.focus(), 50);
  });
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------
// Keeping the cursor where the person put it.
// A page that refreshes itself by taking its content out of the document and putting it back, even the very same fields, makes the browser drop the cursor (the highlighted field goes
// dull in the middle of a word). This watches for exactly that, and only that: the field the person was typing in is back in the page, nothing else has the cursor, and the person did not
// move it (no click or key press has just happened). Then the cursor goes back, with the same selection. A field that was thrown away and made again is the page's own business: see editing().
const TEXTY = (e) => !!e && e.nodeType === 1 && (e.tagName === "TEXTAREA" || e.tagName === "SELECT" || (e.tagName === "INPUT" && !/^(checkbox|radio|button|submit|reset|file|range|color|image|hidden)$/.test(e.type)));
let held = null, inUserTask = false;
const dirtied = new WeakSet();                                  // fields the person has typed in (a page that refreshes itself leaves a page alone while these hold unsaved typing)
const aim = () => {
  const a = document.activeElement;
  if (!TEXTY(a)) return;
  let s = null, e = null, d = null;
  try { s = a.selectionStart; e = a.selectionEnd; d = a.selectionDirection; } catch { /* a type with no selection (number, email) */ }
  held = { el: a, s, e, d };
};
const userTask = () => { inUserTask = true; setTimeout(() => { inUserTask = false; }, 0); };
for (const ev of ["pointerdown", "mousedown", "touchstart", "keydown"]) addEventListener(ev, userTask, true);
for (const ev of ["focusin", "input", "keyup", "select", "pointerup", "click"]) addEventListener(ev, aim, true);
addEventListener("input", (e) => { if (e.isTrusted && TEXTY(e.target)) dirtied.add(e.target); }, true);
addEventListener("focusout", (e) => { if (held && e.target === held.el && inUserTask) held = null; }, true);        // the person clicked or tabbed away: leave it
const nativeBlur = HTMLElement.prototype.blur;
HTMLElement.prototype.blur = function (...a) { if (held && this === held.el) held = null; return nativeBlur.apply(this, a); };      // a page that lets go of a field on purpose means it
new MutationObserver(() => {
  if (!held || !held.el.isConnected || document.activeElement === held.el) return;
  if (document.activeElement && document.activeElement !== document.body) return;                              // the cursor went somewhere on purpose
  const { el, s, e, d } = held;
  el.focus({ preventScroll: true });
  if (s != null) { try { el.setSelectionRange(s, e, d || "none"); } catch { /* not selectable */ } }
}).observe(document.documentElement, { childList: true, subtree: true });

/** True while the person is in the middle of typing in `root`: the cursor is in a field there, or a field there holds typing that has not been saved yet. A page that refreshes itself on a timer
 *  asks this first and tries again later, so that what is being typed is never torn down. */
export function editing(root = document) {
  const a = document.activeElement;
  if (root.contains(a) && (TEXTY(a) || (a && a.tagName === "SELECT"))) return true;
  return [...root.querySelectorAll("input, textarea")].some((f) => dirtied.has(f) && f.isConnected && f.value !== "");
}
