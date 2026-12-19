// Typing into a machine from a phone or tablet. A phone's on-screen keyboard only appears for a text box, and the machine's screen is a picture, so this puts a small
// strip of keys above the picture (Esc, Tab, Ctrl, Alt, the arrows and so on) and a hidden text box that holds the phone's keyboard open. Whatever the phone's keyboard
// types into the box is turned into key presses for the machine, the same way the paste button types text.
import { h, icon } from "./dom.js";
import { plan } from "./typing.js";

const KEYS = {
  Esc: [0xff1b, "Escape"], Tab: [0xff09, "Tab"], Enter: [0xff0d, "Enter"], Backspace: [0xff08, "Backspace"], Delete: [0xffff, "Delete"],
  Left: [0xff51, "ArrowLeft"], Up: [0xff52, "ArrowUp"], Right: [0xff53, "ArrowRight"], Down: [0xff54, "ArrowDown"],
  Home: [0xff50, "Home"], End: [0xff57, "End"], PgUp: [0xff55, "PageUp"], PgDn: [0xff56, "PageDown"],
};
for (let i = 1; i <= 12; i++) KEYS["F" + i] = [0xffbe + i - 1, "F" + i];
const MODS = { Ctrl: [0xffe3, "ControlLeft"], Alt: [0xffe9, "AltLeft"], Shift: [0xffe1, "ShiftLeft"], Win: [0xffeb, "MetaLeft"] };
// keys a physical keyboard sends while the box has the focus, and which the box would otherwise swallow
const FROM_KEYBOARD = { Escape: "Esc", Tab: "Tab", ArrowLeft: "Left", ArrowUp: "Up", ArrowRight: "Right", ArrowDown: "Down", Home: "Home", End: "End", PageUp: "PgUp", PageDown: "PgDn", Delete: "Delete" };
for (let i = 1; i <= 12; i++) FROM_KEYBOARD["F" + i] = "F" + i;
const FILL = 40;                                         // the box always holds some text, so that the phone's Backspace has something to delete

/** Whether this looks like a device with a touch screen and no keyboard of its own (or the Yado One phone app). */
export function wantsSoftKeys() {
  try { return navigator.maxTouchPoints > 0 || matchMedia("(pointer: coarse)").matches || /VMOSApp/.test(navigator.userAgent); } catch { return false; }
}

/**
 * host: the element that holds the screen. getRfb(): the connected screen, or null. paste: what attachPaste returned (for the Paste key and for Ctrl then V), or null.
 * Returns { el, toggle, open, close, destroy, isOpen }.
 * el is the toolbar button (hidden where there is no touch screen).
 */
export function attachSoftKeys({ host, getRfb, paste = null, onChange = () => {} }) {
  let isOpen = false, composing = false, last = "", closing = false;
  const state = { Ctrl: 0, Alt: 0, Shift: 0, Win: 0 };       // 0 off, 1 for the next key, 2 held until tapped again
  const btns = {};

  const ta = h("textarea", {
    class: "softbox", rows: 1, autocapitalize: "off", autocomplete: "off", autocorrect: "off", spellcheck: "false", inputmode: "text", enterkeyhint: "enter",
    "aria-label": "Keyboard input for the machine",
  });
  const press = (name, repeat) => {
    const b = h("button", { type: "button", class: "btn sm sk", title: name === "Win" ? "Tap, then a key (Win+R, say). Tap again for the Windows key on its own." : name === "Ctrl" || name === "Alt" || name === "Shift" ? "Tap for the next key only. Tap twice to keep it held." : null }, name === "Left" ? "←" : name === "Up" ? "↑" : name === "Right" ? "→" : name === "Down" ? "↓" : name);
    wire(b, repeat, () => (name === "Paste" ? (paste && paste.fromClipboard(true)) : KEYS[name] ? tapKey(...KEYS[name]) : modifier(name)));
    if (name === "Paste") {
      b.title = "Type what is on this phone's clipboard into the machine. Hold for a box to paste into.";
      b.addEventListener("contextmenu", (e) => { e.preventDefault(); if (paste) paste.openBox(); });          // a long press
    }
    return b;
  };
  function wire(b, repeat, fire) {
    let t1 = null, t2 = null;
    const stop = () => { clearTimeout(t1); clearInterval(t2); t1 = t2 = null; };
    const hold = (e) => { e.preventDefault(); stop(); fire(); if (repeat) t1 = setTimeout(() => { t2 = setInterval(fire, 70); }, 380); };   // pressing a key must not take the focus (and the phone's keyboard) away from the box
    b.addEventListener("pointerdown", hold);
    b.addEventListener("mousedown", (e) => e.preventDefault());
    for (const ev of ["pointerup", "pointercancel", "pointerleave"]) b.addEventListener(ev, stop);
    b.addEventListener("click", (e) => { if (e.detail === 0) fire(); });                    // from a keyboard: Enter or Space on the button
  }
  const mod = (name) => { const b = press(name, false); btns[name] = b; return b; };
  function drawMods() {
    for (const [n, b] of Object.entries(btns)) { b.classList.toggle("on", state[n] > 0); b.classList.toggle("lock", state[n] === 2); b.setAttribute("aria-pressed", state[n] > 0 ? "true" : "false"); }
  }
  function modifier(name) {
    if (name === "Win" && state.Win === 1) { state.Win = 0; drawMods(); const r = getRfb(); if (r) { r.sendKey(...MODS.Win, true); r.sendKey(...MODS.Win, false); } return; }   // the Windows key on its own
    state[name] = name === "Win" ? 1 : (state[name] + 1) % 3;
    drawMods();
  }

  /** One key (or one letter) with whatever Ctrl, Alt, Win and Shift are waiting. */
  function tapKey(sym, code, shift = false) {
    const rfb = getRfb(); if (!rfb) return;
    if (paste && state.Ctrl > 0 && !state.Alt && !state.Win) {
      const l = String.fromCharCode(sym).toLowerCase();
      if (l === "v" && !(paste.guestFirst() && !shift)) {                  // Ctrl then V: the phone's clipboard, as on a computer (unless something was copied inside the machine)
        for (const n of Object.keys(state)) if (state[n] === 1) state[n] = 0;
        drawMods(); paste.fromClipboard(true); return;
      }
      if (l === "c" || l === "x") paste.noteGuestCopy();
    }
    const mods = Object.keys(state).filter((n) => state[n] > 0).map((n) => MODS[n]);
    const own = shift && !state.Shift;
    for (const m of mods) rfb.sendKey(m[0], m[1], true);
    if (own) rfb.sendKey(MODS.Shift[0], MODS.Shift[1], true);
    rfb.sendKey(sym, code || null, true); rfb.sendKey(sym, code || null, false);
    if (own) rfb.sendKey(MODS.Shift[0], MODS.Shift[1], false);
    for (const m of mods.reverse()) rfb.sendKey(m[0], m[1], false);
    let changed = false;
    for (const n of Object.keys(state)) if (state[n] === 1) { state[n] = 0; changed = true; }
    if (changed) drawMods();
  }
  function typeText(text) { for (const s of plan(text).steps) tapKey(s.sym, s.code, !!s.shift); }

  // ---- what the phone's keyboard does to the box ----
  function reset() { ta.value = "_".repeat(FILL); last = ta.value; try { ta.setSelectionRange(ta.value.length, ta.value.length); } catch { /* not focused yet */ } }
  ta.addEventListener("input", () => {
    const now = ta.value;
    let i = 0;
    const m = Math.min(now.length, last.length);
    while (i < m && now[i] === last[i]) i++;                          // the part that did not change; a correction rewrites the end of what was typed
    for (let k = 0; k < last.length - i; k++) tapKey(...KEYS.Backspace);
    typeText(now.slice(i));
    last = now;
    if (!composing && (now.length > FILL * 3 || now.length < FILL / 2)) reset();
  });
  ta.addEventListener("compositionstart", () => { composing = true; });
  ta.addEventListener("compositionend", () => { composing = false; if (ta.value.length > FILL * 3 || ta.value.length < FILL / 2) reset(); });
  ta.addEventListener("keydown", (e) => {                             // a keyboard that is attached to the phone
    const k = FROM_KEYBOARD[e.key];
    if (k && !e.isComposing) { e.preventDefault(); tapKey(...KEYS[k]); return; }
    if ((e.ctrlKey || e.altKey || e.metaKey) && e.key.length === 1) { e.preventDefault(); const s = plan(e.key.toLowerCase()).steps[0]; if (s) { for (const [n, on] of [["Ctrl", e.ctrlKey], ["Alt", e.altKey], ["Win", e.metaKey]]) if (on) state[n] = Math.max(state[n], 1); tapKey(s.sym, s.code, false); } }
  });
  // tapping the machine's picture must not close the phone's keyboard
  host.addEventListener("focusin", (e) => { if (isOpen && !closing && e.target !== ta && e.target.tagName === "CANVAS") setTimeout(() => ta.focus({ preventScroll: true }), 0); });

  const hide = h("button", { type: "button", class: "btn sm sk", title: "Hide the keyboard keys" }, icon("x", 16));
  wire(hide, false, () => close());
  const strip = h("aside", { class: "softkeys", "aria-label": "Keys for the machine" },
    hide, press("Paste"), press("Esc"), press("Tab"), mod("Ctrl"), mod("Alt"), mod("Win"), mod("Shift"),
    press("Left", true), press("Up", true), press("Down", true), press("Right", true), press("Home", true), press("End", true), press("PgUp", true), press("PgDn", true), press("Delete", true), press("Enter"),
    ...Array.from({ length: 12 }, (_, i) => press("F" + (i + 1))), ta);
  strip.hidden = true;
  host.append(strip);

  const el = h("button", { type: "button", class: "btn sm", title: "Show the keyboard, to type into the machine", onclick: () => toggle() }, icon("keyboard", 16), "Keyboard");
  if (!wantsSoftKeys()) el.style.display = "none";

  function open() {
    if (isOpen) return;
    isOpen = true; closing = false;
    strip.hidden = false; host.classList.add("kbd");
    const r = getRfb(); if (r) r.focusOnClick = false;
    reset();
    ta.focus({ preventScroll: true });
    try { ta.setSelectionRange(ta.value.length, ta.value.length); } catch { /* fine */ }
    el.classList.add("on"); onChange(true);
  }
  function close() {
    if (!isOpen) return;
    closing = true; isOpen = false;
    ta.blur(); strip.hidden = true; host.classList.remove("kbd");
    for (const n of Object.keys(state)) state[n] = 0;
    drawMods();
    const r = getRfb(); if (r) { r.focusOnClick = true; try { r.focus({ preventScroll: true }); } catch { /* closed */ } }
    el.classList.remove("on"); onChange(false);
  }
  function toggle() { if (isOpen) close(); else open(); }
  function destroy() { if (isOpen) { closing = true; isOpen = false; ta.blur(); host.classList.remove("kbd"); } strip.remove(); }
  return { el, toggle, open, close, destroy, get isOpen() { return isOpen; } };
}
