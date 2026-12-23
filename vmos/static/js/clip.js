// Pasting from the person's own clipboard straight into a machine's screen.
//
// A VNC screen has no clipboard of its own that reaches a guest unless software inside the guest listens for it, and none does. So the
// text is TYPED into the machine, key by key, exactly as if it were typed on its keyboard. That needs nothing installed in the machine
// and works on a login screen, in a Linux terminal, in Windows and in the installer.
//
//   Ctrl+V (Cmd+V)                  types what is on your computer's clipboard, unless you copied inside the machine since you were last on this page: then the key goes to
//                                   the machine, so copying and pasting inside it works as it would on a real one
//   Ctrl+Shift+V, Shift+Insert      always types what is on your computer's clipboard
//   Ctrl+Alt+V                      always sends a real Ctrl+V to the machine
//   Ctrl+Alt+Shift+V                a box to paste into first, with a choice of speed
//
// Every paste, including a plain Ctrl+V, types at the slow, one-key-at-a-time pace by default: testing against a real machine showed even a
// short paste can drop or misread a character at the faster pace, so slow is the safe default and fast is the one to opt into (remembered
// per browser, in the box's Speed field) for a machine known to keep up.
// There are no buttons for this on a computer. On a phone the key strip has a Paste key (hold it for the box) and Ctrl then V does the same as Ctrl+V.
//
// The keyboard is assumed to be a US keyboard (that is what the machine's virtual keyboard is). Characters that are not on one are
// sent as they are and a machine set to another layout may show them differently; typographic quotes and dashes are straightened first.
import { h, toast, modal, confirmDialog } from "./dom.js";
import { MAX_CHARS, ASK_ABOVE, SPEEDS, plan, typeSteps, releaseModifiers } from "./typing.js";

const store = {
  get(k, d) { try { return localStorage.getItem(k) ?? d; } catch { return d; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch { /* private window: it just will not be remembered */ } },
};

/**
 * Wires paste into one screen. `host` is the element that holds the screen, `getRfb()` returns the connected screen or null.
 * onFiles(files): called instead of typing when what was copied is one or more files (copied in Explorer or Finder).
 * Returns { send, stop, destroy, fromClipboard, openBox, guestFirst, noteGuestCopy }.
 */
export function attachPaste({ host, getRfb, onFiles = null }) {
  let busy = null, pending = 0, guestCopied = false, held = null;
  const label = h("span", {}), pill = h("aside", { class: "typing", hidden: true }, h("span", { class: "spin" }), label, h("button", { class: "btn sm", onclick: () => stop() }, "Stop (Esc)"));
  host.append(pill);

  function status(done, total) { pill.hidden = false; label.textContent = `Typing ${done.toLocaleString()} of ${total.toLocaleString()}…`; }
  function stop() { if (busy) busy.stopped = true; }

  async function send(text, speed = store.get("vmos.paste.speed", "slow")) {
    const rfb = getRfb();
    if (!rfb) { toast("The screen is not connected yet.", "error"); return; }
    if (busy) { toast("Still typing the last paste. Press Esc to stop it.", "info"); return; }
    const { steps, odd } = plan(text);
    if (!steps.length) { toast("The clipboard has no text to type.", "info"); return; }
    if (steps.length > MAX_CHARS) { toast(`That is ${steps.length.toLocaleString()} characters. Yado One types up to ${MAX_CHARS.toLocaleString()} at a time; put the rest in a file instead.`, "error"); return; }
    if (steps.length > ASK_ABOVE) {
      const secs = Math.ceil(steps.length / (SPEEDS[speed] || SPEEDS.slow).burst * (SPEEDS[speed] || SPEEDS.slow).gap / 1000);
      if (!(await confirmDialog({ title: "Type a lot of text?", message: `${steps.length.toLocaleString()} characters will be typed into whatever is selected inside the machine. That takes about ${secs < 90 ? secs + " seconds" : Math.round(secs / 60) + " minutes"}.`, confirm: "Type it" }))) return;
      if (!getRfb()) return;
    }
    busy = { stopped: false };
    const ctl = busy;
    status(0, steps.length);
    try {
      const n = await typeSteps(rfb, steps, { speed, ctl, progress: status });
      if (ctl.stopped) toast(`Stopped after ${n.toLocaleString()} of ${steps.length.toLocaleString()} characters.`, "info");
      else if (odd) toast(`Typed. ${odd} character${odd === 1 ? " is" : "s are"} not on a US keyboard and may not appear.`, "info");
      else if (steps.length > 40) toast("Typed.", "ok", 1800);
    } finally { busy = null; pill.hidden = true; try { rfb.focus(); } catch { /* the screen closed */ } }
  }

  // The phone app can hand over the phone's clipboard itself (a web view will not); anywhere else the browser is asked.
  async function readClipboard() {
    try { if (window.VMOSPhone && typeof window.VMOSPhone.clipboard === "function") return String(window.VMOSPhone.clipboard() || ""); } catch { /* fall through to the browser */ }
    return navigator.clipboard.readText();
  }
  async function fromClipboard(ask) {
    let text = "";
    try { text = await readClipboard(); }
    catch { if (ask) return dialog("Your browser would not hand over the clipboard, so paste it into the box (long-press, then Paste) and send it from here."); return; }
    guestCopied = false;
    if (text) send(text); else if (ask) toast("Your clipboard has no text on it.", "info");
  }

  function dialog(note) {
    const t = h("textarea", { class: "input", rows: 8, placeholder: "Paste or type the text here", style: { width: "100%", fontFamily: "ui-monospace,monospace" } });
    const sp = h("select", { class: "input", "aria-label": "Typing speed" }, Object.entries(SPEEDS).map(([k, v]) => h("option", { value: k, selected: k === store.get("vmos.paste.speed", "slow") }, v.label)));
    modal({ title: "Paste text into the machine", wide: true,
      body: [h("p", { class: "muted", style: { marginBottom: "10px" } }, typeof note === "string" ? note : "The text is typed into the machine as if you typed it, so click where it should go inside the machine first. Nothing has to be installed in the machine."), t,
        h("label", { class: "muted", style: { display: "block", marginTop: "10px" } }, "Speed ", sp)],
      actions: [{ label: "Cancel", kind: "ghost" }, { label: "Type it in", kind: "primary", onclick: () => { store.set("vmos.paste.speed", sp.value); setTimeout(() => send(t.value, sp.value), 50); } }] });
    setTimeout(() => t.focus(), 30);
  }

  // The screen swallows every key it sees, so a capture listener on the box (it runs first) sees Ctrl+V before the screen does. The key is
  // stopped before it reaches the screen but NOT cancelled, so the browser goes on to raise its own paste event, which carries the clipboard.
  const isV = (e) => e.code === "KeyV" || (e.key || "").toLowerCase() === "v";
  const isPaste = (e) => !e.altKey && (((e.ctrlKey || e.metaKey) && isV(e)) || (e.shiftKey && !e.ctrlKey && e.key === "Insert"));
  const always = (e) => (e.shiftKey && isV(e)) || (e.shiftKey && e.key === "Insert");                // Ctrl+Shift+V and Shift+Insert: always your computer's clipboard
  const wants = (e) => always(e) || !guestCopied;
  const k = (e) => (e.key || "").toLowerCase();
  const copying = (e) => (e.ctrlKey && !e.altKey && !e.metaKey && (k(e) === "c" || k(e) === "x" || e.key === "Insert")) || (e.shiftKey && !e.ctrlKey && e.key === "Delete");
  const forget = () => { guestCopied = false; };
  const sendPaste = (rfb, ctrl) => { if (!ctrl) rfb.sendKey(0xffe3, "ControlLeft", true); rfb.sendKey(0x76, "KeyV"); if (!ctrl) rfb.sendKey(0xffe3, "ControlLeft", false); };
  let swallowUp = "";
  function onKeyDown(e) {
    if (busy) {                                                        // someone typing on top of a paste in progress would jumble both
      e.stopPropagation(); e.preventDefault();
      if (e.key === "Escape") stop();
      return;
    }
    const rfb = getRfb();
    if (!rfb) return;
    if (e.ctrlKey && e.altKey && isV(e)) {                             // Ctrl+Alt+V, and Ctrl+Alt+Shift+V for the box
      e.stopPropagation(); e.preventDefault(); swallowUp = e.code;
      releaseModifiers(rfb);                                           // the machine has already seen Ctrl and Alt go down
      if (e.shiftKey) dialog(); else sendPaste(rfb, false);
      return;
    }
    if (!isPaste(e)) { if (copying(e)) guestCopied = true; return; }
    if (!wants(e)) return;
    if (always(e)) guestCopied = false;
    e.stopPropagation();
    held = { ctrl: e.ctrlKey };
    clearTimeout(pending);
    pending = setTimeout(() => fromClipboard(false), 300);             // no paste event arrived (some browsers): ask for the clipboard directly
  }
  function onKeyUp(e) { if (busy || (getRfb() && (e.code === swallowUp || (isPaste(e) && wants(e))))) { e.stopPropagation(); if (e.code === swallowUp) swallowUp = ""; } }
  function onPaste(e) {
    if (!getRfb() || !host.contains(document.activeElement)) return;
    const tag = (e.target && e.target.tagName) || "";
    if (/^(INPUT|TEXTAREA|SELECT)$/.test(tag) || (e.target && e.target.isContentEditable)) return;
    clearTimeout(pending);
    e.preventDefault();
    const text = e.clipboardData ? e.clipboardData.getData("text/plain") : "";
    const files = e.clipboardData && onFiles ? [...e.clipboardData.files] : [];
    const only = text.replace(/\r/g, "").trim();
    if (files.length && (!only || only === files.map((f) => f.name).join("\n") || files.some((f) => f.name === only))) { guestCopied = false; onFiles(files); return; }   // files, not text (Finder also puts their names on the clipboard as text)
    if (text) { guestCopied = false; send(text); }
    else { const rfb = getRfb(); if (rfb) sendPaste(rfb, !!(held && held.ctrl)); }          // nothing to type from your computer (a file, a picture): the machine gets the key, so pasting inside it still works
  }
  host.addEventListener("keydown", onKeyDown, true);
  host.addEventListener("keyup", onKeyUp, true);
  document.addEventListener("paste", onPaste);
  addEventListener("focus", forget);                                   // coming back to this page: the clipboard may have been changed elsewhere meanwhile
  const visible = () => { if (!document.hidden) forget(); };
  document.addEventListener("visibilitychange", visible);

  return {
    send, stop, fromClipboard, openBox: () => dialog(), guestFirst: () => guestCopied, noteGuestCopy: () => { guestCopied = true; },
    destroy() { stop(); clearTimeout(pending); host.removeEventListener("keydown", onKeyDown, true); host.removeEventListener("keyup", onKeyUp, true); document.removeEventListener("paste", onPaste); removeEventListener("focus", forget); document.removeEventListener("visibilitychange", visible); pill.remove(); },
  };
}
