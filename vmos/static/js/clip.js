// Pasting from the person's own clipboard straight into a machine's screen.
//
// A VNC screen has no clipboard of its own that reaches a guest unless software inside the guest listens for it, and none does. So the
// text is TYPED into the machine, key by key, exactly as if it were typed on its keyboard. That needs nothing installed in the machine
// and works on a login screen, in a Linux terminal, in Windows and in the installer.
//
//   Ctrl+V (Cmd+V, Ctrl+Shift+V, Shift+Insert)  types what is on your computer's clipboard
//   the Paste button                            the same, for a click instead of a key
//
// The keyboard is assumed to be a US keyboard (that is what the machine's virtual keyboard is). Characters that are not on one are
// sent as they are and a machine set to another layout may show them differently; typographic quotes and dashes are straightened first.
import { h, icon, toast, modal, confirmDialog } from "./dom.js";
import { MAX_CHARS, ASK_ABOVE, SPEEDS, plan, typeSteps } from "./typing.js";

const store = {
  get(k, d) { try { return localStorage.getItem(k) ?? d; } catch { return d; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch { /* private window: it just will not be remembered */ } },
};

/**
 * Wires paste into one screen. `host` is the element that holds the screen, `getRfb()` returns the connected screen or null.
 * Returns { el, destroy }: el is the toolbar control to place beside the other screen buttons.
 */
export function attachPaste({ host, getRfb }) {
  let busy = null, mode = store.get("vmos.paste.mode", "mine") === "guest" ? "guest" : "mine", pending = 0;
  const label = h("span", {}), pill = h("aside", { class: "typing", hidden: true }, h("span", { class: "spin" }), label, h("button", { class: "btn sm", onclick: () => stop() }, "Stop (Esc)"));
  host.append(pill);

  const modeBtn = h("button", { class: "btn sm", onclick: () => { mode = mode === "mine" ? "guest" : "mine"; store.set("vmos.paste.mode", mode); draw(); toast(mode === "mine" ? "Ctrl+V now types the text from your computer's clipboard." : "Ctrl+V now goes to the machine. Use Ctrl+Shift+V to paste from your computer.", "ok"); } });
  const pasteBtn = h("button", { class: "btn sm", title: "Type the text on your computer's clipboard into the machine (Ctrl+V does the same)", onclick: () => fromClipboard(true) }, icon("clip", 16), "Paste");
  const moreBtn = h("button", { class: "btn sm", title: "Type or paste text into a box first, then send it", onclick: dialog }, "Paste from a box…");
  const el = h("span", { class: "pastebar" }, pasteBtn, moreBtn, modeBtn);
  function draw() {
    modeBtn.replaceChildren(h("span", { class: "kbd" }, "Ctrl+V"), mode === "mine" ? " → my computer" : " → the machine");
    modeBtn.title = mode === "mine" ? "Ctrl+V types the text from your computer's clipboard. Click to make Ctrl+V go to the machine instead." : "Ctrl+V goes to the machine, as it would on a real one. Ctrl+Shift+V still pastes from your computer. Click to switch.";
  }
  draw();

  function status(done, total) { pill.hidden = false; label.textContent = `Typing ${done.toLocaleString()} of ${total.toLocaleString()}…`; }
  function stop() { if (busy) busy.stopped = true; }

  async function send(text, speed = store.get("vmos.paste.speed", "normal")) {
    const rfb = getRfb();
    if (!rfb) { toast("The screen is not connected yet.", "error"); return; }
    if (busy) { toast("Still typing the last paste. Press Esc to stop it.", "info"); return; }
    const { steps, odd } = plan(text);
    if (!steps.length) { toast("The clipboard has no text to type.", "info"); return; }
    if (steps.length > MAX_CHARS) { toast(`That is ${steps.length.toLocaleString()} characters. VMOS types up to ${MAX_CHARS.toLocaleString()} at a time; put the rest in a file instead.`, "error"); return; }
    if (steps.length > ASK_ABOVE) {
      const secs = Math.ceil(steps.length / (SPEEDS[speed] || SPEEDS.normal).burst * (SPEEDS[speed] || SPEEDS.normal).gap / 1000);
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

  async function fromClipboard(ask) {
    let text = "";
    try { text = await navigator.clipboard.readText(); }
    catch { if (ask) return dialog("Your browser would not hand over the clipboard, so paste it into the box (Ctrl+V works there) and send it from here."); return; }
    if (text) send(text); else if (ask) toast("Your clipboard has no text on it.", "info");
  }

  function dialog(note) {
    const t = h("textarea", { class: "input", rows: 8, placeholder: "Paste or type the text here", style: { width: "100%", fontFamily: "ui-monospace,monospace" } });
    const sp = h("select", { class: "input", "aria-label": "Typing speed" }, Object.entries(SPEEDS).map(([k, v]) => h("option", { value: k, selected: k === store.get("vmos.paste.speed", "normal") }, v.label)));
    modal({ title: "Paste text into the machine", wide: true,
      body: [h("p", { class: "muted", style: { marginBottom: "10px" } }, typeof note === "string" ? note : "The text is typed into the machine as if you typed it, so click where it should go inside the machine first. Nothing has to be installed in the machine."), t,
        h("label", { class: "muted", style: { display: "block", marginTop: "10px" } }, "Speed ", sp)],
      actions: [{ label: "Cancel", kind: "ghost" }, { label: "Type it in", kind: "primary", onclick: () => { store.set("vmos.paste.speed", sp.value); setTimeout(() => send(t.value, sp.value), 50); } }] });
    setTimeout(() => t.focus(), 30);
  }

  // The screen swallows every key it sees, so a capture listener on the box (it runs first) sees Ctrl+V before the screen does. The key is
  // stopped before it reaches the screen but NOT cancelled, so the browser goes on to raise its own paste event, which carries the clipboard.
  const isPaste = (e) => !e.altKey && ((((e.ctrlKey || e.metaKey) && (e.code === "KeyV" || (e.key || "").toLowerCase() === "v")) || (e.shiftKey && !e.ctrlKey && e.key === "Insert")));
  const wants = (e) => mode === "mine" || (e.shiftKey && (e.key || "").toLowerCase() === "v") || (e.shiftKey && e.key === "Insert");
  function onKeyDown(e) {
    if (busy) {                                                        // someone typing on top of a paste in progress would jumble both
      e.stopPropagation(); e.preventDefault();
      if (e.key === "Escape") stop();
      return;
    }
    if (!getRfb() || !isPaste(e) || !wants(e)) return;
    e.stopPropagation();
    clearTimeout(pending);
    pending = setTimeout(() => fromClipboard(false), 300);             // no paste event arrived (some browsers): ask for the clipboard directly
  }
  function onKeyUp(e) { if (busy || (getRfb() && isPaste(e) && wants(e))) e.stopPropagation(); }
  function onPaste(e) {
    if (!getRfb() || !host.contains(document.activeElement)) return;
    const tag = (e.target && e.target.tagName) || "";
    if (/^(INPUT|TEXTAREA|SELECT)$/.test(tag) || (e.target && e.target.isContentEditable)) return;
    clearTimeout(pending);
    e.preventDefault();
    const text = e.clipboardData ? e.clipboardData.getData("text/plain") : "";
    if (text) send(text);
    else toast("Your clipboard has no text on it, so nothing was typed. Copy some text first.", "info");
  }
  host.addEventListener("keydown", onKeyDown, true);
  host.addEventListener("keyup", onKeyUp, true);
  document.addEventListener("paste", onPaste);

  return { el, send, stop, destroy() { stop(); clearTimeout(pending); host.removeEventListener("keydown", onKeyDown, true); host.removeEventListener("keyup", onKeyUp, true); document.removeEventListener("paste", onPaste); pill.remove(); } };
}
