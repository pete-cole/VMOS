/* The Public Preview's welcome line and its comments window (server side: vmos/previewer.py). Shared by the console's Home page and the portal's landing page. */
import { h, icon, modal, toast } from "./dom.js";
import { api } from "./api.js";

const MAX = 2000;

/** What a visitor is told wherever a machine can be made. */
export const madeNote = (minutes, made = false) => h("div", { class: "dv-note pv-made", style: { margin: "0 0 14px" } }, icon("clock", 18), h("div", {},
  h("b", {}, `${made ? "Your own machine is" : "A machine you make here is"} switched off and deleted ${minutes} minutes after it is ready. `),
  "Everything in it goes with it, the downloaded installer too, and cannot be brought back, so do not keep anything in it you need. Only you can see and use it: other visitors cannot, and you cannot see theirs. It has no network, and you can have one at a time."));
/** "12:34" until `end` (server time); `clock` is how far the server's clock is ahead of this one. */
export function timeLeft(end, clock = 0) { const s = Math.max(0, Math.round(end - clock - Date.now() / 1000)); return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`; }
/** A chip that counts down by itself, and stops when it is taken off the page. */
export function countdown(end, clock, label = "Deleted in") {
  const t = h("span", {}), el = h("span", { class: "chip warn pv-left", title: "This machine is switched off and deleted when the time is over" }, icon("clock", 14), t);
  const paint = () => { t.textContent = `${label} ${timeLeft(end, clock)}`; };
  paint(); let seen = false;
  const id = setInterval(() => { if (el.isConnected) seen = true; else if (seen) return clearInterval(id); paint(); }, 1000);
  return el;
}

/** "Welcome to Yado One Public Preview", with Yado One in the logo's own lettering (the same display face and weight as the name beside the logo in the menu). */
export const welcomeLine = () => h("span", { class: "pv-welcome" }, "Welcome to ", h("span", { class: "yw" }, "Yado One"), " Public Preview");

/** The button that opens the comments window in the page (a dialog in the site's own style, not a new browser window). `path`: where the comment goes (the portal's or the console's). */
export const commentsButton = (path, page = "") => h("button", { class: "btn pv-comments", type: "button", onclick: () => commentsDialog(path, page) }, icon("spark", 17), "Leave Comments / Recommend Improvements");

export function commentsDialog(path, page = "") {
  let kind = "comment";
  const err = h("div", { class: "err", role: "alert" });
  const text = h("textarea", { class: "input", rows: 7, maxlength: String(MAX), "aria-label": "Your comment", placeholder: "What did you like, what was confusing, what should Yado One do that it does not?", style: { width: "100%", resize: "vertical", minHeight: "150px" }, oninput: () => { left.textContent = `${MAX - text.value.length} characters left`; sync(); } });
  const left = h("div", { class: "hint", style: { textAlign: "right" } }, `${MAX} characters left`);
  const name = h("input", { class: "input", maxlength: "80", autocomplete: "off", "aria-label": "Your name or email, if you would like a reply", placeholder: "Your name or email, if you would like a reply (optional)" });
  const pick = (k, label, hint) => {
    const r = h("input", { type: "radio", name: "pv-kind", value: k, checked: k === kind, onchange: () => { kind = k; } });
    return h("label", { class: "pv-kind" }, r, h("span", {}, h("b", {}, label), h("small", {}, hint)));
  };
  const m = modal({ title: "Leave Comments / Recommend Improvements", wide: true, body: [
    h("p", { class: "muted", style: { margin: "0 0 12px" } }, "Tell us what you think of Yado One. The person who runs it reads every one.",
      page ? h("span", {}, " This is about the ", h("b", {}, page), " page.") : null),
    h("div", { class: "pv-kinds", role: "radiogroup", "aria-label": "What kind of note is this?" }, pick("comment", "A comment", "What you noticed or felt"), pick("idea", "An improvement", "Something Yado One should do or do better")),
    text, left, h("div", { style: { marginTop: "8px" } }, name),
    h("p", { class: "hint", style: { margin: "8px 0 0" } }, "When you send this, the time, your IP address and the place it is in (as far as it can be told) are saved with it."), err],
  actions: [{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Send", kind: "primary", icon: "arrow", disabled: true, close: false, onclick: send }] });
  function sync() { m.setActions([{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Send", kind: "primary", disabled: !text.value.trim(), close: false, onclick: send }]); }
  async function send() {
    if (!text.value.trim()) return false;
    err.textContent = "";
    try { await api(path, { kind, text: text.value, name: name.value, page }); m.close("sent"); toast("Thank you. Your note was sent.", "ok"); } catch (e) { err.textContent = e.message; }
    return false;
  }
  setTimeout(() => text.focus(), 0);
  return m;
}
