/* The Public Preview's welcome line and its comments window (server side: vmos/previewer.py). Shared by the console's Home page and the portal's landing page. */
import { h, icon, modal, toast } from "./dom.js";
import { api } from "./api.js";

const MAX = 2000;

/** "Welcome to Yado One Public Preview", with Yado One in the logo's own lettering (the same display face and weight as the name beside the logo in the menu). */
export const welcomeLine = () => h("span", { class: "pv-welcome" }, "Welcome to ", h("span", { class: "yw" }, "Yado One"), " Public Preview");

/** The button that opens the comments window in the page (a dialog in the site's own style, not a new browser window). `path`: where the comment goes (the portal's or the console's). */
export const commentsButton = (path) => h("button", { class: "btn pv-comments", type: "button", onclick: () => commentsDialog(path) }, icon("spark", 17), "Leave Comments / Recommend Improvements");

export function commentsDialog(path) {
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
    h("p", { class: "muted", style: { margin: "0 0 12px" } }, "Tell us what you think of Yado One. The person who runs it reads every one."),
    h("div", { class: "pv-kinds", role: "radiogroup", "aria-label": "What kind of note is this?" }, pick("comment", "A comment", "What you noticed or felt"), pick("idea", "An improvement", "Something Yado One should do or do better")),
    text, left, h("div", { style: { marginTop: "8px" } }, name),
    h("p", { class: "hint", style: { margin: "8px 0 0" } }, "When you send this, the time, your IP address and the place it is in (as far as it can be told) are saved with it."), err],
  actions: [{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Send", kind: "primary", icon: "arrow", disabled: true, close: false, onclick: send }] });
  function sync() { m.setActions([{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Send", kind: "primary", disabled: !text.value.trim(), close: false, onclick: send }]); }
  async function send() {
    if (!text.value.trim()) return false;
    err.textContent = "";
    try { await api(path, { kind, text: text.value, name: name.value }); m.close("sent"); toast("Thank you. Your note was sent.", "ok"); } catch (e) { err.textContent = e.message; }
    return false;
  }
  setTimeout(() => text.focus(), 0);
  return m;
}
