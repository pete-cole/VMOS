// Small pieces the Storage screens share (the page itself, Shares, Network and cloud, and the cloud wizard), so they look and read the same.
import { h, icon, clear, copyText } from "../dom.js";
import { tip } from "./directory.js";

export const GB = 1024 ** 3;
export const fmt = (b) => (b == null ? "–" : b >= 1024 ** 4 ? `${(b / 1024 ** 4).toFixed(b >= 10 * 1024 ** 4 ? 0 : 1)} TB` : b >= GB ? `${(b / GB).toFixed(b >= 10 * GB ? 0 : 1)} GB` : b >= 1024 ** 2 ? `${Math.round(b / 1024 ** 2)} MB` : `${Math.round(b / 1024)} KB`);
export const pct = (a, b) => (b > 0 ? Math.min(100, Math.round((a / b) * 100)) : 0);
export const field = (label, control, { help, hint, cls = "" } = {}) => h("div", { class: `field dir-field ${cls}` }, h("label", {}, label, help ? tip(help, label) : null), control, hint ? h("div", { class: "hint" }, hint) : null);
export const note = (kind, ...kids) => h("div", { class: `dir-note ${kind}`, role: kind === "bad" ? "alert" : "note" }, icon(kind === "ok" ? "check" : kind === "info" ? "info" : "alert", 18), h("div", {}, ...kids));
export const code = (text, label) => h("div", { class: "dir-code" }, h("button", { class: "btn sm", type: "button", onclick: () => copyText(text), "aria-label": `Copy ${label || "this"}` }, icon("copy", 14), "Copy"), h("pre", {}, text));
export const chip = (text, kind = "", title = "") => h("span", { class: `chip ${kind}`, title }, text);
export const bar = (used, total, kind = "") => h("div", { class: `dbar ${kind}`, role: "img", "aria-label": `${pct(used, total)} % used` }, h("i", { style: { width: `${pct(used, total)}%` } }));
/** A share name made from any text: lower case, no spaces, up to 32 characters, starting with a letter or number. */
export const shareNameOf = (n) => String(n || "").toLowerCase().replace(/[^a-z0-9._-]+/g, "-").replace(/^[^a-z0-9]+/, "").slice(0, 32);
export const OSES = [["linux", "Linux"], ["windows", "Windows"], ["macos", "macOS"], ["freebsd", "FreeBSD"]];

/** The steps of a job the helper is doing, with a bar. */
export function jobBody(j) {
  const done = j.steps.filter((s) => s.state === "done" || s.state === "skipped").length;
  return h("div", { class: "stack", style: { gap: "10px" } },
    h("div", { class: "row", style: { gap: "10px" } }, j.state === "running" ? h("span", { class: "spin" }) : icon(j.state === "done" ? "check" : "alert", 20), h("b", {}, j.title || "Working"), h("span", { class: "muted" }, j.state === "running" ? `${done} of ${j.steps.length} steps` : j.state === "done" ? "Finished" : "Stopped")),
    bar(done, j.steps.length || 1),
    h("ol", { class: "st-steps" }, j.steps.map((s) => h("li", { class: s.state }, h("span", { class: "dot" }, s.state === "done" ? icon("check", 12) : s.state === "failed" ? icon("x", 12) : s.state === "running" ? h("span", { class: "spin" }) : ""), s.msg))),
    j.state === "failed" ? note("bad", h("b", {}, "It did not work. "), j.error || "No reason was given.", " Nothing was left half-done: it is as it was before.") : null);
}

/** A row of tabs (Windows, Linux, ...) that calls pick(key) when one is chosen. */
export function tabRow(items, current, pick, label = "Choose") {
  const row = h("div", { class: "dir-tabs", role: "tablist", "aria-label": label });
  const paint = (cur) => { clear(row).append(...items.map(([k, t]) => h("button", { class: `dir-tab ${cur === k ? "on" : ""}`, type: "button", role: "tab", "aria-selected": String(cur === k), onclick: () => { paint(k); pick(k); } }, t))); };
  paint(current);
  return row;
}

/** Steps as a numbered list: a title, a few words, a command to copy, and a link. */
export function stepList(steps, { numbered = true } = {}) {
  return h(numbered ? "ol" : "div", { class: "st-how" }, steps.map((s) => h(numbered ? "li" : "div", { class: "st-how-step" },
    h("b", {}, s.title), s.text ? h("p", { class: "muted", style: { margin: "2px 0 6px" } }, s.text) : null, s.cmd ? code(s.cmd, s.title) : null,
    s.link ? h("a", { href: s.link, target: "_blank", rel: "noopener noreferrer", class: "st-link" }, icon("globe", 14), "Open it in the cloud service's own page") : null)));
}

/** A thing to copy: an address, a user name. */
export function copyLine(label, value) {
  return h("div", { class: "st-copy" }, h("span", { class: "muted" }, label), h("code", {}, value), h("button", { class: "btn sm ghost", type: "button", "aria-label": `Copy ${label}`, onclick: () => copyText(value) }, icon("copy", 14)));
}

/** "This needs X on the server": a note with a button that installs it. `keys` are the kinds of use (net.needs); `install(packages)` resolves true when it worked. Null when everything is there. */
export function needsNote(o, keys, install) {
  const missing = [...new Set(keys.flatMap((k) => (o.net.needs[k] || []).filter((p) => o.net.packages[p] === false)))];
  if (!missing.length) return null;
  const names = missing.map((p) => o.net.names[p] || p);
  const btn = h("button", { class: "btn sm primary", type: "button", onclick: async () => {
    btn.disabled = true; btn.replaceChildren(h("span", { class: "spin" }), "Installing…");
    const ok = await install(missing);
    box.replaceWith(ok ? note("ok", h("b", {}, "Installed. "), "You can go on.") : note("bad", "It was not installed. Look at the top of the Storage page to see why."));
  } }, icon("download", 14), `Install ${names.join(" and ")} now`);
  const box = h("div", { class: "dir-note warn", role: "note" }, icon("alert", 18), h("div", { class: "stack", style: { gap: "6px" } },
    h("div", {}, h("b", {}, "The server needs ", names.join(", "), " for this. "), "It is a normal package from Ubuntu's own list. Yado One can install it for you."), h("div", {}, btn)));
  return box;
}
