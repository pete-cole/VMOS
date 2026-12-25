// The SmartSecurity pop-up: shown on any screen when a machine was cut off or flagged and the administrator has not yet seen it. "Later" marks it seen; it speaks again only if it gets worse.
import { h, icon, modal } from "./dom.js";
import { S } from "./store.js";
import { api } from "./api.js";
import { go, here } from "./nav.js";

let showing = false;
const seen = new Set();                                                       // alerts already shown in this browser tab (the server also remembers "Later")
export function maybeSmartAlert() {
  const a = S.smart;
  if (showing || !a || !a.flags || !a.flags.length || here() === "smartsec") return;        // on the SmartSecurity page the alert itself is on screen
  if (document.querySelector("dialog[open], .tour-veil")) return;
  const fresh = a.flags.filter((f) => !seen.has(`${f.id}:${f.state}:${f.isolated}`));
  if (!fresh.length) return;
  fresh.forEach((f) => seen.add(`${f.id}:${f.state}:${f.isolated}`));
  popup(fresh[0], a.total - 1, true);
}
/** The box itself. The SmartSecurity page can also show it for any alert ("Show the pop-up"), without marking anything. */
export function popup(f, more = 0, mark = false) {
  showing = true;
  const seenIt = () => { if (mark) api(`/api/smart/flag/${f.id}/ack`, {}).catch(() => {}); };
  const crit = f.state === "critical";
  const body = [
    h("p", { class: crit ? "ss-pop bad" : "ss-pop" }, icon(f.isolated ? "shield" : "alert", 22, crit ? "bad" : "warn"),
      f.isolated ? ` ${f.name} was cut off from the network and flagged as possibly infected. It has no Internet and cannot reach other machines.` : ` ${f.name} did something unusual and was flagged.`),
    h("h4", {}, "Why"), h("ul", { class: "ss-why" }, f.reasons.map((r) => h("li", {}, h("span", { class: `dot ${r.level === "high" ? "bad" : "warn"}` }), h("div", {}, r.text)))),
    h("h4", {}, "What to do"), h("ul", { class: "ss-do" }, f.recommended.map((x) => h("li", {}, x))),
    more > 0 ? h("p", { class: "hint" }, `and ${more} more alert${more === 1 ? "" : "s"} on the SmartSecurity page`) : null];
  const m = modal({ title: crit ? `Possible infection: ${f.name}` : `Warning: ${f.name}`, kind: "valert", body, actions: [
    { label: "Later", kind: "ghost", onclick: seenIt },
    { label: "Open SmartSecurity", kind: "primary", icon: "shield", onclick: () => { seenIt(); go("smartsec"); } }] });
  m.done.then(() => { showing = false; });
}
