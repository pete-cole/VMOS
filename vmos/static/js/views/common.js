import { h, icon, clear, copyText, toast } from "../dom.js";
import { api } from "../api.js";

/** A screen thumbnail that refreshes itself without flicker. Call .stop() when the view goes away. */
export function thumb(vm, { live = false } = {}) {
  const img = h("img", { alt: `Screen of ${vm.name}`, style: { opacity: 0 } });
  let alive = true, timer = null, id = vm.id;
  const load = () => {
    const t = new Image();
    t.onload = () => { if (alive) { img.src = t.src; img.style.opacity = 1; } };
    t.onerror = () => { if (alive) img.style.opacity = 0; };
    t.src = `/api/vms/${id}/thumb?t=${Date.now()}`;
  };
  load();
  if (live) timer = setInterval(load, 3000);
  return { img, reload: load, stop() { alive = false; clearInterval(timer); } };
}
/** A recovery code, shown once. Whoever holds it can open the machine, so it should go on paper or into a safe, not stay in a chat. */
export function recoveryBox(code) {
  return h("div", { style: { marginTop: "10px" } }, h("div", { class: "lbl", style: { marginBottom: "6px" } }, "Recovery code (shown only now)"),
    h("div", { class: "codebox" }, code, h("button", { class: "btn sm", onclick: async () => { await copyText(code); toast("Copied.", "ok"); } }, icon("copy", 14))),
    h("p", { class: "hint", style: { marginTop: "6px" } }, "Print it or put it in a safe. It opens this machine if its owner forgets their password, and anyone who holds it can open it, so keep it offline. VMOS does not keep a copy and cannot show it again."));
}
export function emptyState(ico, title, text, ...actions) {
  return h("div", { class: "empty-art" }, icon(ico, 40), h("h3", {}, title), h("p", {}, text), actions.length ? h("div", { class: "row", style: { justifyContent: "center", marginTop: "14px" } }, actions) : null);
}
export function menuButton(items, label = "More") {
  const pop = h("div", { class: "card", style: { position: "absolute", right: 0, top: "46px", padding: "6px", minWidth: "190px", zIndex: 20, display: "none" }, role: "menu" });
  const btn = h("button", { class: "icon-btn", "aria-label": label, "aria-haspopup": "menu", onclick: (e) => { e.stopPropagation(); pop.style.display = pop.style.display === "none" ? "block" : "none"; } }, icon("more", 18));
  for (const it of items) pop.append(h("button", { class: `btn ghost sm block ${it.danger ? "danger" : ""}`, role: "menuitem", style: { justifyContent: "flex-start", border: 0 }, onclick: () => { pop.style.display = "none"; it.onclick(); } }, icon(it.icon, 16), it.label));
  const close = () => (pop.style.display = "none");
  document.addEventListener("click", close);
  const el = h("div", { style: { position: "relative" } }, btn, pop);
  el.destroy = () => document.removeEventListener("click", close);
  return el;
}
export const stateInfo = (vm, activeId) => vm.id === activeId ? { t: "Running", cls: "lit", dot: "lit" } : vm.state === "suspended" ? { t: "Frozen", cls: "ice", dot: "ice" } : { t: "Off", cls: "", dot: "" };
