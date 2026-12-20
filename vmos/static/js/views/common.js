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
    h("p", { class: "hint", style: { marginTop: "6px" } }, "Print it or put it in a safe. It opens this machine if its owner forgets their password, and anyone who holds it can open it, so keep it offline. Yado One does not keep a copy and cannot show it again."));
}
export function emptyState(ico, title, text, ...actions) {
  return h("div", { class: "empty-art" }, icon(ico, 40), h("h3", {}, title), h("p", {}, text), actions.length ? h("div", { class: "row", style: { justifyContent: "center", marginTop: "14px" } }, actions) : null);
}
let openMenu = null;                                                      // the menu that is open right now: only one at a time
/** A three-dots button with a menu. The menu is a child of the page body while it is open (not of the card it belongs to), so no card, panel or
 *  scrolling area can cut it off; it opens downwards, or upwards when there is more room above, and always stays inside the window. */
export function menuButton(items, label = "More", look = null) {
  const pop = h("div", { class: "card menu-pop", role: "menu", style: { position: "fixed", left: 0, top: 0, padding: "6px", minWidth: look ? "320px" : "190px", maxWidth: "calc(100vw - 16px)", maxHeight: "calc(100vh - 16px)", overflowY: "auto", zIndex: 200, display: "none", flexDirection: "column" } });
  const toggle = (e) => { e.stopPropagation(); open ? close() : show(); };
  // `look` ({ text, icon, cls }) makes it a button with a word on it (like “Add storage”) in place of the three dots, and items may carry a `desc` line under their label
  const btn = look ? h("button", { class: look.cls || "btn", type: "button", "aria-label": label, "aria-haspopup": "menu", "aria-expanded": "false", onclick: toggle }, look.icon ? icon(look.icon, 16) : null, look.text, icon("down", 14))
    : h("button", { class: "icon-btn", "aria-label": label, "aria-haspopup": "menu", "aria-expanded": "false", onclick: toggle }, icon("more", 18));
  for (const it of items) pop.append(h("button", { class: `btn ghost ${look ? "" : "sm"} block ${it.danger ? "danger" : ""}`, role: "menuitem", style: { justifyContent: "flex-start", border: 0, textAlign: "left", ...(it.desc ? { height: "auto", padding: "8px 12px", alignItems: "flex-start", color: "var(--text)" } : {}) }, onclick: () => { close(); it.onclick(); } },
    icon(it.icon, look ? 18 : 16), it.desc ? h("span", { style: { display: "grid", gap: "2px", whiteSpace: "normal" } }, h("b", {}, it.label), h("small", { class: "muted", style: { fontWeight: 400 } }, it.desc)) : it.label));
  const el = h("div", { style: { position: "relative" } }, btn, pop);
  let open = false;
  function place() {
    const r = btn.getBoundingClientRect(), w = pop.offsetWidth, ht = pop.offsetHeight, m = 8, gap = 6;
    const below = innerHeight - r.bottom - gap - m, above = r.top - gap - m;
    let top = ht <= below || below >= above ? r.bottom + gap : r.top - gap - ht;             // downwards when it fits, otherwise on the side with more room
    top = Math.max(m, Math.min(top, innerHeight - ht - m));
    pop.style.left = `${Math.max(m, Math.min(r.right - w, innerWidth - w - m))}px`;           // its right edge under the button's right edge
    pop.style.top = `${top}px`;
  }
  const onScroll = (e) => {                                                                 // the menu follows its button; it closes once the button has scrolled out of sight
    if (pop.contains(e.target)) return;
    const r = btn.getBoundingClientRect();
    r.bottom < 0 || r.top > innerHeight ? close() : place();
  };
  const onKey = (e) => { if (e.key === "Escape") { close(); btn.focus(); } };
  function show() {
    if (openMenu && openMenu !== close) openMenu();
    document.body.append(pop); pop.style.display = "flex"; place();
    open = true; openMenu = close; btn.setAttribute("aria-expanded", "true");
    addEventListener("scroll", onScroll, true); addEventListener("resize", close); addEventListener("keydown", onKey);
  }
  function close() {
    if (!open) return;
    open = false; if (openMenu === close) openMenu = null;
    pop.style.display = "none"; el.append(pop); btn.setAttribute("aria-expanded", "false");        // back beside its button, where the card's own code can still find its items
    removeEventListener("scroll", onScroll, true); removeEventListener("resize", close); removeEventListener("keydown", onKey);
  }
  document.addEventListener("click", close);
  el.pop = pop;
  el.destroy = () => { close(); document.removeEventListener("click", close); pop.remove(); };
  return el;
}
export const stateInfo = (vm, activeId) => vm.id === activeId ? { t: "Running", cls: "lit", dot: "lit" } : vm.awake ? { t: "Running behind", cls: "lit", dot: "lit" } : vm.state === "suspended" ? { t: "Frozen", cls: "ice", dot: "ice" } : { t: "Off", cls: "", dot: "" };
