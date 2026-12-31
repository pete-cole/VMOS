// Public Preview: a bouncing Yado-orange arrow under the "How to use this page" button, so a visitor always
// knows there is per-page help. It stays on every page (the top bar is shared across pages) and follows the
// button as the layout reflows, hiding only when the button itself isn't visible (e.g. a narrow window).
import { h } from "./dom.js";

export function mountHowtoHint() {
  if (document.querySelector(".howto-hint")) return () => {};               // already up (boot can run again on unlock)

  const svg = `<svg viewBox="0 0 92 92" width="76" height="76" fill="none" stroke="#F07A1A" stroke-width="6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <path d="M14 78 C 26 56, 42 40, 72 20"/>
      <path d="M52 19 L74 17 L72 40"/>
    </svg>`;
  const arrow = h("div", { class: "howto-hint-arrow" });
  arrow.innerHTML = svg;
  const tip = h("div", { class: "howto-hint-tip" }, "New here? Start here");
  const wrap = h("div", { class: "howto-hint", role: "note", "aria-label": "Tip: open How to use this page" }, tip, arrow);
  document.body.append(wrap);

  const btn = () => document.querySelector(".howto");
  function place() {
    const b = btn();
    if (!b || b.offsetParent === null) { wrap.style.display = "none"; return; }
    const r = b.getBoundingClientRect();
    wrap.style.display = "";
    const tipW = tip.offsetWidth || 150;                                    // centre the pill directly under the button (its 30px indent keeps it above the arrow)
    wrap.style.left = `${Math.max(10, r.left + (r.width - tipW) / 2 - 30)}px`;
    wrap.style.top = `${r.bottom + 6}px`;                                   // just below the button, arrow curving up to it
  }
  const on = (ev, fn) => { addEventListener(ev, fn); return () => removeEventListener(ev, fn); };
  const offResize = on("resize", place), offHash = on("hashchange", () => setTimeout(place, 60));
  const iv = setInterval(place, 1500);                                      // the top bar reflows with the window; keep the arrow aimed
  place();

  return function remove() { clearInterval(iv); offResize(); offHash(); wrap.remove(); };
}
