// Public Preview: a bouncing Yado-orange arrow in the lower-left of the top bar, pointing up-right at the
// "How to use this page" button, so a first-time visitor notices there is per-page help. It follows the button
// as the layout reflows, and bows out the moment the visitor opens the guide once (remembered per browser).
import { h } from "./dom.js";

const SEEN = "vmos.preview.howto";

export function mountHowtoHint() {
  if (document.querySelector(".howto-hint")) return () => {};               // already up (boot can run again on unlock)
  try { if (localStorage.getItem(SEEN)) return () => {}; } catch { /* private window: show it */ }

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

  function dismiss() {
    try { localStorage.setItem(SEEN, "1"); } catch { /* private window */ }
    clearInterval(iv); offResize(); offHash(); document.removeEventListener("click", onClick, true);
    wrap.remove();
  }
  function onClick(e) { if (e.target.closest(".howto")) dismiss(); }        // they found it: stop pointing
  document.addEventListener("click", onClick, true);
  place();
  return dismiss;
}
