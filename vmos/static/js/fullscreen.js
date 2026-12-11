// Full screen for the machine's screen. The browser's own full-screen mode is used where there is one. Inside the phone app it is not always there (the app has to
// allow it, and older copies of the app do not), so then the screen fills the whole window instead, with a button to leave. The phone's back button leaves it too.
import { h, icon } from "./dom.js";

const nativeEl = () => document.fullscreenElement || document.webkitFullscreenElement || null;
const nativeOk = (el) => !!(el.requestFullscreen || el.webkitRequestFullscreen) && !!(document.fullscreenEnabled || document.webkitFullscreenEnabled);

/** box: the element that holds the screen. Returns { toggle, on, destroy }. */
export function fullScreen(box, { extra = () => [] } = {}) {
  let page = false, bar = null, pushed = false;
  const tell = () => { dispatchEvent(new Event("resize")); };            // the screen fits itself to its box when the window changes size

  function enterPage() {
    if (page) return;
    page = true;
    box.classList.add("pagefull");
    document.documentElement.classList.add("hasfull");
    bar = h("span", { class: "fullbar" }, ...extra(), h("button", { class: "btn sm exitfull", title: "Leave full screen", onclick: () => leavePage() }, icon("x", 16), "Exit full screen"));
    box.append(bar);
    try { history.pushState({ vmosFull: 1 }, ""); pushed = true; } catch { pushed = false; }
    tell();
  }
  function settle() {                                                    // the page is back to normal: no history entry to undo, nothing left behind
    page = false; box.classList.remove("pagefull"); document.documentElement.classList.remove("hasfull");
    if (bar) { bar.remove(); bar = null; }
    tell();
  }
  function leavePage() {
    if (!page) return;
    const undo = pushed && history.state && history.state.vmosFull;
    pushed = false; settle();
    if (undo) { try { history.back(); } catch { /* nothing to undo */ } }
  }
  const popped = () => { if (page) { pushed = false; settle(); } };     // the back button was pressed: that already undid the history entry
  const changed = () => {
    if (nativeEl() === box && page) { pushed = false; leavePage(); }     // the real full screen arrived after all: use that one
    tell();
  };
  addEventListener("popstate", popped);
  document.addEventListener("fullscreenchange", changed);
  document.addEventListener("webkitfullscreenchange", changed);

  function toggle() {
    if (page) return leavePage();
    if (nativeEl()) { (document.exitFullscreen || document.webkitExitFullscreen).call(document); return; }
    if (!nativeOk(box)) return enterPage();
    try {
      const p = (box.requestFullscreen || box.webkitRequestFullscreen).call(box);
      if (p && p.catch) p.catch(() => enterPage());
    } catch { return enterPage(); }
    setTimeout(() => { if (!page && nativeEl() !== box) enterPage(); }, 700);     // some web views say nothing at all when they cannot do it
  }
  function destroy() {
    removeEventListener("popstate", popped);
    document.removeEventListener("fullscreenchange", changed);
    document.removeEventListener("webkitfullscreenchange", changed);
    if (page) { if (pushed) { try { history.replaceState(null, ""); } catch { /* fine */ } } pushed = false; settle(); }
    if (nativeEl() === box) { try { (document.exitFullscreen || document.webkitExitFullscreen).call(document); } catch { /* fine */ } }
  }
  return { toggle, destroy, get on() { return page || nativeEl() === box; } };
}
