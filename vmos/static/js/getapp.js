/* "Yado One for your computer" on the sign-in page: install this page as an app with the browser's own "install as an app".
   There is nothing to download and no installer, so Windows' Smart App Control (which blocks any program a company has not signed)
   has nothing to block. The old downloadable Windows and Ubuntu (Electron) apps were retired to save space; vmos/desktop.py is kept
   for a future web app -- see the R&D sticky on the Smart SCRUM board. Not shown inside the app itself. */
import { h, icon } from "./dom.js";

const inApp = () => /YadoDesktop/.test(navigator.userAgent) || (window.matchMedia && matchMedia("(display-mode: standalone)").matches);        // already installed as an app, or an old packaged app

export async function getAppCard() {
  if (inApp()) return null;
  let info;
  try { const r = await fetch("/desktop/info", { cache: "no-store" }); if (!r.ok) return null; info = await r.json(); } catch { return null; }
  if (!info.https) return null;                                                                 // installing as an app needs a secure (https) address
  /* The browser's own "install as an app": no installer, so Windows' Smart App Control has nothing to block. */
  const steps = h("div", { class: "getapp-panel", hidden: true },
    h("p", { class: "hint" }, "It opens in a window of its own with a Yado One icon in the Start menu, and it is removed from ", h("b", {}, "Settings, Apps"), ". The wording differs a little between versions."),
    h("ol", { class: "getapp-steps" },
      h("li", {}, h("b", {}, "Microsoft Edge: "), "open the ", h("b", {}, "\u2026"), " menu, choose ", h("b", {}, "Apps"), ", then ", h("b", {}, "Install this site as an app"), "."),
      h("li", {}, h("b", {}, "Google Chrome: "), "open the ", h("b", {}, "\u22ee"), " menu, choose ", h("b", {}, "Cast, save and share"), ", then ", h("b", {}, "Install page as app"), ".")));
  const pwa = h("button", { class: "btn block getapp-btn", type: "button", "aria-expanded": "false", id: "getapp-pwa", onclick: (e) => { steps.hidden = !steps.hidden; e.currentTarget.setAttribute("aria-expanded", String(!steps.hidden)); } },
    h("span", { class: "osico", "aria-hidden": "true" }, icon("monitor", 22)), h("span", { class: "t" }, h("b", {}, "Install as an app (Edge or Chrome)"), h("small", {}, "nothing to download \u00b7 works with Windows' Smart App Control on")));
  return h("div", { class: "getapp" },
    h("h2", {}, "Yado One for your computer"),
    h("p", { class: "hint" }, "Open Yado One in a window of its own, with the same sign-in, your machine, the administrator console and phone approval. It uses your browser's own \u201cinstall as an app\u201d, so there is nothing to download and nothing for Windows\u2019 Smart App Control to block."),
    pwa, steps);
}
