/* "Yado One for your computer": the downloads on the sign-in page. The apps are made by this server for this server (vmos/desktop.py). Not shown inside the app itself. */
import { h, icon, toast, copyText } from "./dom.js";

const inApp = () => /YadoDesktop/.test(navigator.userAgent) || (window.matchMedia && matchMedia("(display-mode: standalone)").matches);        // the Yado One app, or this page already installed as an app
const mb = (n) => `${Math.max(1, Math.round(n / 1048576))} MB`;

/* The official Windows and Ubuntu logos are their owners' marks, so they are not drawn here: put the two files below next to the other pictures and they replace the plain icons. */
function osIcon(file, plain) {
  const box = h("span", { class: "osico", "aria-hidden": "true" }, icon(plain, 22));
  const im = new Image(); im.alt = ""; im.onload = () => box.replaceChildren(im); im.src = `/static/img/${file}`;
  return box;
}

export async function getAppCard() {
  if (inApp()) return null;
  let info;
  try { const r = await fetch("/desktop/info", { cache: "no-store" }); if (!r.ok) return null; info = await r.json(); } catch { return null; }
  if (!info.https) return null;
  const win = info.platforms.win, deb = info.platforms.linux;
  const rows = [];
  /* The browser's own "install as an app": no installer, so Windows' Smart App Control (which blocks any program a company has not signed) has nothing to block. */
  const steps = h("div", { class: "getapp-panel", hidden: true },
    h("p", { class: "hint" }, "It opens in a window of its own with a Yado One icon in the Start menu, and it is removed from ", h("b", {}, "Settings, Apps"), ". The wording differs a little between versions."),
    h("ol", { class: "getapp-steps" },
      h("li", {}, h("b", {}, "Microsoft Edge: "), "open the ", h("b", {}, "\u2026"), " menu, choose ", h("b", {}, "Apps"), ", then ", h("b", {}, "Install this site as an app"), "."),
      h("li", {}, h("b", {}, "Google Chrome: "), "open the ", h("b", {}, "\u22ee"), " menu, choose ", h("b", {}, "Cast, save and share"), ", then ", h("b", {}, "Install page as app"), ".")));
  rows.push(h("button", { class: "btn block getapp-btn", type: "button", "aria-expanded": "false", id: "getapp-pwa", onclick: (e) => { steps.hidden = !steps.hidden; e.currentTarget.setAttribute("aria-expanded", String(!steps.hidden)); } },
    h("span", { class: "osico", "aria-hidden": "true" }, icon("monitor", 22)), h("span", { class: "t" }, h("b", {}, "Install as an app (Edge or Chrome)"), h("small", {}, "nothing to download · works with Windows' Smart App Control on"))), steps);
  if (win) rows.push(h("a", { class: "btn block getapp-btn", href: win.url, download: "Yado-One-Setup.exe" }, osIcon("os-windows.svg", "monitor"), h("span", { class: "t" }, h("b", {}, "Download for Windows"), h("small", {}, `${mb(win.size)} · installs for you only, no administrator needed`))));
  if (deb) {
    const cmd = h("pre", { class: "getapp-cmd", hidden: true }, deb.command || "");
    const panel = h("div", { class: "getapp-panel", hidden: true },
      deb.command ? h("p", { class: "hint" }, "Open a terminal on Ubuntu, paste this and press Enter. It asks for your password once.") : h("p", { class: "hint" }, "Open this page from the address your server's certificate is for to see the command."),
      cmd,
      h("div", { class: "getapp-actions" },
        deb.command ? h("button", { class: "btn sm", type: "button", onclick: async () => { await copyText(deb.command); toast("Copied. Paste it in a terminal.", "ok"); } }, icon("copy", 15), "Copy the command") : null,
        h("a", { class: "btn sm ghost", href: deb.url, download: "yado.deb" }, icon("download", 15), `Or download the package (${mb(deb.size)})`)),
      h("p", { class: "hint" }, "To remove it later: ", h("code", {}, "sudo apt remove yado")));
    if (deb.command) cmd.hidden = false;
    rows.push(h("button", { class: "btn block getapp-btn", type: "button", "aria-expanded": "false", onclick: (e) => { panel.hidden = !panel.hidden; e.currentTarget.setAttribute("aria-expanded", String(!panel.hidden)); } },
      osIcon("os-ubuntu.svg", "terminal"), h("span", { class: "t" }, h("b", {}, "Install on Ubuntu"), h("small", {}, `${mb(deb.size)} · one command · removes with apt`))), panel);
  }
  if (!win && !deb && info.building) rows.push(h("p", { class: "hint" }, "The downloadable apps are being prepared on the server. Check again in a few minutes."));
  return h("div", { class: "getapp" },
    h("h2", {}, "Yado One for your computer"),
    h("p", { class: "hint" }, "Yado One in a window of its own, with the same sign-in, your machine, the administrator console and phone approval. The downloadable apps are made by this server, for this server: they trust only this server's certificate and open nothing else."),
    ...rows,
    win ? h("p", { class: "hint getapp-sac" }, "The Windows installer is made by your own server and no company has signed it. If Windows 11's ", h("b", {}, "Smart App Control"), " is on, it blocks the installer and offers no way to allow it: use ", h("b", {}, "Install as an app"), " above instead. Without Smart App Control, choose ", h("b", {}, "More info, then Run anyway"), ".") : null);
}
