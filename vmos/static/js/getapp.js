/* "Yado for your computer": the downloads on the sign-in page. The apps are made by this server for this server (vmos/desktop.py). Not shown inside the app itself. */
import { h, icon, toast, copyText } from "./dom.js";

const inApp = () => /YadoDesktop/.test(navigator.userAgent);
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
  if (!win && !deb && !info.building) return null;
  const rows = [];
  if (win) rows.push(h("a", { class: "btn block getapp-btn", href: win.url, download: "Yado-Setup.exe" }, osIcon("os-windows.svg", "monitor"), h("span", { class: "t" }, h("b", {}, "Download for Windows"), h("small", {}, `${mb(win.size)} · installs for you only, no administrator needed`))));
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
  if (!rows.length) rows.push(h("p", { class: "hint" }, "The apps are being prepared on the server. Check again in a few minutes."));
  return h("div", { class: "getapp" },
    h("h2", {}, "Yado for your computer"),
    h("p", { class: "hint" }, "An app that opens straight to Yado with the same sign-in, your machine, the administrator console and phone approval. It is made by this server, for this server: it trusts only this server's certificate and opens nothing else."),
    ...rows,
    win ? h("p", { class: "hint" }, "Windows may say the publisher is unknown. That is expected: your own server made this app, it is not signed by a company.") : null);
}
