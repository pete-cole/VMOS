// The How-To Guide, reachable from every screen of the site. Two things sit together at the top right:
//   "How to use this page"  opens the part of the guide for the screen you are looking at, in a new tab;
//   "Guide"                 downloads the whole guide as one PDF.
// The pages and the PDF are built by tools/build_guide.py into static/guide/ and served at /guide/ without a sign-in.
import { h, icon } from "./dom.js";

export const GUIDE_PDF = "/guide/Yado-One-How-To-Guide.pdf";
export const guideUrl = (slug) => (slug && slug !== "index" ? `/guide/${slug}.html` : "/guide/");

/** The guide page for each screen of the console. Share & network and Security and Vulnerabilities are further split by tab (see tabGuide). */
export const ROUTE_GUIDE = {
  home: "home", machines: "machines", roles: "roles", templates: "templates", console: "screen", files: "find-files",
  restore: "restore-points", share: "net-overview", security: "sec-vulns", performance: "performance", system: "system", help: "help", app: "phone-app", transfer: "file-transfer", developers: "developers", directory: "directory", databases: "databases", storage: "storage",
  vmbackup: "vmbackup",
};
/** Tabs of Share & network (ids as in views/network.js) and of Security and Vulnerabilities (ids as in views/security.js). */
export const NET_TABS = ["start", "setups", "outside", "seclusion", "overview", "zones", "rules", "publish", "objects", "names", "limits", "filter", "threat", "vpn", "test", "connections", "history", "files"];
export const SEC_TABS = ["vulns", "machines", "history", "sources", "account", "log"];
/** Pages outside the console: the portal for a person, the unlock and set-up pages. */
export const PAGE_GUIDE = { portal: "portal", unlock: "signin", setup: "signin", signin: "signin", error: "index" };
export const tabGuide = (area, tab) => `${area === "net" ? "net" : "sec"}-${tab}`;

let current = "index", what = "this page";
const live = new Set();                          // every how-to link on screen, so a change of page or tab can retarget them

const paint = (a) => {
  a.href = guideUrl(current);
  a.title = `How to use ${what}: opens the guide in a new tab`;
  a.setAttribute("aria-label", `How to use ${what} (opens the guide in a new tab)`);
};

/** Say which guide page the screen is on now. `name` is how the screen is called, for the tooltip. Safe to call at any time. */
export function setHowto(slug, name) {
  current = slug || "index"; if (name) what = name;
  for (const a of live) {
    if (a.isConnected) a._seen = true; else if (a._seen) { live.delete(a); continue; }      // forget links whose screen has gone
    paint(a);
  }
}

/** A tabbed screen (area "net" or "sec"): point the link at the guide page for the tab being shown. `tabs` is the screen's own [id, label] list. */
export function setTabHowto(area, tab, tabs) {
  const t = tabs.find((x) => x[0] === tab);
  setHowto(tabGuide(area, tab), t ? `${t[1]} (${area === "net" ? "Share & network" : "Security and Vulnerabilities"})` : "this page");
}

/** The "How to use this page" link. Opens in a new tab. */
export function howtoLink(cls = "") {
  const a = h("a", { class: `btn sm howto ${cls}`.trim(), href: guideUrl(current), target: "_blank", rel: "noopener", "data-howto": "" }, icon("help", 16), h("span", { class: "gl" }, "How to use this page"));
  live.add(a); paint(a);
  return a;
}

/** The "Guide" button: downloads the whole guide as a PDF. */
export function guideDownload(cls = "") {
  return h("a", { class: `btn sm guidedl ${cls}`.trim(), href: GUIDE_PDF, download: "Yado-One-How-To-Guide.pdf", title: "Download the Yado One How-To Guide (PDF)", "aria-label": "Download the Yado One How-To Guide (PDF)", "data-guide-download": "" },
    icon("download", 16), h("span", { class: "gl" }, "Guide"));
}

/** Both together, as one group for the top right. `extra` (the APP button, in the console) goes to the right of them. */
export function guideLinks(cls = "", ...extra) {
  return h("span", { class: `guidebar ${cls}`.trim() }, howtoLink(), guideDownload(), ...extra);
}

/** For pages that have no top bar (unlock, set-up, errors): a small bar fixed to the top right corner. Replaced if called again. */
export function floatingGuide(slug, name) {
  document.querySelectorAll(".guidefloat").forEach((e) => e.remove());
  setHowto(slug, name);
  const bar = h("div", { class: "guidefloat" }, guideLinks());
  document.body.append(bar);
  return bar;
}
export function removeFloatingGuide() { document.querySelectorAll(".guidefloat").forEach((e) => e.remove()); }
