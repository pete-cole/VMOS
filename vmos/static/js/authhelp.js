// Shared: the "first, install an authenticator app" prerequisite shown in the first-run wizard and on the
// Developers page when setting up TOTP two-factor. Links to the common free apps; any standard TOTP app works.
import { h } from "./dom.js";

const MS = "https://www.microsoft.com/en-us/security/mobile-authenticator-app";   // official page, links to both stores
const G_IOS = "https://apps.apple.com/us/app/google-authenticator/id388497605";
const G_AND = "https://play.google.com/store/apps/details?id=com.google.android.apps.authenticator2";

const link = (href, text) => h("a", { href, target: "_blank", rel: "noopener noreferrer" }, text);

export function authAppsHelp() {
  return h("div", { class: "card", style: { background: "color-mix(in srgb,var(--ice) 7%,transparent)" } },
    h("b", {}, "First, get a free authenticator app on your phone"),
    h("ul", { class: "hint", style: { margin: "8px 0 0", paddingLeft: "18px", lineHeight: "1.7" } },
      h("li", {}, link(MS, "Microsoft Authenticator"), " — iPhone & Android"),
      h("li", {}, "Google Authenticator — ", link(G_IOS, "iPhone"), " · ", link(G_AND, "Android")),
      h("li", {}, "On an iPhone you can also use the built-in codes in ", h("b", {}, "Settings → Passwords"), " — no app needed."),
      h("li", {}, "Any other standard authenticator app works too.")));
}
