import { $, h, icon, mark, clear, BRAND_NOTE, HERO_MARK } from "./dom.js";
import { api } from "./api.js";

/* Setting up a Yado One account from an invitation link. The administrator adds the account and e-mails a one-time link (/join#t=...); the new person opens it and chooses
   their own password here. The password is never e-mailed and the key pair is only made now (see vmos/staffinvite.py). The first sign-in then offers phone enrollment. */
const root = $("#root");
const POLICY = "At least 12 characters, with upper and lower case letters, a digit and a symbol.";

function card(...kids) {
  clear(root).append(h("div", { class: "lockcard" }, h("div", { title: BRAND_NOTE, style: { display: "grid", placeItems: "center", marginBottom: "18px" } }, mark(HERO_MARK)), ...kids));
}
const field = (label, input) => h("div", { class: "field", style: { textAlign: "left" } }, h("label", {}, label), input);
const shake = (form) => { form.classList.remove("shake"); void form.offsetWidth; form.classList.add("shake"); };
const input = (label, type, ac, extra) => h("input", { class: "input", type, autocomplete: ac, "aria-label": label, style: { height: "48px" }, ...(extra || {}) });

function done(name) {
  card(h("h1", {}, "Your account is ready"),
    h("p", { class: "muted", style: { margin: "10px 0 20px" } }, (name ? name + ", your" : "Your") + " password is set. Sign in to finish \u2014 the first time, Yado One will offer to pair your phone so you can approve sign-in with your fingerprint."),
    h("a", { class: "btn primary block", href: "/portal" }, icon("arrow", 18), "Sign in"));
}

function choose(token) {
  const err = h("div", { class: "err", role: "alert" });
  const n1 = input("Choose your password", "password", "new-password", { autofocus: true });
  const n2 = input("Type it again", "password", "new-password");
  const btn = h("button", { class: "btn primary block", type: "submit" }, icon("key", 18), "Set my password");
  const form = h("form", { onsubmit: async (e) => {
    e.preventDefault(); err.textContent = "";
    if (n1.value !== n2.value) { err.textContent = "The two passwords are not the same."; return n2.select(); }
    btn.disabled = true;
    try { const r = await api("/api/join/claim", { token, password: n1.value }); done(r.name); }
    catch (er) { err.textContent = er.message; shake(form); btn.disabled = false; }
  } }, field("Choose your password", n1), field("Type it again", n2), btn, err);
  card(h("h1", {}, "Choose your password"),
    h("p", { class: "muted", style: { margin: "6px 0 18px" } }, "This password is yours. It is never e-mailed, and nobody \u2014 including the administrator \u2014 can read it."),
    form, h("p", { class: "hint", style: { marginTop: "16px", textAlign: "left" } }, POLICY));
  setTimeout(() => n1.focus(), 30);
}

function nolink() {
  card(h("h1", {}, "Set up your account"),
    h("p", { class: "muted", style: { margin: "10px 0 20px" } }, "Open the link from your invitation e-mail to choose your password. It works once and for one hour; if it has expired, ask your administrator to send a new one."),
    h("a", { class: "btn", href: "/portal" }, "Go to sign in"));
}

function fromLink() {
  const m = /^#t=([A-Za-z0-9_-]{10,200})$/.exec(location.hash || "");
  if (!m) return false;
  history.replaceState(null, "", location.pathname);                 // the link's secret leaves the address bar at once
  choose(m[1]);
  return true;
}
window.addEventListener("hashchange", fromLink);
(function boot() { if (!fromLink()) nolink(); })();
