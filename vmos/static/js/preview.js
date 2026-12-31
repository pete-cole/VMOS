import { $, h, icon, mark, clear, BRAND_NOTE, HERO_MARK } from "./dom.js";
import { api } from "./api.js";

/* The public front door: join the Public Preview with an e-mail address (a one-time link is e-mailed, and you choose your own password on the page it opens), or sign in. */
const root = $("#root");
const POLICY = "At least 12 characters, with upper and lower case letters, a digit and a symbol.";
let info = { open: false, signup: false, portal: false, ttl_hours: 24, minutes: 15 };
const sharedNote = () => (info.shared ? "Everyone trying the Public Preview shares one demo machine. It is set back to a clean copy on its own, at least once a day and whenever somebody's time is over, even while you are using it, so please do not leave anything on it you want to keep, and know that someone else may have left things there before you. You can also make" : "You can make") + ` a machine of your own, which no other visitor can see or use. It is switched off and deleted ${info.minutes || 15} minutes after it is ready.`;
const ttlNote = () => info.ttl_hours ? ` If you join by e-mail, your own sign-in also stops working after ${info.ttl_hours} hour${info.ttl_hours === 1 ? "" : "s"} — just ask for a new link here to start again.` : "";

function card(...kids) {
  clear(root).append(h("div", { class: "lockcard" }, h("div", { title: BRAND_NOTE, style: { display: "grid", placeItems: "center", marginBottom: "18px" } }, mark(HERO_MARK)), ...kids));
}
const field = (label, input) => h("div", { class: "field", style: { textAlign: "left" } }, h("label", {}, label), input);
const shake = (form) => { form.classList.remove("shake"); void form.offsetWidth; form.classList.add("shake"); };
const input = (label, type, ac, extra) => h("input", { class: "input", type, autocomplete: ac, "aria-label": label, style: { height: "48px" }, ...(extra || {}) });

let pollTimer = null;
async function enter(email, password, err, btn, form) {
  try {
    const r = await api("/api/portal/login", { name: email, password });
    if (r && r.queued) { queued(r); return; }                           // the Public Preview is full: wait in line
    location.replace("/portal");
  }
  catch (er) { err.textContent = er.message; shake(form); btn.disabled = false; }
}

function queued(r) {
  if (pollTimer) clearInterval(pollTimer);
  const err = h("div", { class: "err", role: "alert" });
  const pos = h("div", { style: { fontSize: "30px", fontWeight: "800", letterSpacing: "-0.5px", color: "#F07A1A", margin: "10px 0 2px" } }, "");
  const setPos = (n) => { pos.textContent = n <= 1 ? "You're next — hold on…" : ("You're number " + n + " in line"); };
  setPos(r.position);
  card(h("h1", {}, "You're in the queue"),
    h("p", { class: "muted", style: { margin: "6px 0 14px" } }, "The Public Preview is full right now — up to " + r.max + " people use it at a time. You'll be let in automatically the moment a spot opens, so just keep this page open."),
    pos, h("p", { class: "hint", style: { marginTop: "4px" } }, "Checking for a free spot every few seconds…"), err);
  const tick = async () => {
    try {
      const q = await api("/api/preview/queue", { ticket: r.ticket });
      if (q.admitted) { clearInterval(pollTimer); pollTimer = null; location.replace("/portal"); return; }
      if (q.gone) { clearInterval(pollTimer); pollTimer = null; err.textContent = "Your place in line expired — taking you back to sign in."; setTimeout(home, 1800); return; }
      setPos(q.position);
    } catch (e) { /* a network blip: keep polling */ }
  };
  pollTimer = setInterval(tick, 3000);
}

function home() {
  const err = h("div", { class: "err", role: "alert" });
  const email = input("E-mail address", "email", "username", { autofocus: true });
  const pw = input("Password", "password", "current-password");
  const btn = h("button", { class: "btn primary block", type: "submit" }, icon("arrow", 18), "Sign in");
  const form = h("form", { onsubmit: (e) => { e.preventDefault(); if (!email.value || !pw.value) return; btn.disabled = true; err.textContent = ""; enter(email.value.trim(), pw.value, err, btn, form); } },
    field("E-mail address", email), field("Password", pw), btn, err);
  const joinBtn = h("a", { class: "btn ghost block pv-join-orange", href: "#", style: { margin: "4px 0 18px" }, onclick: (e) => { e.preventDefault(); join(); } }, icon("key", 16), "Create a Public Preview Account");
  const already = h("p", { class: "hint", style: { margin: "0 0 8px" } }, "Already have an account? Sign in:");
  const forgot = h("p", { class: "hint", style: { marginTop: "14px" } }, h("a", { href: "#", onclick: (e) => { e.preventDefault(); join(true); } }, "Forgot your password?"));
  card(h("h1", {}, "Yado One Public Preview"), h("p", { class: "muted", style: { margin: "6px 0 10px" } }, "Try Yado One in your browser."),
    info.open ? h("p", { class: "hint", style: { margin: "0 0 18px" } }, sharedNote() + ttlNote()) : null,
    info.open ? joinBtn : null,
    info.open ? already : null, info.open ? form : h("p", { class: "muted" }, "The Public Preview is closed right now. Please come back later."), info.open ? forgot : null,
    info.portal ? h("p", { class: "hint", style: { marginTop: "14px" } }, h("a", { href: "/portal" }, "Sign in to your own machine")) : null);
  setTimeout(() => email.focus(), 30);
}

function join(again) {
  const err = h("div", { class: "err", role: "alert" });
  const email = input("E-mail address", "email", "email", { autofocus: true });
  const trap = h("input", { type: "text", name: "website", tabindex: "-1", autocomplete: "off", "aria-hidden": "true", style: { position: "absolute", left: "-9999px", width: "1px", height: "1px", opacity: "0" } });
  const btn = h("button", { class: "btn primary block", type: "submit" }, icon("arrow", 18), again ? "E-mail me a link" : "E-mail me a link");
  const form = h("form", { onsubmit: async (e) => {
    e.preventDefault(); if (!email.value) return; btn.disabled = true; err.textContent = "";
    try { const r = await api("/api/preview/signup", { email: email.value.trim(), website: trap.value }); sent(r.message); }
    catch (er) { err.textContent = er.message; shake(form); btn.disabled = false; }
  } }, field("Your e-mail address", email), trap, btn, err);
  card(h("h1", {}, again ? "Choose a new password" : "Join the Public Preview"), h("p", { class: "muted", style: { margin: "6px 0 10px" } }, "Type your e-mail address. We will send you a link that works once, for 15 minutes. You choose your own password on the page it opens."),
    h("p", { class: "hint", style: { margin: "0 0 18px" } }, sharedNote() + ttlNote()),
    info.signup ? form : h("p", { class: "muted" }, "Sign-up is closed right now. Please come back later."), h("p", { class: "hint", style: { marginTop: "16px" } }, h("a", { href: "#", onclick: (e) => { e.preventDefault(); home(); } }, "Back to sign in")));
  setTimeout(() => email.focus(), 30);
}

function sent(msg) {
  card(h("h1", {}, "Check your e-mail"), h("p", { class: "muted", style: { margin: "10px 0 20px" } }, msg), h("button", { class: "btn", onclick: home }, "Back to sign in"));
}

function choose(token, email0) {
  const err = h("div", { class: "err", role: "alert" });
  const email = input("Your e-mail address", "email", "username");
  const n1 = input("Choose your password", "password", "new-password", { autofocus: true }), n2 = input("Type it again", "password", "new-password");
  const btn = h("button", { class: "btn primary block", type: "submit" }, icon("key", 18), "Set my password and sign in");
  const form = h("form", { onsubmit: async (e) => {
    e.preventDefault(); err.textContent = "";
    if (n1.value !== n2.value) { err.textContent = "The two passwords are not the same."; return n2.select(); }
    if (!email.value) { err.textContent = "Type the e-mail address the link was sent to."; return email.focus(); }
    btn.disabled = true;
    try { const r = await api("/api/preview/claim", { token, password: n1.value }); await enter(r.email, n1.value, err, btn, form); }
    catch (er) { err.textContent = er.message; shake(form); btn.disabled = false; }
  } }, field("Your e-mail address", email), field("Choose your password", n1), field("Type it again", n2), btn, err);
  card(h("h1", {}, "Choose your password"), h("p", { class: "muted", style: { margin: "6px 0 18px" } }, "This password is yours. It is never e-mailed and nobody, including the administrator, can read it."), form,
    h("p", { class: "hint", style: { marginTop: "16px", textAlign: "left" } }, POLICY));
  setTimeout(() => n1.focus(), 30);
}

function fromLink() {
  const m = /^#t=([A-Za-z0-9_-]{10,200})$/.exec(location.hash || "");
  if (!m) return false;
  history.replaceState(null, "", location.pathname);                                       // the link's secret leaves the address bar at once
  choose(m[1]);
  return true;
}
window.addEventListener("hashchange", fromLink);                                           // a link opened in a tab that already shows this page
(async function boot() {
  try { info = await api("/api/preview/page"); } catch { /* the page still draws; the server says why when something is tried */ }
  if (fromLink()) return;
  if (location.hash === "#join") return join();        // a link that means to land straight on "Join the Public Preview" (the portal page's button); no secret here, so the hash stays
  home();
})();
