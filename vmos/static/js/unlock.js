import { h, icon, mark, clear, BRAND_NOTE, HERO_MARK } from "./dom.js";
import { api } from "./api.js";

export function mountUnlock(root, info, { done }) {
  if (info.app_device) {                                  // the paired phone app: sign in with the authenticator code alone (the phone's pass is the other factor)
    const aerr = h("div", { class: "err", role: "alert" }), abtn = h("button", { class: `btn ${info.app_finger ? "" : "primary "}block`, type: "submit" }, icon("unlock", 18), info.app_finger ? "Sign in with code" : "Sign in");
    const acode = h("input", { class: "input", type: "text", inputmode: "numeric", autocomplete: "one-time-code", maxlength: 16, "aria-label": "Authenticator code", placeholder: "6-digit code", autofocus: true, style: { height: "52px", fontSize: "17px", textAlign: "center", letterSpacing: "0.3em" } });
    // The app was just opened with the fingerprint (or the phone's screen lock): that can stand in for the code. The server decides, from the app's own pass.
    const fbtn = info.app_finger ? h("button", { class: "btn primary block", type: "button", style: { marginBottom: "18px" }, onclick: async () => {
      fbtn.disabled = true; aerr.textContent = "";
      try { await api("/api/app/unlock", { finger: true }); done(); } catch (er) { aerr.textContent = er.message; fbtn.disabled = false; }
    } }, icon("phone", 18), "Sign in with fingerprint") : null;
    const acard = h("form", { class: "lockcard", onsubmit: async (e) => {
      e.preventDefault(); const v = acode.value.trim(); if (!v) return; abtn.disabled = true; aerr.textContent = "";
      try { await api("/api/app/unlock", { code: v }); acode.value = ""; done(); }
      catch (er) { aerr.textContent = er.message || "That code didn't match. Enter the current code from your authenticator."; acard.classList.remove("shake"); void acard.offsetWidth; acard.classList.add("shake"); abtn.disabled = false; acode.select(); }
    } }, h("div", { title: BRAND_NOTE, style: { display: "grid", placeItems: "center", marginBottom: "18px" } }, mark(HERO_MARK)), h("h1", { style: { marginBottom: "6px" } }, "Sign in to Yado One"),
      h("p", { class: "muted", style: { marginBottom: "24px" } }, fbtn ? "Use the fingerprint you opened the app with, or enter the current code from " : "Enter the current code from ", h("b", {}, "Microsoft Authenticator"), " or ", h("b", {}, "Google Authenticator"), " (or a recovery code)."),
      fbtn, h("div", { class: "field" }, acode), abtn, aerr);
    clear(root).append(acard); if (!fbtn) setTimeout(() => acode.focus(), 30); return;              // with the fingerprint button, the keyboard does not jump up over it
  }
  const err = h("div", { class: "err", role: "alert" }), btn = h("button", { class: "btn primary block", type: "submit" }, icon("unlock", 18), "Unlock");
  const inp = h("input", { class: "input", type: "password", autocomplete: "current-password", id: "vp", "aria-label": "Volume password", autofocus: true, style: { height: "52px", fontSize: "17px", textAlign: "center" } });
  const codeInp = h("input", { class: "input", type: "text", inputmode: "numeric", autocomplete: "one-time-code", maxlength: 16, "aria-label": "Authenticator code", placeholder: "6-digit code", style: { height: "52px", fontSize: "17px", textAlign: "center", letterSpacing: "0.3em" } });
  const codeField = info.totp ? h("div", { class: "field", style: { marginTop: "12px" } }, h("p", { class: "hint", style: { margin: "0 0 6px" } }, "Two-factor is on. Enter the current code from ", h("b", {}, "Microsoft Authenticator"), " or ", h("b", {}, "Google Authenticator"), " (or a recovery code)."), codeInp) : null;
  const card = h("form", { class: "lockcard", onsubmit: async (e) => {
    e.preventDefault(); if (!inp.value) return; btn.disabled = true; err.textContent = "";
    try { await api("/api/unlock", { volume_password: inp.value, code: info.totp ? codeInp.value.trim() : "" }); inp.value = ""; codeInp.value = ""; done(); }
    catch (er) { err.textContent = info.totp ? (er.message || "That didn't work. Check your password and code.") : (er.status === 401 ? "That isn't the volume password. (The admin password won't work here.)" : er.message); card.classList.remove("shake"); void card.offsetWidth; card.classList.add("shake"); btn.disabled = false; (info.totp && inp.value ? codeInp : inp).select(); }
  } }, h("div", { title: BRAND_NOTE, style: { display: "grid", placeItems: "center", marginBottom: "18px" } }, mark(HERO_MARK)), h("h1", { style: { marginBottom: "6px" } }, "Your vault is sealed"), h("p", { class: "muted", style: { marginBottom: "24px" } }, "Enter your volume password to unlock it."),
    h("div", { class: "field" }, inp), codeField, btn, err,
    h("p", { class: "hint", style: { marginTop: "16px" } }, "Signing in as a person or an administrator? ", h("a", { href: "/portal" }, "Use the sign-in page"), " instead."), location.protocol === "https:" ? h("p", { class: "hint" }, "Does your browser warn about the certificate? ", h("a", { href: "/trust" }, "Trust this server on your PC"), ".") : null, !info.secure ? h("div", { class: "chip warn", style: { marginTop: "18px", whiteSpace: "normal", textAlign: "left", borderRadius: "14px", padding: "10px 12px" } }, icon("alert", 15), "This connection isn't encrypted. Use HTTPS (or this computer only) before typing your password.") : null);
  clear(root).append(card); setTimeout(() => inp.focus(), 30);
}
