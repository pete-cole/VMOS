// Developers page: set up, replace or turn off TOTP two-factor (Microsoft or Google Authenticator) for unlocking
// the vault and opening the Developers page. The secret never leaves the server except inside the QR the admin scans.
import { h, icon, clear, toast, modal, copyText } from "../dom.js";
import { api } from "../api.js";
import { authAppsHelp } from "../authhelp.js";

export function totpCard() {
  const el = h("div", { class: "stack", style: { gap: "12px" } });

  async function load() {
    let s = { enrolled: false, recovery_left: 0 };
    try { s = await api("/api/dev/totp"); } catch { /* vault locked, or not signed in */ }
    render(s);
  }

  function render(s) {
    clear(el).append(
      h("h2", { class: "dv-sec-h" }, icon("key", 19), "Two-factor (authenticator app)"),
      h("div", { class: "card" }, h("div", { class: "row", style: { gap: "12px" } }, icon(s.enrolled ? "shield" : "alert", 22, s.enrolled ? "" : "faint"),
        h("div", { style: { flex: 1 } }, h("b", {}, s.enrolled ? "On" : "Off"),
          h("div", { class: "hint" }, s.enrolled
            ? `Unlocking the vault and opening this page need a code from your authenticator. ${s.recovery_left} recovery code${s.recovery_left === 1 ? "" : "s"} left.`
            : "Protect unlocking and Developer actions with Microsoft Authenticator or Google Authenticator, instead of the phone app.")),
        s.enrolled ? h("button", { class: "btn sm", onclick: () => enroll(true) }, "Replace") : null,
        s.enrolled ? h("button", { class: "btn sm danger", onclick: disable } , "Turn off") : h("button", { class: "btn primary sm", onclick: () => enroll(false) }, icon("plus", 15), "Set up"))));
  }

  function enroll(replace) {
    const pw = h("input", { class: "input", type: "password", autocomplete: "current-password", placeholder: "Admin password" });
    const codeInp = h("input", { class: "input", inputmode: "numeric", autocomplete: "one-time-code", maxlength: 16, placeholder: "6-digit code", style: { textAlign: "center", letterSpacing: "0.3em" } });
    const out = h("div", { class: "err", role: "alert" });
    const qrBox = h("div", { style: { display: "grid", placeItems: "center", minHeight: "70px" } }, h("p", { class: "hint" }, "Type your admin password to get the QR code."));
    let secret = "";
    async function getQr() {
      if (!pw.value || secret) return;
      out.textContent = ""; clear(qrBox).append(h("span", { class: "spin" }));
      try {
        const d = await api("/api/dev/totp/new", { admin_password: pw.value });
        secret = d.secret;
        clear(qrBox).append(d.qr
          ? h("img", { src: d.qr, alt: "Authenticator QR code", width: 180, height: 180 })
          : h("div", { class: "stack", style: { gap: "4px", textAlign: "center" } }, h("p", { class: "hint" }, "Type this key into your authenticator app:"), h("code", { style: { fontFamily: "var(--mono)", wordBreak: "break-all" } }, d.secret)));
      } catch (e) { out.textContent = e.message; clear(qrBox); }
    }
    pw.addEventListener("change", getQr);
    const m = modal({ title: replace ? "Replace two-factor" : "Set up two-factor", wide: true, body: [
      h("div", { class: "stack", style: { gap: "12px" } },
        authAppsHelp(),
        h("p", { class: "muted", style: { margin: 0 } }, "Type your admin password to show the QR code, scan it with your authenticator app, then type the 6-digit code it shows."),
        h("div", { class: "field", style: { margin: 0 } }, h("label", {}, "Admin password"), pw),
        qrBox,
        h("div", { class: "field", style: { margin: 0 } }, h("label", {}, "Code from the app"), codeInp), out)],
      actions: [{ label: "Cancel", kind: "ghost" }, { label: "Turn on", kind: "primary", close: false, onclick: commit }] });
    async function commit() {
      await getQr();
      if (!secret) { out.textContent = "Type your admin password first."; return; }
      if (codeInp.value.trim().length < 6) { out.textContent = "Type the 6-digit code from your authenticator app."; return; }
      try {
        const r = await api("/api/dev/totp/enroll", { admin_password: pw.value, secret, code: codeInp.value.trim() });
        m.close(); showRecovery(r.recovery); load();
      } catch (e) { out.textContent = e.message; }
    }
    setTimeout(() => pw.focus(), 50);
  }

  function showRecovery(codes) {
    modal({ title: "Save your recovery codes", wide: true, body: [
      h("p", { class: "muted" }, "If you lose your phone, each of these codes can unlock the vault once, instead of the authenticator. They are shown only now — keep them somewhere safe."),
      h("div", { class: "card" }, h("div", { class: "grid g2", style: { gap: "6px 24px", fontFamily: "var(--mono)", fontSize: "16px" } }, (codes || []).map((c) => h("div", {}, c)))),
      h("button", { class: "btn sm", style: { marginTop: "12px" }, onclick: () => { copyText((codes || []).join("\n")); toast("Copied.", "ok"); } }, icon("copy", 15), "Copy all")],
      actions: [{ label: "Done", kind: "primary", value: "ok" }] });
  }

  function disable() {
    const pw = h("input", { class: "input", type: "password", autocomplete: "current-password", placeholder: "Admin password" });
    const out = h("div", { class: "err", role: "alert" });
    const m = modal({ title: "Turn off two-factor?", body: [
      h("p", { class: "muted" }, "Unlocking the vault and opening the Developers page will no longer ask for an authenticator code."),
      h("div", { class: "field", style: { margin: 0 } }, h("label", {}, "Admin password"), pw), out],
      actions: [{ label: "Cancel", kind: "ghost" }, { label: "Turn off", kind: "danger", close: false, onclick: async () => {
        try { await api("/api/dev/totp/disable", { admin_password: pw.value }); m.close(); toast("Two-factor is off.", "ok"); load(); } catch (e) { out.textContent = e.message; } } }] });
    setTimeout(() => pw.focus(), 50);
  }

  load();
  return el;
}
