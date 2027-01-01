// First-run wizard: welcome -> system check -> two passwords -> live self-test -> ready.
import { h, icon, mark, clear, toast, BRAND_NOTE } from "./dom.js";
import { api } from "./api.js";
import { pwField, RULES } from "./actions.js";
import { checkCard, loadChecks, selfTestPanel } from "./views/system.js";

export function mountSetup(root, info, { done }) {
  const STEPS = ["Welcome", "Check", "Passwords", "Two-factor", "Test", "Ready"];
  let step = 0, checks = null, vault = false, setupPw = null;
  const pane = h("div", { class: "pane" });
  const art = h("div", { class: "art" }, h("div", { style: { textAlign: "center", maxWidth: "380px" } }, h("div", { title: BRAND_NOTE, style: { display: "grid", placeItems: "center" } }, mark(220)), h("h2", { style: { marginTop: "26px" } }, "One safe place for IT"), h("p", { class: "muted", style: { marginTop: "8px" } }, "Every machine you run is sealed and encrypted. Only the one you're using is awake.")));
  clear(root).append(h("div", { class: "stage" }, art, pane));
  const bar = () => h("div", { class: "steps", "aria-label": "Setup progress" }, STEPS.map((t, i) => h("div", { class: `s ${i === step ? "on" : ""} ${i < step ? "done" : ""}`, "aria-current": i === step ? "step" : null }, h("i", {}, i < step ? icon("check", 13) : String(i + 1)), t)));
  const show = (...kids) => { clear(pane).append(h("div", { class: "row", title: BRAND_NOTE, style: { marginBottom: "22px", gap: "10px" } }, mark(30, 4), h("b", { style: { font: "650 20px var(--display)" } }, "Yado One")), bar(), ...kids); window.scrollTo(0, 0); };

  function welcome() {
    step = 0;
    show(h("h1", {}, "Let's set up your private vault"), h("p", { class: "muted", style: { margin: "8px 0 24px", fontSize: "17px" } }, "It takes about three minutes. You'll check this server, choose two passwords, and watch a tiny test machine boot from your new vault."),
      h("div", { class: "stack", style: { gap: "14px", marginBottom: "28px" } }, [["lock", "Everything is encrypted", "Machines, memory and backups are unreadable without your password."], ["key", "Two different passwords", "One opens your data. One approves risky changes."], ["monitor", "Runs in your browser", "No extra software. You'll see your machines' screens right here."]].map(([i, t, d]) => h("div", { class: "tile" }, h("span", { style: { color: "var(--ice)" } }, icon(i, 24)), h("div", {}, h("b", {}, t), h("div", { class: "hint" }, d))))),
      h("button", { class: "btn primary", onclick: check }, "Get started", icon("arrow", 17)));
  }
  async function check() {
    step = 1;
    const list = h("div", { class: "stack", style: { gap: "10px" } }), foot = h("div", { class: "row", style: { marginTop: "18px" } });
    show(h("h1", {}, "Checking this server"), h("p", { class: "muted", style: { margin: "8px 0 18px" } }, "Anything that needs attention shows exactly what to do."), list, foot);
    async function run() {
      clear(list).append(h("div", { class: "row muted" }, h("span", { class: "spin" }), "Checking…")); clear(foot);
      try { checks = await loadChecks(); } catch (e) { clear(list).append(h("div", { class: "err" }, e.message)); return; }
      clear(list).append(...checks.checks.sort((a, b) => ({ fail: 0, warn: 1, ok: 2 }[a.status] - { fail: 0, warn: 1, ok: 2 }[b.status])).map(checkCard));
      const bad = checks.checks.filter((c) => c.status === "fail").length, warn = checks.checks.filter((c) => c.status === "warn").length;
      foot.append(h("button", { class: "btn ghost", onclick: run }, icon("refresh", 16), "Check again"), h("span", { class: "spacer" }),
        bad ? h("span", { class: "chip bad" }, `${bad} thing${bad > 1 ? "s" : ""} to fix first`) : warn ? h("span", { class: "chip warn" }, `${warn} warning${warn > 1 ? "s" : ""}: you can continue`) : h("span", { class: "chip ok" }, "All good"),
        h("button", { class: "btn primary", disabled: !checks.ready, onclick: passwords }, "Continue", icon("arrow", 17)));
    }
    run();
  }
  function passwords() {
    step = 2;
    const code = info.setup_code_required ? h("input", { class: "input", id: "sc", autocomplete: "off", placeholder: "ABCD-2345", style: { textTransform: "uppercase", letterSpacing: ".1em", fontFamily: "var(--mono)" } }) : null;
    const v = pwField("vp1", "Volume password", { onInput: validate }), vc = h("input", { class: "input", type: "password", id: "vp2", autocomplete: "new-password", oninput: validate, "aria-label": "Repeat volume password" });
    const a = pwField("ap1", "Admin password", { onInput: validate });
    const ack = h("input", { type: "checkbox", id: "ack", onchange: validate, style: { width: "20px", height: "20px", accentColor: "var(--ice)", marginTop: "2px" } });
    const msg = h("div", { class: "err", role: "alert" }), go = h("button", { class: "btn primary", disabled: true, onclick: create }, "Continue", icon("arrow", 17));
    function validate() {
      const same = v.inp.value && a.inp.value && (v.inp.value.toLowerCase().includes(a.inp.value.toLowerCase()) || a.inp.value.toLowerCase().includes(v.inp.value.toLowerCase()));
      const mism = vc.value && vc.value !== v.inp.value;
      msg.textContent = same ? "The two passwords must be different (and not contain each other)." : mism ? "The repeated volume password doesn't match." : "";
      go.disabled = !(v.ok() && a.ok() && !same && vc.value === v.inp.value && ack.checked && (!code || code.value.trim().length >= 8));
    }
    code && code.addEventListener("input", validate);
    function create() {
      setupPw = { vol: v.inp.value, adm: a.inp.value, code: code ? code.value : "" };   // carry the passwords to the two-factor step; the vault is made there
      v.inp.value = vc.value = a.inp.value = ""; twofa();
    }
    show(h("h1", {}, "Choose your two passwords"), h("p", { class: "muted", style: { margin: "8px 0 20px" } }, "They protect different things, so they must be different. Pick ones you can remember. Nobody, including us, can recover them."),
      code ? h("div", { class: "card", style: { marginBottom: "16px" } }, h("div", { class: "field", style: { margin: 0 } }, h("label", { for: "sc" }, "Setup code"), code, h("div", { class: "hint" }, "Printed in the terminal when Yado One was installed. It stops anyone else on your network from creating the vault first."))) : null,
      h("div", { class: "grid g2", style: { alignItems: "start" } },
        h("div", { class: "card" }, h("div", { class: "row", style: { gap: "8px", marginBottom: "4px" } }, icon("unlock", 20, "faint"), h("h3", {}, "Volume password")), h("p", { class: "hint", style: { marginBottom: "12px" } }, "Opens your vault every time you start Yado One."), v.el, h("div", { class: "field", style: { margin: 0 } }, h("label", { for: "vp2" }, "Repeat it"), vc)),
        h("div", { class: "card", style: { borderColor: "color-mix(in srgb,var(--admin) 45%,var(--line))" } }, h("div", { class: "row", style: { gap: "8px", marginBottom: "4px" } }, icon("key", 20, "faint"), h("h3", { style: { color: "var(--admin)" } }, "Admin password")), h("p", { class: "hint", style: { marginBottom: "12px" } }, "Approves things with consequences: saving edits, deleting, sending files between machines."), a.el)),
      h("label", { class: "row", style: { gap: "12px", margin: "18px 0 8px", flexWrap: "nowrap", alignItems: "flex-start", cursor: "pointer" } }, ack, h("span", {}, "I understand there is no way to recover these passwords, and I've stored them somewhere safe.")), msg,
      h("div", { class: "row", style: { marginTop: "14px" } }, h("button", { class: "btn ghost", onclick: check }, "Back"), h("span", { class: "spacer" }), go));
    validate();
  }
  async function doInit(totpSecret, totpCode, onErr) {
    try {
      const r = await api("/api/init", { volume_password: setupPw.vol, admin_password: setupPw.adm, setup_code: setupPw.code, totp_secret: totpSecret || "", totp_code: totpCode || "" });
      vault = true; setupPw = null;
      if (r.recovery && r.recovery.length) showRecovery(r.recovery); else test();
    } catch (e) { if (onErr) onErr(e); else toast(e.message, "error"); }
  }
  function twofa() {
    step = 3;
    const qrBox = h("div", { class: "card", style: { display: "grid", placeItems: "center", minHeight: "160px" } }, h("div", { class: "row muted" }, h("span", { class: "spin" }), "Preparing the QR code…"));
    const codeInp = h("input", { class: "input", inputmode: "numeric", autocomplete: "one-time-code", maxlength: 16, placeholder: "6-digit code", style: { textAlign: "center", letterSpacing: "0.3em", maxWidth: "220px" }, oninput: () => { enable.disabled = codeInp.value.trim().length < 6; } });
    const msg = h("div", { class: "err", role: "alert" });
    let secret = "";
    const enable = h("button", { class: "btn primary", disabled: true, onclick: () => { enable.disabled = true; enable.replaceChildren(h("span", { class: "spin" }), "Turning on…"); doInit(secret, codeInp.value.trim(), (e) => { msg.textContent = e.message; enable.disabled = false; enable.replaceChildren(icon("lock", 16), "Turn on and continue"); }); } }, icon("lock", 16), "Turn on and continue");
    const skip = h("button", { class: "btn ghost", onclick: () => { skip.disabled = enable.disabled = true; doInit("", "", (e) => { msg.textContent = e.message; skip.disabled = false; enable.disabled = codeInp.value.trim().length < 6; }); } }, "Skip for now");
    show(h("h1", {}, "Protect sign-in with an authenticator"),
      h("p", { class: "muted", style: { margin: "8px 0 18px", fontSize: "16px" } }, "Recommended. Scan the code below with ", h("b", {}, "Microsoft Authenticator"), " or ", h("b", {}, "Google Authenticator"), " on your phone. After this you'll type a 6-digit code from the app to unlock your vault and approve changes. You can skip this and set it up later under Developers."),
      h("div", { class: "grid g2", style: { alignItems: "start" } },
        qrBox,
        h("div", { class: "stack", style: { gap: "12px" } }, h("p", { class: "hint", style: { margin: 0 } }, "1. Install Microsoft or Google Authenticator. 2. In the app choose “Scan a QR code” and scan this. 3. Type the 6-digit code it shows:"), codeInp, msg)),
      h("div", { class: "row", style: { marginTop: "18px" } }, h("button", { class: "btn ghost", onclick: passwords }, "Back"), h("span", { class: "spacer" }), skip, enable));
    api("/api/setup/totp").then((d) => {
      secret = d.secret;
      clear(qrBox).append(d.qr ? h("img", { src: d.qr, alt: "Authenticator QR code", width: 190, height: 190 }) : h("div", { class: "stack", style: { gap: "6px", textAlign: "center" } }, h("p", { class: "hint" }, "Type this key into your authenticator app:"), h("code", { style: { fontFamily: "var(--mono)", fontSize: "15px", wordBreak: "break-all" } }, d.secret)));
    }).catch((e) => { clear(qrBox).append(h("div", { class: "err" }, e.message)); });
  }
  function showRecovery(codes) {
    show(h("h1", {}, "Save your recovery codes"),
      h("p", { class: "muted", style: { margin: "8px 0 16px" } }, "If you lose your phone, each of these codes can unlock your vault once, in place of the authenticator. Print them or store them somewhere safe — they are shown only now."),
      h("div", { class: "card", style: { maxWidth: "360px" } }, h("div", { class: "grid g2", style: { gap: "6px 20px", fontFamily: "var(--mono)", fontSize: "16px" } }, codes.map((c) => h("div", {}, c)))),
      h("div", { class: "row", style: { marginTop: "18px" } }, h("span", { class: "spacer" }), h("button", { class: "btn primary", onclick: test }, "I've saved them — continue", icon("arrow", 17))));
  }
  function test() {
    step = 4;
    let result = null; const foot = h("div", { class: "row", style: { marginTop: "18px" } });
    const panel = selfTestPanel({ autoStart: true, onDone: (job) => { result = job; clear(foot).append(h("span", { class: "spacer" }), job.ok ? null : h("span", { class: "hint", style: { alignSelf: "center" } }, "You can continue and fix this later under System."), h("button", { class: job.ok ? "btn primary" : "btn", onclick: ready }, job.ok ? "Continue" : "Continue anyway", icon("arrow", 17))); } });
    show(h("h1", {}, "Your vault is created. Now let's prove it works"), h("p", { class: "muted", style: { margin: "8px 0 18px" } }, "Yado One is booting a tiny test machine from your new encrypted vault, then freezing and resuming it. This is a real run, not a simulation."), panel.el, foot);
  }
  function ready() {
    step = 5;
    show(h("div", { style: { textAlign: "center", padding: "20px 0" } }, mark(80, 4), h("h1", { style: { margin: "18px 0 8px" } }, "Your vault is ready"), h("p", { class: "muted", style: { marginBottom: "26px", fontSize: "17px" } }, "Next: create your first machine. A short tour can show you around first."),
      h("div", { class: "row", style: { justifyContent: "center" } }, h("button", { class: "btn primary", onclick: () => done(true) }, icon("spark", 17), "Show me around"), h("button", { class: "btn", onclick: () => done(false) }, "Go to my dashboard"))));
  }
  welcome();
}
