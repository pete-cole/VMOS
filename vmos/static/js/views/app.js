// APP: VMOS on the administrator's phone, over Tailscale. From top to bottom: the switch, Tailscale on this server, the QR code for one phone, the phones, the firewall rule.
import { h, icon, toast, clear, askAdmin, copyText, confirmDialog, ago } from "../dom.js";
import { api } from "../api.js";
import { field, input, sel, note, toggle } from "./netkit.js";

const POLL_MS = 3000;
const mmss = (s) => `${Math.floor(s / 60)}:${String(Math.max(0, Math.floor(s % 60))).padStart(2, "0")}`;
const code = (text) => h("div", { class: "appcode" }, h("code", {}, text), h("button", { class: "btn sm", type: "button", onclick: () => copyText(text) }, icon("copy", 15), "Copy"));
const TS_CHIP = { running: ["ok", "Connected"], "needs-login": ["warn", "Not signed in"], "needs-approval": ["warn", "Waiting for approval"], stopped: ["warn", "Switched off"], missing: ["bad", "Not installed"], "no-access": ["bad", "Needs one command"], error: ["bad", "Problem"] };

export function mount() {
  let d = null, dead = false, timer = null, tick = null, shown = null, signing = false, busy = false;
  const sig = {};                                                       // what each section last showed, so that a quiet refresh repaints only what changed
  const sections = { top: h("div"), warn: h("div"), ts: h("div"), invite: h("div"), phones: h("div"), fw: h("div"), how: h("div") };
  const el = h("div", { class: "stack apppage", style: { gap: "18px" } },
    h("div", { class: "page-head" }, h("div", { style: { flex: 1 } }, h("h1", {}, "Phone app"),
      h("p", {}, "Use VMOS on your Android phone from anywhere, over 5G, without opening a hole in your home router. The phone and this server meet inside your Tailscale network, and the firewall lets in only the phone you paired."))),
    ...Object.values(sections));

  /** Ask for the admin password, run the change, say what happened, refresh. */
  async function act(why, fn, okMsg) {
    const pw = await askAdmin(why); if (pw == null) return false;
    try { const r = await fn(pw); if (okMsg) toast(okMsg, "ok"); await reload(true); return r === undefined ? true : r; } catch (e) { toast(e.message, "error"); reload(true).catch(() => {}); return false; }
  }
  const post = (url, pw, body = {}) => api(url, { ...body, admin_password: pw });

  // ---------------------------------------------------------------- the switch, at the very top
  function paintTop() {
    const on = d.enabled, n = d.devices.length;
    const sw = toggle(on, (want) => act(want ? "Switch phone access on." : "Switch phone access off. Phones stay paired but cannot reach VMOS until you switch it on again.", (pw) => post("/api/app/enable", pw, { on: want }), want ? "Phone access is on." : "Phone access is off."), "Phone access");
    clear(sections.top).append(h("div", { class: `card appswitch ${on ? "on" : ""}` }, h("div", { class: "row", style: { gap: "16px", flexWrap: "nowrap" } },
      h("span", { class: "appico" }, icon("phone", 26)),
      h("div", { style: { flex: 1, minWidth: 0 } }, h("div", { class: "row", style: { gap: "10px" } }, h("h2", {}, "Phone access"), h("span", { class: `chip ${on ? "ok" : ""}` }, on ? "On" : "Off")),
        h("p", { class: "hint", style: { marginTop: "4px" } }, on
          ? `On. ${n ? `${n} paired ${n === 1 ? "phone" : "phones"} can` : "Paired phones can"} reach VMOS over Tailscale. Nothing else on Tailscale can.`
          : "Off. Nothing can reach VMOS over Tailscale, and no new QR code can be made. Phones you paired stay paired.")),
      sw)));
  }

  function paintWarn() {
    const w = [];
    if (!d.https.ok) w.push(note("warn", h("b", {}, "VMOS has to use HTTPS for the phone app. "), d.https.note));
    if (d.listen && !d.listen.ok) w.push(note("warn", h("b", {}, "Phones cannot reach VMOS over Tailscale yet. "), d.listen.note));
    if (!d.template) w.push(note("bad", h("b", {}, "The app file is missing. "), "Update VMOS from GitHub, or build it again with android/build.sh."));
    const f = d.firewall.applied;
    if (f && f.ok === false && f.error) w.push(note("bad", h("b", {}, "The firewall did not take the phone rule. "), f.error, " Phones are not let in until it does. Check ", h("code", {}, "sudo systemctl status vmos-fw"), "."));
    clear(sections.warn).append(h("div", { class: "stack", style: { gap: "10px" } }, w));
  }

  // ---------------------------------------------------------------- Tailscale
  async function startLogin() {
    signing = true;
    const ok = await act("Sign this server in to Tailscale.", (pw) => post("/api/app/tailscale/login", pw));
    if (ok === false || (ok && ok.ok === false)) { signing = false; if (ok && ok.error) toast(ok.error, "error"); }
  }
  function keyForm() {
    const k = h("input", { class: "input", type: "password", autocomplete: "off", placeholder: "tskey-auth-…", "aria-label": "Tailscale auth key" });
    const go = async () => { if (!k.value.trim()) return; const v = k.value.trim(); k.value = "";
      const r = await act("Sign this server in to Tailscale with an auth key.", (pw) => post("/api/app/tailscale/key", pw, { key: v }));
      if (r && r.ok === false) toast(r.error || "Tailscale did not accept the key.", "error"); else if (r) toast("Signed in.", "ok"); };
    return h("details", { class: "appkey" }, h("summary", {}, "Sign in with an auth key instead"),
      h("p", { class: "hint", style: { margin: "8px 0" } }, "In your Tailscale account, open Settings, then Keys, and make an auth key. Paste it here once. VMOS uses it to sign this server in and does not keep it."),
      h("div", { class: "row", style: { flexWrap: "nowrap" } }, k, h("button", { class: "btn", type: "button", onclick: go }, icon("key", 16), "Sign in")));
  }
  function paintTs() {
    const t = d.tailscale, [cls, label] = TS_CHIP[t.state] || ["", t.state], body = [];
    if (t.state === "missing") {
      body.push(h("p", {}, "Tailscale is not on this server yet. The VMOS installer adds it and lets VMOS control it. In the VMOS folder, in the server's terminal, run:"), code(t.installer_cmd || "sudo ./deploy/install.sh --lan"),
        h("p", { class: "hint" }, "This page notices by itself when it is done. To do it by hand instead, run these two commands:"), code(t.install_cmd), code(t.operator_cmd));
    } else if (t.state === "no-access") {
      body.push(h("p", {}, "Tailscale is installed. VMOS runs without special rights, so Tailscale has to be told once that VMOS may control it. Running the installer again does it (", h("code", {}, t.installer_cmd || "sudo ./deploy/install.sh --lan"), " in the VMOS folder), or run this in the server's terminal, then come back:"), code(t.operator_cmd));
    } else if (t.state === "running") {
      const me = t.me || {};
      body.push(h("div", { class: "appkv" }, h("span", {}, "Account"), h("b", {}, t.account || "unknown"), h("span", {}, "Network"), h("b", {}, t.tailnet || "–"), h("span", {}, "This server"), h("b", {}, `${me.dns || me.name || "this server"}  ·  ${me.ip4 || "no address yet"}`),
        h("span", {}, "Other devices"), h("b", {}, `${t.peer_count} on this network`)),
        h("div", { class: "row", style: { marginTop: "12px" } }, h("button", { class: "btn sm", type: "button", onclick: async () => {
          if (!(await confirmDialog({ title: "Sign this server out of Tailscale?", message: "Phones lose their way in until you sign in again. They stay paired.", confirm: "Sign out", danger: true }))) return;
          act("Sign this server out of Tailscale.", (pw) => post("/api/app/tailscale/logout", pw), "Signed out of Tailscale.");
        } }, icon("lock", 15), "Sign out of Tailscale")));
    } else {
      if (t.state === "needs-approval") body.push(note("warn", "Your Tailscale network wants you to approve this server. Open the Tailscale admin console, find this server under Machines and approve it."));
      else if (t.state === "stopped") body.push(h("p", { class: "muted" }, t.message || "Tailscale is switched off on this server."));
      if (t.state !== "needs-approval") {
        if (t.auth_url) {
          body.push(h("p", {}, "Tailscale is waiting for you. Open its sign-in page, sign in, and come back here. It offers ", h("b", {}, "Google, Apple, Microsoft and GitHub"), " there, so use the account you also use on your phone."),
            h("div", { class: "row" }, h("a", { class: "btn primary", href: t.auth_url, target: "_blank", rel: "noopener noreferrer" }, icon("globe", 17), "Open Tailscale sign-in"), h("button", { class: "btn sm", type: "button", onclick: () => copyText(t.auth_url) }, icon("copy", 15), "Copy the address")),
            h("p", { class: "hint", style: { marginTop: "8px" } }, "VMOS never sees your password. This page checks every few seconds and changes by itself when you are signed in."));
        } else {
          body.push(h("p", {}, "Sign this server in to your Tailscale account. VMOS asks Tailscale for a sign-in page and shows you the link. Google and Apple sign-in are offered on that page."),
            h("div", { class: "row" }, h("button", { class: "btn primary", type: "button", disabled: signing, onclick: startLogin }, icon("user", 17), signing ? "Waiting for Tailscale…" : "Sign in to Tailscale")));
        }
        body.push(keyForm());
      }
    }
    clear(sections.ts).append(h("div", { class: "card" }, h("div", { class: "row", style: { marginBottom: "8px" } }, h("span", { class: "stepno" }, "1"), h("h3", {}, "Tailscale on this server"), h("span", { class: `chip ${cls}` }, label)),
      t.state !== "running" && t.message && !["missing", "no-access"].includes(t.state) ? h("p", { class: "hint", style: { marginBottom: "10px" } }, t.message) : null, ...body));
  }

  // ---------------------------------------------------------------- the QR code
  let label, host, qrBox = h("div"), lastMade = null;
  function paintInvite() {
    const can = d.enabled && d.https.ok && d.template, lan = d.addresses.filter((a) => a.kind === "lan"), tsA = d.addresses.filter((a) => a.kind === "tailnet");
    const why = !d.enabled ? "Switch phone access on first." : !d.https.ok ? "VMOS needs HTTPS first." : !d.template ? "The app file is missing." : "";
    const keepL = label ? label.value : "My phone", keepH = host ? host.value : "";
    label = input({ "aria-label": "A name for this phone", maxlength: 40, placeholder: "My phone" }, keepL || "My phone");
    const opts = [...tsA.map((a) => [a.ip, `${a.ip}  ·  Tailscale (at home and on 5G)`]), ...lan.map((a) => [a.ip, `${a.ip}  ·  ${a.iface}, home network only`])];
    if (!opts.length) opts.push(["", "No address found"]);
    host = sel(opts, keepH && opts.some((o) => o[0] === keepH) ? keepH : opts[0][0], { "aria-label": "Address the phone uses to download the app" });
    const make = h("button", { class: "btn primary", type: "button", disabled: !can, title: why, onclick: async () => {
      const r = await act("Make a QR code that installs the VMOS app on one phone.", (pw) => post("/api/app/invite", pw, { label: label.value, host: host.value }));
      if (r && r.url) { lastMade = r; shown = r; paintQr(); }
    } }, icon("plus", 17), "Make a QR code");
    const fp = toggle(d.require_auth, (want) => act(want ? "Ask for a fingerprint on every phone you add from now on." : "Stop asking for a fingerprint on phones you add from now on.", (pw) => post("/api/app/security", pw, { require_auth: want }), want ? "Fingerprint lock is on." : "Fingerprint lock is off."), "Fingerprint lock");
    const shots = toggle(d.block_screenshots, (want) => act(want ? "Block screenshots in the phone app." : "Allow screenshots in the phone app.", (pw) => post("/api/app/screenshots", pw, { block: want }), want ? "Screenshots are blocked in the app." : "Screenshots are allowed in the app."), "Block screenshots");
    clear(sections.invite).append(h("div", { class: "card" }, h("div", { class: "row", style: { marginBottom: "8px" } }, h("span", { class: "stepno" }, "2"), h("h3", {}, "Add a phone"), h("span", { class: "chip" }, "One QR code, one phone")),
      h("p", { class: "muted", style: { marginBottom: "14px" } }, "The QR code is unique. It installs a copy of the app made for one phone, which stops working if you remove that phone or if the code is not used within 15 minutes."),
      h("div", { class: "appfp" }, fp, h("div", { style: { flex: 1, minWidth: 0 } }, h("div", { class: "row", style: { gap: "8px" } }, icon("lock", 17), h("b", {}, "Fingerprint lock"), h("span", { class: `chip ${d.require_auth ? "ok" : "warn"}` }, d.require_auth ? "On" : "Off")),
        h("p", { class: "hint", style: { marginTop: "4px" } }, d.require_auth
          ? "The app asks for the phone's fingerprint (or its PIN, if the phone offers nothing else) each time it opens, and the key that proves the phone is locked behind it. A phone with no screen lock cannot be paired. This applies to QR codes you make from now on."
          : "Off. The app opens without asking, so anyone holding the unlocked phone gets in as far as the VMOS sign-in page. This applies to QR codes you make from now on."))),
      h("div", { class: "appfp" }, shots, h("div", { style: { flex: 1, minWidth: 0 } }, h("div", { class: "row", style: { gap: "8px" } }, icon("eye", 17), h("b", {}, "Block screenshots"), h("span", { class: `chip ${d.block_screenshots ? "ok" : ""}` }, d.block_screenshots ? "On" : "Off")),
        h("p", { class: "hint", style: { marginTop: "4px" } }, d.block_screenshots
          ? "On. Android refuses screenshots and screen recording in the app, and shows a blank picture of it in the list of recent apps. Phones pick this up the next time the app signs in."
          : "Off. You can take screenshots and record the screen in the app. The list of recent apps can then show what was on the screen. Phones pick this up the next time the app signs in."))),
      h("div", { class: "g2" }, field("Name of the phone", label), field("Address the phone downloads the app from", host, tsA.length ? "Keep the Tailscale address. The phone needs Tailscale switched on, and then the QR code works at home and on 5G." : "This server has no Tailscale address yet (step 1), so the phone could only use it on your home Wi-Fi.")),
      h("div", { class: "row" }, make, why ? h("span", { class: "hint" }, why) : null), qrBox,
      d.invites.length ? h("div", { class: "stack", style: { gap: "8px", marginTop: "16px" } }, h("b", { class: "hint" }, "Unused QR codes"), d.invites.map((i) => h("div", { class: "libitem" }, icon("clock", 18, "faint"),
        h("div", { style: { flex: 1, minWidth: 0 } }, h("b", {}, i.label), h("div", { class: "hint" }, `${i.state === "downloaded" ? "App downloaded, not yet opened" : "Waiting to be scanned"} · good until ${new Date(i.expires * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`)),
        h("button", { class: "btn sm", type: "button", onclick: () => act("Cancel this QR code.", (pw) => post(`/api/app/invite/${i.id}/cancel`, pw), "Cancelled.").then(() => { if (shown && shown.id === i.id) { shown = null; paintQr(); } }) }, "Cancel")))) : null));
    paintQr();
  }
  function paintQr() {
    clear(qrBox);
    if (!shown) return;
    if (!d.invites.some((i) => i.id === shown.id)) { shown = null; return; }                // used, cancelled or timed out: it is gone
    const r = shown;
    qrBox.append(h("div", { class: "qrbox" }, h("div", { class: "qrimg" }, r.qr ? h("img", { src: r.qr, alt: `QR code that installs the VMOS app for ${r.label}`, width: 280, height: 280 }) : h("p", { class: "hint" }, "The QR picture library (segno) is not installed on the server. Open the link on the phone instead.")),
      h("div", { style: { flex: 1, minWidth: 220 } }, h("h3", {}, `For ${r.label}`), h("p", { class: "hint", style: { margin: "4px 0 10px" } }, "Shown once. It stops working in ", h("b", { class: "qrleft" }, mmss(r.expires - Date.now() / 1000)), "."),
        r.tailscale ? (d.enrolling.length ? h("p", { class: "hint appopen" }, icon("check", 15, "ok"), `Can open this code now: ${d.enrolling.map((x) => `${x.name || x.ip}${x.online ? "" : " (offline)"}`).join(", ")}.`)
          : note("warn", h("b", {}, "No Android phone is on your Tailscale network yet. "), "Open the Tailscale app on the phone and sign in with the same account as this server (Google or Apple). The code starts working a few seconds after the phone is connected.")) : null,
        h("ol", { class: "appsteps" },
          h("li", {}, "On the phone, open ", h("b", {}, "Tailscale"), " and check it is connected, signed in with the same account as the server. If it is not on the phone yet, install it from the Play Store first."),
          h("li", {}, "Scan this code with the phone's camera and open the link. The phone downloads the VMOS app. The browser warns about the certificate, because VMOS makes its own: choose to continue, and keep the file if it asks."),
          h("li", {}, "Open the downloaded file and allow the install. If Play Protect asks, choose ", h("b", {}, "More details, Install anyway"), "."),
          h("li", {}, "Open ", h("b", {}, "VMOS"), " on the phone. It pairs itself, and the phone appears below within seconds.")),
        h("details", { class: "appkey" }, h("summary", {}, "Link instead of the picture"), code(r.apk_url || r.url), r.apk_url ? h("p", { class: "hint", style: { margin: "8px 0 4px" } }, "The same, with instructions on the page:") : null, r.apk_url ? code(r.url) : null))));
  }

  // ---------------------------------------------------------------- phones
  function paintPhones() {
    const rows = d.devices.map((p) => {
      const waiting = p.state === "waiting";
      const pick = waiting && p.choices && p.choices.length ? sel(p.choices.map((c) => [c.ip, `${c.name || c.ip}  ·  ${c.ip}${c.os ? `  ·  ${c.os}` : ""}${c.online ? "" : "  (offline)"}`]), p.choices[0].ip, { "aria-label": "Tailscale device that is this phone" }) : null;
      return h("div", { class: "appphone" }, h("div", { class: "row", style: { flexWrap: "nowrap", alignItems: "flex-start" } }, h("span", { class: "appico sm" }, icon("phone", 20)),
        h("div", { style: { flex: 1, minWidth: 0 } }, h("div", { class: "row", style: { gap: "8px" } }, h("b", {}, p.name), h("span", { class: `chip ${waiting ? "warn" : "ok"}` }, waiting ? "Looking for it on Tailscale" : "Paired"), !waiting ? h("span", { class: `chip ${p.online ? "lit" : ""}` }, p.online ? "On Tailscale now" : "Not on Tailscale now") : null, h("span", { class: `chip ${p.auth ? "ok" : "warn"}`, title: p.auth ? (p.hw ? "The key is in the phone's secure chip and can only be used after the fingerprint or screen lock." : "The key can only be used after the fingerprint or screen lock.") : "This phone's key is not locked." }, p.auth ? "Fingerprint lock" : "No fingerprint lock")),
          !p.auth && d.require_auth ? h("div", { class: "hint" }, "This phone was paired without the lock. Remove it and pair it again to lock it.") : null,
          h("div", { class: "hint" }, waiting ? "Open the Tailscale app on the phone and sign in. VMOS finds it by itself." : `Tailscale address ${p.ip}${p.node ? ` (${p.node})` : ""} · last seen ${ago(p.last_seen)}`),
          p.rule ? h("div", { class: "hint apprule" }, icon("shield", 14), p.rule) : null, p.note ? h("div", { class: "err" }, p.note) : null,
          pick ? h("div", { class: "row", style: { marginTop: "8px", flexWrap: "nowrap" } }, pick, h("button", { class: "btn sm", type: "button", onclick: () => act("Tell VMOS which Tailscale device is this phone.", (pw) => post(`/api/app/device/${p.id}/bind`, pw, { ip: pick.value }), "Phone added to the firewall.") }, "This is the phone")) : null),
        h("button", { class: "btn sm danger", type: "button", onclick: async () => {
          if (!(await confirmDialog({ title: `Remove “${p.name}”?`, message: "Its firewall rule is removed and its app stops working at once. To use a phone again you scan a new QR code.", confirm: "Remove the phone", danger: true }))) return;
          act("Remove this phone.", (pw) => post(`/api/app/device/${p.id}/remove`, pw), "Phone removed.");
        } }, icon("trash", 15), "Remove")));
    });
    clear(sections.phones).append(h("div", { class: "card" }, h("div", { class: "row", style: { marginBottom: "8px" } }, h("span", { class: "stepno" }, "3"), h("h3", {}, "Paired phones"), h("span", { class: "chip" }, String(d.devices.length))),
      rows.length ? h("div", { class: "stack", style: { gap: "10px" } }, rows) : h("p", { class: "muted" }, "No phone is paired yet. Make a QR code above and scan it.")));
  }

  // ---------------------------------------------------------------- the firewall rule
  function paintFw() {
    const f = d.firewall, plan = f.plan, ok = f.applied.ok !== false;
    clear(sections.fw).append(h("div", { class: "card" }, h("div", { class: "row", style: { marginBottom: "8px" } }, icon("shield", 20), h("h3", {}, "The firewall rule"), h("span", { class: `chip ${ok ? "ok" : "bad"}` }, f.applied.applying ? "Applying…" : ok ? "In force" : "Not applied")),
      h("p", { class: "muted", style: { marginBottom: "10px" } }, `VMOS owns one small firewall table for this. On the Tailscale connection (${f.interface}), only TCP port ${f.port}, the VMOS web port, is controlled: a connection is accepted from one of the addresses below and from no other, in both directions. IPv6 on that port is closed. Everything else Tailscale carries is left alone.`),
      plan.devices.length ? h("div", { class: "stack", style: { gap: "6px" } }, plan.devices.map((x) => { const p = d.devices.find((q) => q.id === x.id); return h("div", { class: "appfwrow" }, icon("check", 15, "ok"), h("code", {}, x.ip), h("span", { class: "hint" }, p ? p.name : x.id)); }))
        : h("p", { class: "hint" }, d.enabled ? "No phone has an address yet, so Tailscale is closed to VMOS completely." : "Phone access is off, so Tailscale is closed to VMOS completely."),
      (plan.enrolling || []).length ? h("div", { class: "stack", style: { gap: "4px", marginTop: "10px" } }, h("p", { class: "hint" }, "While a QR code is waiting, your own Android phones on Tailscale may also reach the same port, so that a phone that is not paired yet can download the app and pair. This closes when the code is used, cancelled or has run out:"),
        (plan.enrolling || []).map((ip) => h("div", { class: "appfwrow" }, icon("clock", 15, "faint"), h("code", {}, ip), h("span", { class: "hint" }, (d.enrolling.find((x) => x.ip === ip) || {}).name || "")))) : null,
      h("p", { class: "hint", style: { marginTop: "10px" } }, "A phone must also sign in with its own key each time it opens the app. Even then you still type your own VMOS password on the phone: the app opens the door, it does not sign you in.")));
  }
  function paintHow() {
    clear(sections.how).append(h("details", { class: "card appkey" }, h("summary", {}, h("b", {}, "What to know before you rely on it")),
      h("ul", { class: "appsteps", style: { marginTop: "10px" } },
        h("li", {}, "The first install is over your home Wi-Fi. After that the phone uses Tailscale, so it works on 5G with nothing opened in your router."),
        h("li", {}, "Only the paired phone can reach VMOS over Tailscale. Your computer and your other devices on the same Tailscale network are blocked from VMOS's port, by design. Use the home address for them."),
        h("li", {}, "The VMOS app does not hold your Tailscale password. Tailscale does the sign-in, on its own pages and in its own app, where Google and Apple are offered."),
        h("li", {}, "With the fingerprint lock on, the app asks again whenever it has been out of sight for half a minute. The phone offers its fingerprint where its lock screen does, and otherwise asks for the PIN, pattern or password. The key is locked in the phone itself, so it cannot be used without that, and it is erased by Android if the screen lock is ever removed: the phone then has to be paired again."),
        h("li", {}, "If the phone is lost, remove it here. Its rule and its app stop working at once."),
        h("li", {}, "VMOS has to be unlocked. While it is locked no phone gets in."))));
  }

  // ---------------------------------------------------------------- loading and repainting
  const part = { top: paintTop, warn: paintWarn, ts: paintTs, invite: paintInvite, phones: paintPhones, fw: paintFw };
  const key = (n) => JSON.stringify(n === "top" ? [d.enabled, d.devices.length] : n === "warn" ? [d.https, d.listen, d.template, d.firewall.applied.ok, d.firewall.applied.error] : n === "ts" ? [d.tailscale, signing]
    : n === "invite" ? [d.enabled, d.require_auth, d.block_screenshots, d.enrolling, d.https.ok, d.template, d.addresses, d.invites.map((i) => [i.id, i.state])] : n === "phones" ? d.devices.map((p) => [p.id, p.state, p.ip, p.online, p.auth, p.hw, d.require_auth, p.note, p.choices, Math.floor(p.last_seen / 60)]) : [d.firewall.plan, d.firewall.applied.ok, d.firewall.applied.applying, d.devices.map((p) => p.name)]);
  function paint(force) {
    for (const n of Object.keys(part)) {
      const k = key(n);
      if (!force && sig[n] === k) continue;
      const a = document.activeElement;
      if (!force && a && sections[n].contains(a) && /INPUT|SELECT|TEXTAREA|SUMMARY/.test(a.tagName)) continue;      // someone is typing in it: do not take the field away
      sig[n] = k; part[n]();
    }
  }
  async function reload(force) {
    if (busy) return; busy = true;
    try {
      d = await api("/api/app");
      if (d.tailscale.state === "running" || d.tailscale.auth_url) signing = false;
      paint(force);
    } finally { busy = false; }
  }
  reload(true).then(() => paintHow()).catch((e) => clear(sections.top).append(note("bad", e.message)));
  timer = setInterval(() => { if (dead || document.hidden || document.querySelector("dialog[open]")) return; reload().catch(() => {}); }, POLL_MS);
  tick = setInterval(() => { if (dead || !shown) return; const left = shown.expires - Date.now() / 1000; const e = el.querySelector(".qrleft"); if (e) e.textContent = mmss(left); if (left <= 0) { shown = null; paintQr(); } }, 1000);
  return { el, update() {}, destroy() { dead = true; clearInterval(timer); clearInterval(tick); if (lastMade) { lastMade.qr = lastMade.url = null; } shown = null; } };
}
