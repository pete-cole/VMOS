// APP: Yado One on the administrator's phone, in two ways: the Yado One app over Tailscale, and the Yado One VPN app, which builds its own WireGuard tunnel through the cloud hub.
// From top to bottom: the switch, Tailscale on this server, the QR code for a Tailscale phone, the QR code for a VPN phone, the phones, the firewall rules.
import { h, icon, toast, clear, askAdmin, copyText, confirmDialog, ago, editing } from "../dom.js";
import { api } from "../api.js";
import { field, input, sel, note, toggle } from "./netkit.js";

const POLL_MS = 3000;
const mmss = (s) => `${Math.floor(s / 60)}:${String(Math.max(0, Math.floor(s % 60))).padStart(2, "0")}`;
const code = (text) => h("div", { class: "appcode" }, h("code", {}, text), h("button", { class: "btn sm", type: "button", onclick: () => copyText(text) }, icon("copy", 15), "Copy"));
const TS_CHIP = { running: ["ok", "Connected"], "needs-login": ["warn", "Not signed in"], "needs-approval": ["warn", "Waiting for approval"], stopped: ["warn", "Switched off"], missing: ["bad", "Not installed"], "no-access": ["bad", "Needs one command"], error: ["bad", "Problem"] };
// The Yado One app exposes this bridge when the console is open inside it; older app versions do not have checkForUpdates, so the button hides itself for them.
const appUpdateBridge = () => (typeof window !== "undefined" && window.VMOSPhone && typeof window.VMOSPhone.checkForUpdates === "function") ? window.VMOSPhone : null;

export function mount() {
  let d = null, dead = false, timer = null, tick = null, shown = null, signing = false, busy = false;
  const sig = {};                                                       // what each section last showed, so that a quiet refresh repaints only what changed
  const sections = { top: h("div"), warn: h("div"), ts: h("div"), pub: h("div"), invite: h("div"), vpn: h("div"), phones: h("div"), fw: h("div"), how: h("div") };
  const el = h("div", { class: "stack apppage", style: { gap: "18px" } },
    h("div", { class: "page-head" }, h("div", { style: { flex: 1 } }, h("h1", {}, "Phone app"),
      h("p", {}, "Use Yado One on your Android phone from anywhere, over 5G, without opening a hole in your home router. There are two apps. The Yado One app meets this server inside your Tailscale network. The Yado One VPN app needs no Tailscale: it builds its own encrypted tunnel to this server through your cloud hub. Either way the firewall lets in only the phone you paired."))),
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
    const sw = toggle(on, (want) => act(want ? "Switch phone access on." : "Switch phone access off. Phones stay paired but cannot reach Yado One until you switch it on again.", (pw) => post("/api/app/enable", pw, { on: want }), want ? "Phone access is on." : "Phone access is off."), "Phone access");
    clear(sections.top).append(h("div", { class: `card appswitch ${on ? "on" : ""}` }, h("div", { class: "row", style: { gap: "16px", flexWrap: "nowrap" } },
      h("span", { class: "appico" }, icon("phone", 26)),
      h("div", { style: { flex: 1, minWidth: 0 } }, h("div", { class: "row", style: { gap: "10px" } }, h("h2", {}, "Phone access"), h("span", { class: `chip ${on ? "ok" : ""}` }, on ? "On" : "Off")),
        h("p", { class: "hint", style: { marginTop: "4px" } }, on
          ? `On. ${n ? `${n} paired ${n === 1 ? "phone" : "phones"} can` : "Paired phones can"} reach Yado One over Tailscale. Nothing else on Tailscale can.`
          : "Off. Nothing can reach Yado One over Tailscale, and no new QR code can be made. Phones you paired stay paired.")),
      sw)));
    const bridge = appUpdateBridge();
    if (bridge) sections.top.append(h("div", { class: "card", style: { marginTop: "12px" } }, h("div", { class: "row", style: { gap: "16px", flexWrap: "nowrap", alignItems: "center" } },
      h("div", { style: { flex: 1, minWidth: 0 } }, h("b", {}, "This phone's app"),
        h("p", { class: "hint", style: { marginTop: "4px" } }, "Yado One checks for a newer app by itself, but you can look now. If one is ready, the app offers it and Android asks you to confirm the install.")),
      h("button", { class: "btn", type: "button", onclick: () => { try { bridge.checkForUpdates(); toast("Checking for an app update…", "ok"); } catch { toast("Could not ask the app to check.", "error"); } } }, icon("refresh", 16), "Check for updates"))));
  }

  function paintWarn() {
    const w = [];
    if (!d.https.ok) w.push(note("warn", h("b", {}, "Yado One has to use HTTPS for the phone app. "), d.https.note));
    if (d.listen && !d.listen.ok) w.push(note("warn", h("b", {}, "Phones cannot reach Yado One over Tailscale yet. "), d.listen.note));
    if (!d.template) w.push(note("bad", h("b", {}, "The app file is missing. "), "Update Yado One from GitHub, or build it again with android/build.sh."));
    if (d.templates && d.templates.vpn === false) w.push(note("bad", h("b", {}, "The VPN app file is missing. "), "Update Yado One from GitHub, or build it again with android/vpn/build.sh."));
    const f = d.firewall.applied;
    if (f && f.ok === false && f.error) w.push(note("bad", h("b", {}, "The firewall did not take the phone rule. "), f.error, " Phones are not let in until it does. Check ", h("code", {}, "sudo systemctl status vmos-fw"), "."));
    const vp = d.vpn;
    if (vp && vp.phones.length && vp.applied && vp.applied.error) w.push(note("bad", h("b", {}, "The VPN tunnel did not come up. "), vp.applied.error, " VPN phones cannot connect until it does."));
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
      h("p", { class: "hint", style: { margin: "8px 0" } }, "In your Tailscale account, open Settings, then Keys, and make an auth key. Paste it here once. Yado One uses it to sign this server in and does not keep it."),
      h("div", { class: "row", style: { flexWrap: "nowrap" } }, k, h("button", { class: "btn", type: "button", onclick: go }, icon("key", 16), "Sign in")));
  }
  function paintTs() {
    const t = d.tailscale, [cls, label] = TS_CHIP[t.state] || ["", t.state], body = [];
    if (t.state === "missing") {
      body.push(h("p", {}, "Tailscale is not on this server yet. The Yado One installer adds it and lets Yado One control it. In the Yado One folder, in the server's terminal, run:"), code(t.installer_cmd || "sudo ./deploy/install.sh --lan"),
        h("p", { class: "hint" }, "This page notices by itself when it is done. To do it by hand instead, run these two commands:"), code(t.install_cmd), code(t.operator_cmd));
    } else if (t.state === "no-access") {
      body.push(h("p", {}, "Tailscale is installed. Yado One runs without special rights, so Tailscale has to be told once that Yado One may control it. Running the installer again does it (", h("code", {}, t.installer_cmd || "sudo ./deploy/install.sh --lan"), " in the Yado One folder), or run this in the server's terminal, then come back:"), code(t.operator_cmd));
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
            h("p", { class: "hint", style: { marginTop: "8px" } }, "Yado One never sees your password. This page checks every few seconds and changes by itself when you are signed in."));
        } else {
          body.push(h("p", {}, "Sign this server in to your Tailscale account. Yado One asks Tailscale for a sign-in page and shows you the link. Google and Apple sign-in are offered on that page."),
            h("div", { class: "row" }, h("button", { class: "btn primary", type: "button", disabled: signing, onclick: startLogin }, icon("user", 17), signing ? "Waiting for Tailscale…" : "Sign in to Tailscale")));
        }
        body.push(keyForm());
      }
    }
    clear(sections.ts).append(h("div", { class: "card" }, h("div", { class: "row", style: { marginBottom: "8px" } }, h("span", { class: "stepno" }, "1"), h("h3", {}, "Tailscale on this server"), h("span", { class: `chip ${cls}` }, label)),
      t.state !== "running" && t.message && !["missing", "no-access"].includes(t.state) ? h("p", { class: "hint", style: { marginBottom: "10px" } }, t.message) : null, ...body));
  }

  // ---------------------------------------------------------------- the public address (a Cloudflare tunnel, for example)
  let pubIn;
  function paintPub() {
    const cur = d.public_host || "", keep = pubIn && pubIn.value !== cur ? pubIn.value : cur;
    pubIn = input({ "aria-label": "Public address of this server", placeholder: "yado.one", maxlength: 253, autocomplete: "off", spellcheck: "false" }, keep);
    const save = (value) => act(value ? "Use this public address in the Yado One app's QR codes." : "Stop using a public address for the Yado One app.",
      (pw) => post("/api/app/public", pw, { host: value }), value ? "Saved." : "Public address removed.");
    clear(sections.pub).append(h("div", { class: "card" }, h("div", { class: "row", style: { marginBottom: "8px" } }, h("h3", {}, "Public address (optional)"),
      h("span", { class: `chip ${cur ? "ok" : ""}` }, cur ? `On: ${cur}` : "Not set")),
      h("p", { class: "muted", style: { marginBottom: "12px" } }, "If this server can also be reached from the internet under a name of its own, for example through a Cloudflare tunnel, type that name here. QR codes made after this use it with no port number, so the Yado One app can be installed and used from anywhere, with no Tailscale and no home Wi-Fi. The app then accepts the normal public certificate for that one name, and still accepts only this server's own certificate for every other address."),
      note("", h("b", {}, "The trade-off. "), "On the public name, Cloudflare passes the connection along and can see what is in it. Tailscale and home addresses stay the private way in. Phones that were paired before need this app update to use the public name."),
      h("div", { class: "g2", style: { marginTop: "12px" } }, field("Public name", pubIn, "Just the name, like yado.one. No https:// and no port.")),
      h("div", { class: "row", style: { marginTop: "8px" } }, h("button", { class: "btn primary", type: "button", onclick: () => { const v = pubIn.value.trim(); if (v !== cur) save(v); } }, icon("check", 17), "Save"),
        cur ? h("button", { class: "btn", type: "button", onclick: () => save("") }, "Remove it") : null)));
  }

  // ---------------------------------------------------------------- the QR code
  let label, host, qrBox = h("div"), lastMade = null, seenPub;
  const mine = () => d.invites.filter((i) => (i.app || "tailscale") !== "vpn");
  const vpnCodes = () => d.invites.filter((i) => i.app === "vpn");
  function paintInvite() {
    const can = d.enabled && d.https.ok && d.template, lan = d.addresses.filter((a) => a.kind === "lan"), tsA = d.addresses.filter((a) => a.kind === "tailnet");
    const why = !d.enabled ? "Switch phone access on first." : !d.https.ok ? "Yado One needs HTTPS first." : !d.template ? "The app file is missing." : "";
    const pubChanged = d.public_host !== seenPub;                                    // a public address was just set or removed: the list starts from its best choice again
    seenPub = d.public_host;
    const keepL = label ? label.value : "My phone", keepH = host && !pubChanged ? host.value : "";
    label = input({ "aria-label": "A name for this phone", maxlength: 40, placeholder: "My phone" }, keepL || "My phone");
    const opts = [...(d.public_host ? [[d.public_host, `${d.public_host}  ·  public address, no Tailscale needed`]] : []), ...tsA.map((a) => [a.ip, `${a.ip}  ·  Tailscale (at home and on 5G)`]), ...lan.map((a) => [a.ip, `${a.ip}  ·  ${a.iface}, home network only`])];
    if (!opts.length) opts.push(["", "No address found"]);
    host = sel(opts, keepH && opts.some((o) => o[0] === keepH) ? keepH : opts[0][0], { "aria-label": "Address the phone uses to download the app" });
    const make = h("button", { class: "btn primary", type: "button", disabled: !can, title: why, onclick: async () => {
      const r = await act("Make a QR code that installs the Yado One app on one phone.", (pw) => post("/api/app/invite", pw, { label: label.value, host: host.value }));
      if (r && r.url) { lastMade = r; shown = r; paintQr(); }
    } }, icon("plus", 17), "Make a QR code");
    const fp = toggle(d.require_auth, (want) => act(want ? "Ask for a fingerprint on every phone you add from now on." : "Stop asking for a fingerprint on phones you add from now on.", (pw) => post("/api/app/security", pw, { require_auth: want }), want ? "Fingerprint lock is on." : "Fingerprint lock is off."), "Fingerprint lock");
    const shots = toggle(d.block_screenshots, (want) => act(want ? "Block screenshots in the phone app." : "Allow screenshots in the phone app.", (pw) => post("/api/app/screenshots", pw, { block: want }), want ? "Screenshots are blocked in the app." : "Screenshots are allowed in the app."), "Block screenshots");
    clear(sections.invite).append(h("div", { class: "card" }, h("div", { class: "row", style: { marginBottom: "8px" } }, h("span", { class: "stepno" }, "2"), h("h3", {}, "Add a phone (Yado One app, over Tailscale)"), h("span", { class: "chip" }, "One QR code, one phone")),
      h("p", { class: "muted", style: { marginBottom: "14px" } }, "The QR code is unique. It installs a copy of the app made for one phone, which stops working if you remove that phone or if the code is not used within 15 minutes."),
      h("div", { class: "appfp" }, fp, h("div", { style: { flex: 1, minWidth: 0 } }, h("div", { class: "row", style: { gap: "8px" } }, icon("lock", 17), h("b", {}, "Fingerprint lock"), h("span", { class: `chip ${d.require_auth ? "ok" : "warn"}` }, d.require_auth ? "On" : "Off")),
        h("p", { class: "hint", style: { marginTop: "4px" } }, d.require_auth
          ? "The app asks for the phone's fingerprint (or its PIN, if the phone offers nothing else) each time it opens, and the key that proves the phone is locked behind it. A phone with no screen lock cannot be paired. This applies to QR codes you make from now on."
          : "Off. The app opens without asking, so anyone holding the unlocked phone gets in as far as the Yado One sign-in page. This applies to QR codes you make from now on."))),
      h("div", { class: "appfp" }, shots, h("div", { style: { flex: 1, minWidth: 0 } }, h("div", { class: "row", style: { gap: "8px" } }, icon("eye", 17), h("b", {}, "Block screenshots"), h("span", { class: `chip ${d.block_screenshots ? "ok" : ""}` }, d.block_screenshots ? "On" : "Off")),
        h("p", { class: "hint", style: { marginTop: "4px" } }, d.block_screenshots
          ? "On. Android refuses screenshots and screen recording in the app, and shows a blank picture of it in the list of recent apps. Phones pick this up the next time the app signs in."
          : "Off. You can take screenshots and record the screen in the app. The list of recent apps can then show what was on the screen. Phones pick this up the next time the app signs in."))),
      h("div", { class: "g2" }, field("Name of the phone", label), field("Address the phone downloads the app from", host, tsA.length ? "Keep the Tailscale address. The phone needs Tailscale switched on, and then the QR code works at home and on 5G." : "This server has no Tailscale address yet (step 1), so the phone could only use it on your home Wi-Fi.")),
      h("div", { class: "row" }, make, why ? h("span", { class: "hint" }, why) : null), qrBox,
      mine().length ? h("div", { class: "stack", style: { gap: "8px", marginTop: "16px" } }, h("b", { class: "hint" }, "Unused QR codes"), mine().map((i) => h("div", { class: "libitem" }, icon("clock", 18, "faint"),
        h("div", { style: { flex: 1, minWidth: 0 } }, h("b", {}, i.label), h("div", { class: "hint" }, `${i.state === "downloaded" ? "App downloaded, not yet opened" : "Waiting to be scanned"} · good until ${new Date(i.expires * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`)),
        h("button", { class: "btn sm", type: "button", onclick: () => act("Cancel this QR code.", (pw) => post(`/api/app/invite/${i.id}/cancel`, pw), "Cancelled.").then(() => { if (shown && shown.id === i.id) { shown = null; paintQr(); } }) }, "Cancel")))) : null));
    paintQr();
  }
  function paintQr() {
    clear(qrBox);
    if (!shown) return;
    if (!mine().some((i) => i.id === shown.id)) { shown = null; return; }                // used, cancelled or timed out: it is gone
    const r = shown;
    qrBox.append(h("div", { class: "qrbox" }, h("div", { class: "qrimg" }, r.qr ? h("img", { src: r.qr, alt: `QR code that installs the Yado One app for ${r.label}`, width: 280, height: 280 }) : h("p", { class: "hint" }, "The QR picture library (segno) is not installed on the server. Open the link on the phone instead.")),
      h("div", { style: { flex: 1, minWidth: 220 } }, h("h3", {}, `For ${r.label}`), h("p", { class: "hint", style: { margin: "4px 0 10px" } }, "Shown once. It stops working in ", h("b", { class: "qrleft" }, mmss(r.expires - Date.now() / 1000)), "."),
        r.tailscale ? (d.enrolling.length ? h("p", { class: "hint appopen" }, icon("check", 15, "ok"), `Can open this code now: ${d.enrolling.map((x) => `${x.name || x.ip}${x.online ? "" : " (offline)"}`).join(", ")}.`)
          : note("warn", h("b", {}, "No Android phone is on your Tailscale network yet. "), "Open the Tailscale app on the phone and sign in with the same account as this server (Google or Apple). The code starts working a few seconds after the phone is connected.")) : null,
        h("ol", { class: "appsteps" },
          r.public ? h("li", {}, "The phone only needs the internet. Nothing else has to be installed or switched on first.")
            : h("li", {}, "On the phone, open ", h("b", {}, "Tailscale"), " and check it is connected, signed in with the same account as the server. If it is not on the phone yet, install it from the Play Store first."),
          h("li", {}, r.public ? "Scan this code with the phone's camera and open the link. The phone downloads the Yado One app. Keep the file if it asks."
            : "Scan this code with the phone's camera and open the link. The phone downloads the Yado One app. The browser warns about the certificate, because Yado One makes its own: choose to continue, and keep the file if it asks."),
          h("li", {}, "Open the downloaded file and allow the install. If Play Protect asks, choose ", h("b", {}, "More details, Install anyway"), "."),
          h("li", {}, "Open ", h("b", {}, "Yado One"), " on the phone. It pairs itself, and the phone appears below within seconds.")),
        h("details", { class: "appkey" }, h("summary", {}, "Link instead of the picture"), code(r.apk_url || r.url), r.apk_url ? h("p", { class: "hint", style: { margin: "8px 0 4px" } }, "The same, with instructions on the page:") : null, r.apk_url ? code(r.url) : null))));
  }

  // ---------------------------------------------------------------- the Yado One VPN app: the second QR code
  let vlabel, vhost, vqrBox = h("div"), shownV = null;
  function paintVpn() {
    const v = d.vpn || { ready: false, phones: [], applied: {} }, tpl = !d.templates || d.templates.vpn !== false, lan = d.addresses.filter((a) => a.kind === "lan"), tsA = d.addresses.filter((a) => a.kind === "tailnet");
    const can = d.enabled && d.https.ok && tpl && v.ready;
    const why = !d.enabled ? "Switch phone access on first." : !d.https.ok ? "Yado One needs HTTPS first." : !tpl ? "The VPN app file is missing." : !v.ready ? "Set up the cloud hub first (VPN page, Cloud hub)." : "";
    const keepL = vlabel ? vlabel.value : "My phone", keepH = vhost ? vhost.value : "";
    vlabel = input({ "aria-label": "A name for this VPN phone", maxlength: 40, placeholder: "My phone" }, keepL || "My phone");
    const opts = [...lan.map((a) => [a.ip, `${a.ip}  ·  ${a.iface}, home network`]), ...tsA.map((a) => [a.ip, `${a.ip}  ·  Tailscale`]), ...(d.public_host ? [[d.public_host, `${d.public_host}  ·  public address, pairs from anywhere`]] : [])];
    if (!opts.length) opts.push(["", "No address found"]);
    vhost = sel(opts, keepH && opts.some((o) => o[0] === keepH) ? keepH : opts[0][0], { "aria-label": "Address the phone downloads the VPN app from" });
    const make = h("button", { class: "btn primary", type: "button", disabled: !can, title: why, onclick: async () => {
      const r = await act("Make a QR code that installs the Yado One VPN app on one phone.", (pw) => post("/api/app/invite", pw, { label: vlabel.value, host: vhost.value, app: "vpn" }));
      if (r && r.url) { shownV = r; paintVpnQr(); }
    } }, icon("plus", 17), "Make a VPN QR code");
    const chip = v.ready ? h("span", { class: "chip ok" }, "Cloud hub ready") : h("span", { class: "chip warn" }, "Cloud hub not set up");
    clear(sections.vpn).append(h("div", { class: "card appvpn" }, h("div", { class: "row", style: { marginBottom: "8px" } }, h("span", { class: "stepno" }, "2b"), h("h3", {}, "Add a phone (Yado One VPN app, no Tailscale)"), chip, d.versions && d.versions.vpn ? h("span", { class: "chip" }, `App version ${d.versions.vpn}`) : null),
      h("p", { class: "muted", style: { marginBottom: "10px" } }, "A second app that does not need Tailscale. It makes its own encrypted tunnel (WireGuard) to this server, through your cloud hub, so it works on 5G and anywhere else with nothing opened in your router. The hub only passes scrambled packets between the phone and this server: it cannot read them and cannot get into Yado One. Only that app's own traffic uses the tunnel, and only to Yado One's web port."),
      v.ready ? h("p", { class: "hint", style: { marginBottom: "10px" } }, `Cloud hub: ${v.hub_host}. The phone is paired once, on your home Wi-Fi; after that it needs no home network.`) : note("warn", h("b", {}, "Set up the cloud hub first. "), "Open the VPN page, find the Cloud hub card and follow its steps. This card works as soon as the hub says Connected."),
      note("", h("b", {}, "One VPN at a time. "), "Android allows only one VPN connection on a phone. While the Yado One VPN app is connected, the Tailscale VPN on that phone is off, and the other way round. Keep using the Tailscale app until you are happy with this one."),
      h("div", { class: "g2" }, field("Name of the phone", vlabel), field("Address the phone downloads the app from", vhost, d.public_host ? "Home address: the phone has to be on your home Wi-Fi for this first step. Public address: the phone can download and pair from anywhere, and Cloudflare can see the pairing (the one-time code, the phone's public key and the tunnel's pre-shared key). It cannot join the tunnel without the phone's private key, but it could in theory use the one-time code first, so check that the phone that appears below is yours." : "Use the home address. The phone has to be on your home Wi-Fi for this first step. (To pair from anywhere, set the public address in the card above.)")),
      h("div", { class: "row" }, make, why ? h("span", { class: "hint" }, why) : null), vqrBox,
      vpnCodes().length ? h("div", { class: "stack", style: { gap: "8px", marginTop: "16px" } }, h("b", { class: "hint" }, "Unused VPN QR codes"), vpnCodes().map((i) => h("div", { class: "libitem" }, icon("clock", 18, "faint"),
        h("div", { style: { flex: 1, minWidth: 0 } }, h("b", {}, i.label), h("div", { class: "hint" }, `${i.state === "downloaded" ? "App downloaded, not yet opened" : "Waiting to be scanned"} · good until ${new Date(i.expires * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`)),
        h("button", { class: "btn sm", type: "button", onclick: () => act("Cancel this QR code.", (pw) => post(`/api/app/invite/${i.id}/cancel`, pw), "Cancelled.").then(() => { if (shownV && shownV.id === i.id) { shownV = null; paintVpnQr(); } }) }, "Cancel")))) : null));
    paintVpnQr();
  }
  function paintVpnQr() {
    clear(vqrBox);
    if (!shownV) return;
    if (!vpnCodes().some((i) => i.id === shownV.id)) { shownV = null; return; }
    const r = shownV;
    vqrBox.append(h("div", { class: "qrbox" }, h("div", { class: "qrimg" }, r.qr ? h("img", { src: r.qr, alt: `QR code that installs the Yado One VPN app for ${r.label}`, width: 280, height: 280 }) : h("p", { class: "hint" }, "The QR picture library (segno) is not installed on the server. Open the link on the phone instead.")),
      h("div", { style: { flex: 1, minWidth: 220 } }, h("h3", {}, `VPN app for ${r.label}`), h("p", { class: "hint", style: { margin: "4px 0 10px" } }, "Shown once. It stops working in ", h("b", { class: "qrleft" }, mmss(r.expires - Date.now() / 1000)), "."),
        h("ol", { class: "appsteps" },
          h("li", {}, r.public ? "The phone can be on any connection, at home or away. You need this only for pairing." : "Put the phone on your home Wi-Fi. You need this only for pairing."),
          h("li", {}, r.public ? "Scan this code with the phone's camera and open the link. The phone downloads the Yado One VPN app from your public address, with no certificate warning." : "Scan this code with the phone's camera and open the link. The phone downloads the Yado One VPN app. The browser warns about the certificate, because Yado One makes its own: choose to continue, and keep the file if it asks."),
          h("li", {}, "Open the downloaded file and allow the install. If Play Protect asks, choose ", h("b", {}, "More details, Install anyway"), "."),
          h("li", {}, "Open ", h("b", {}, "Yado One VPN"), ", pair, then tap ", h("b", {}, "Connect"), " and allow Android's one-time VPN question. The phone appears below within seconds.")),
        h("details", { class: "appkey" }, h("summary", {}, "Link instead of the picture"), code(r.apk_url || r.url), r.apk_url ? h("p", { class: "hint", style: { margin: "8px 0 4px" } }, "The same, with instructions on the page:") : null, r.apk_url ? code(r.url) : null))));
  }

  // ---------------------------------------------------------------- phones
  const removeBtn = (p) => h("button", { class: "btn sm danger", type: "button", onclick: async () => {
    if (!(await confirmDialog({ title: `Remove “${p.name}”?`, message: p.app === "vpn" ? "Its tunnel key and address are removed and its lane on the hub is closed. Its app stops working at once. To use a phone again you scan a new QR code." : "Its firewall rule is removed and its app stops working at once. To use a phone again you scan a new QR code.", confirm: "Remove the phone", danger: true }))) return;
    act("Remove this phone.", (pw) => post(`/api/app/device/${p.id}/remove`, pw), "Phone removed.");
  } }, icon("trash", 15), "Remove");
  /** Fingerprint approval for one VPN phone: switched on here with the admin password, finished in the app, switched off here or in the app (server side: vmos/approvals.py). */
  async function armApprovals(p) {
    const pw = await askAdmin(`Switch on fingerprint approval for “${p.name}”. This needs the admin password itself, not an open admin window.`, { force: true, choose: false }); if (pw == null) return;
    try { await post(`/api/app/device/${p.id}/approvals/arm`, pw); toast("Now open the Yado One VPN app on that phone and tap Turn on fingerprint approval. You have five minutes.", "ok", 9000); } catch (e) { toast(e.message, "error"); }
    reload(true).catch(() => {});
  }
  async function offApprovals(p, waiting) {
    if (!waiting && !(await confirmDialog({ title: "Switch off fingerprint approval?", message: `“${p.name}” can no longer unlock the vault or open admin windows. Yado One deletes its copy of the keys that this phone opened. The passwords work as before. Switching it on again needs the admin password and the app.`, confirm: "Switch off", danger: true }))) return;
    try { await api(`/api/app/device/${p.id}/approvals/off`, {}); toast(waiting ? "Cancelled." : "Fingerprint approval is off for this phone.", "ok"); } catch (e) { toast(e.message, "error"); }
    reload(true).catch(() => {});
  }
  function approvalBlock(p) {
    const a = p.approvals || { on: false, armed: false, why_not: "" };
    const head = (chip, text) => h("div", { class: "row", style: { gap: "8px" } }, h("b", { class: "hint" }, "Fingerprint approval"), h("span", { class: `chip ${chip}` }, text));
    if (a.on) return h("div", { class: "appappr", style: { marginTop: "8px" } }, head(a.note ? "warn" : "ok", a.note ? "On, hub not answering" : "On"), a.note ? h("div", { class: "err" }, a.note) : null, h("div", { class: "hint" }, "This phone asks for your fingerprint to unlock the vault and to open admin windows. The passwords still work."),
      h("button", { class: "btn sm", type: "button", style: { marginTop: "6px" }, onclick: () => offApprovals(p, false) }, "Switch off"));
    if (a.armed) return h("div", { class: "appappr", style: { marginTop: "8px" } }, head("warn", "Waiting for the app"), h("div", { class: "hint" }, "Open the Yado One VPN app on this phone and tap ", h("b", {}, "Turn on fingerprint approval"), ". You have five minutes."),
      h("button", { class: "btn sm", type: "button", style: { marginTop: "6px" }, onclick: () => offApprovals(p, true) }, "Cancel"));
    return h("div", { class: "appappr", style: { marginTop: "8px" } }, head("", "Off"), a.why_not ? h("div", { class: "hint" }, a.why_not) : h("div", { class: "hint" }, "Get a prompt on this phone, like a bank app, instead of typing the volume password or an admin password."),
      h("button", { class: "btn sm", type: "button", disabled: !!a.why_not, style: { marginTop: "6px" }, onclick: () => armApprovals(p) }, icon("key", 15), "Switch on fingerprint approval"));
  }
  /** The app on a VPN phone: its version, and whether a newer one is ready (Yado One tells the phone by itself when it can; the button tells it again). Server side: vmos/approvals.py, app_info. */
  async function sendNotice(p) {
    try { await api(`/api/app/device/${p.id}/update-notice`, {}); toast("The phone has been told. It shows a notification: tap it and confirm the install.", "ok", 7000); } catch (e) { toast(e.message, "error"); }
    reload(true).catch(() => {});
  }
  const STALE_AFTER = 7 * 86400;  // a VPN phone unseen this long is probably a leftover from a re-pair
  function vpnStale(p) { return p.app === "vpn" && !p.online && p.last_seen && (Date.now() / 1000 - p.last_seen) > STALE_AFTER; }
  function appverBlock(p) {
    const v = p.appver;
    if (!v || !v.latest) return null;
    const stale = vpnStale(p);
    const now = v.ver_name ? `version ${v.ver_name}` : v.ver ? `an older version (code ${v.ver})` : "";
    const say = { current: ["ok", "Up to date", `Version ${v.ver_name || v.latest_name}. Nothing to update.`],
      ready: ["warn", `Update ${v.latest_name} is ready`, "Yado One is telling the phone. It shows a notification: tap it and confirm the install."],
      told: ["warn", `Update ${v.latest_name} is ready`, "The phone has been told and shows a notification. Tap it and confirm the install."],
      "too-old": ["warn", `Update ${v.latest_name} is ready`, `This phone runs ${now}, which cannot be told. It offers the update itself once a day, the first time it connects.`],
      unlistened: ["warn", `Update ${v.latest_name} is ready`, `This phone runs ${now}. It offers the update itself once a day, the first time it connects. With fingerprint approval on, Yado One can tell it at once.`],
      unknown: ["", "Version not known yet", "The app tells Yado One its version the next time it connects."] }[v.state] || ["", "", ""];
    return h("div", { class: "appappr appver", style: { marginTop: "8px" } }, h("div", { class: "row", style: { gap: "8px" } }, h("b", { class: "hint" }, "App"), say[1] ? h("span", { class: `chip ${stale ? "" : say[0]}` }, say[1]) : null),
      say[2] ? h("div", { class: "hint" }, say[2]) : null,
      v.can_notice ? h("button", { class: "btn", type: "button", style: { marginTop: "6px" }, onclick: () => sendNotice(p) }, icon("download", 15), v.state === "told" ? "Push the update again" : "Push the update to this phone now") : null);
  }
  function vpnRow(p) {
    return h("div", { class: "appphone" }, h("div", { class: "row", style: { flexWrap: "nowrap", alignItems: "flex-start" } }, h("span", { class: "appico sm" }, icon("phone", 20)),
      h("div", { style: { flex: 1, minWidth: 0 } }, h("div", { class: "row", style: { gap: "8px" } }, h("b", {}, p.name), h("span", { class: "chip ok" }, "Paired"), h("span", { class: "chip" }, "Yado One VPN app"), h("span", { class: `chip ${p.online ? "lit" : ""}` }, p.online ? "Connected now" : "Not connected now"),
        h("span", { class: `chip ${p.auth ? "ok" : "warn"}`, title: p.auth ? "The key can only be used after the fingerprint or screen lock." : "This phone's key is not locked." }, p.auth ? "Fingerprint lock" : "No fingerprint lock")),
        !p.auth && d.require_auth ? h("div", { class: "hint" }, "This phone was paired without the lock. Remove it and pair it again to lock it.") : null,
        h("div", { class: "hint" }, `Tunnel address ${p.vpn_ip} · last seen ${ago(p.last_seen)}`),
        vpnStale(p) ? h("div", { class: "hint appstale" }, icon("clock", 14, "faint"), "Not seen in a while. If you re-paired this phone, this older entry can be removed.") : null,
        p.rule ? h("div", { class: "hint apprule" }, icon("shield", 14), p.rule) : null, p.note ? h("div", { class: "err" }, p.note) : null, approvalBlock(p), appverBlock(p)),
      removeBtn(p)));
  }
  function paintPhones() {
    const rows = d.devices.map((p) => {
      if (p.app === "vpn") return vpnRow(p);
      const waiting = p.state === "waiting";
      const pick = waiting && p.choices && p.choices.length ? sel(p.choices.map((c) => [c.ip, `${c.name || c.ip}  ·  ${c.ip}${c.os ? `  ·  ${c.os}` : ""}${c.online ? "" : "  (offline)"}`]), p.choices[0].ip, { "aria-label": "Tailscale device that is this phone" }) : null;
      return h("div", { class: "appphone" }, h("div", { class: "row", style: { flexWrap: "nowrap", alignItems: "flex-start" } }, h("span", { class: "appico sm" }, icon("phone", 20)),
        h("div", { style: { flex: 1, minWidth: 0 } }, h("div", { class: "row", style: { gap: "8px" } }, h("b", {}, p.name), h("span", { class: `chip ${waiting ? "warn" : "ok"}` }, waiting ? "Looking for it on Tailscale" : "Paired"), !waiting ? h("span", { class: `chip ${p.online ? "lit" : ""}` }, p.online ? "On Tailscale now" : "Not on Tailscale now") : null, h("span", { class: `chip ${p.auth ? "ok" : "warn"}`, title: p.auth ? (p.hw ? "The key is in the phone's secure chip and can only be used after the fingerprint or screen lock." : "The key can only be used after the fingerprint or screen lock.") : "This phone's key is not locked." }, p.auth ? "Fingerprint lock" : "No fingerprint lock")),
          !p.auth && d.require_auth ? h("div", { class: "hint" }, "This phone was paired without the lock. Remove it and pair it again to lock it.") : null,
          h("div", { class: "hint" }, waiting ? "Open the Tailscale app on the phone and sign in. Yado One finds it by itself." : `Tailscale address ${p.ip}${p.node ? ` (${p.node})` : ""} · last seen ${ago(p.last_seen)}`),
          p.rule ? h("div", { class: "hint apprule" }, icon("shield", 14), p.rule) : null, p.note ? h("div", { class: "err" }, p.note) : null,
          pick ? h("div", { class: "row", style: { marginTop: "8px", flexWrap: "nowrap" } }, pick, h("button", { class: "btn sm", type: "button", onclick: () => act("Tell Yado One which Tailscale device is this phone.", (pw) => post(`/api/app/device/${p.id}/bind`, pw, { ip: pick.value }), "Phone added to the firewall.") }, "This is the phone")) : null),
        removeBtn(p)));
    });
    clear(sections.phones).append(h("div", { class: "card" }, h("div", { class: "row", style: { marginBottom: "8px" } }, h("span", { class: "stepno" }, "3"), h("h3", {}, "Paired phones"), h("span", { class: "chip" }, String(d.devices.length))),
      rows.length ? h("div", { class: "stack", style: { gap: "10px" } }, rows) : h("p", { class: "muted" }, "No phone is paired yet. Make a QR code above and scan it.")));
  }

  // ---------------------------------------------------------------- the firewall rule
  function paintFw() {
    const f = d.firewall, plan = f.plan, ok = f.applied.ok !== false;
    clear(sections.fw).append(h("div", { class: "card" }, h("div", { class: "row", style: { marginBottom: "8px" } }, icon("shield", 20), h("h3", {}, "The firewall rule"), h("span", { class: `chip ${ok ? "ok" : "bad"}` }, f.applied.applying ? "Applying…" : ok ? "In force" : "Not applied")),
      h("p", { class: "muted", style: { marginBottom: "10px" } }, `Yado One owns one small firewall table for this. On the Tailscale connection (${f.interface}), only TCP port ${f.port}, the Yado One web port, is controlled: a connection is accepted from one of the addresses below and from no other, in both directions. IPv6 on that port is closed. Everything else Tailscale carries is left alone.`),
      plan.devices.length ? h("div", { class: "stack", style: { gap: "6px" } }, plan.devices.map((x) => { const p = d.devices.find((q) => q.id === x.id); return h("div", { class: "appfwrow" }, icon("check", 15, "ok"), h("code", {}, x.ip), h("span", { class: "hint" }, p ? p.name : x.id)); }))
        : h("p", { class: "hint" }, d.enabled ? "No phone has an address yet, so Tailscale is closed to Yado One completely." : "Phone access is off, so Tailscale is closed to Yado One completely."),
      (plan.enrolling || []).length ? h("div", { class: "stack", style: { gap: "4px", marginTop: "10px" } }, h("p", { class: "hint" }, "While a QR code is waiting, your own Android phones on Tailscale may also reach the same port, so that a phone that is not paired yet can download the app and pair. This closes when the code is used, cancelled or has run out:"),
        (plan.enrolling || []).map((ip) => h("div", { class: "appfwrow" }, icon("clock", 15, "faint"), h("code", {}, ip), h("span", { class: "hint" }, (d.enrolling.find((x) => x.ip === ip) || {}).name || "")))) : null,
      h("p", { class: "hint", style: { marginTop: "10px" } }, "A phone must also sign in with its own key each time it opens the app. Even then you still type your own Yado One password on the phone: the app opens the door, it does not sign you in."),
      vpnFw()));
  }
  function vpnFw() {
    const v = d.vpn;
    if (!v) return null;
    const ok = !v.applied.error, ph = v.phones || [];
    return h("div", { class: "stack", style: { gap: "6px", marginTop: "16px", paddingTop: "14px", borderTop: "1px solid var(--line, #2a323d)" } },
      h("div", { class: "row", style: { gap: "8px" } }, icon("shield", 18), h("b", {}, "The VPN app's tunnel"), h("span", { class: `chip ${!ph.length ? "" : ok && v.applied.up ? "ok" : "bad"}` }, !ph.length ? "No VPN phones" : ok && v.applied.up ? "Tunnel up" : "Not up")),
      h("p", { class: "muted" }, `The Yado One VPN app has a table of its own for the tunnel interface (${v.interface}, addresses ${v.subnet}). Everything is closed by default: a paired phone's tunnel address may open a connection to TCP port ${d.firewall.port}, the Yado One web port, and to nothing else. Nothing is passed on from the tunnel to this server's machines or your home network, no other program may use a tunnel address, and the only thing Yado One sends into the tunnel on its own is one empty knock to wake a quiet connection.`),
      ph.length ? ph.map((x) => h("div", { class: "appfwrow" }, icon("check", 15, "ok"), h("code", {}, x.ip), h("span", { class: "hint" }, (d.devices.find((q) => q.id === x.id) || {}).name || x.id)))
        : h("p", { class: "hint" }, v.ready ? "No VPN phone is paired, so the tunnel is not even created." : "The cloud hub is not set up, so the tunnel is closed."));
  }
  function paintHow() {
    clear(sections.how).append(h("details", { class: "card appkey" }, h("summary", {}, h("b", {}, "What to know before you rely on it")),
      h("ul", { class: "appsteps", style: { marginTop: "10px" } },
        h("li", {}, "The first install is over your home Wi-Fi. After that the phone uses Tailscale, so it works on 5G with nothing opened in your router."),
        h("li", {}, "Only the paired phone can reach Yado One over Tailscale. Your computer and your other devices on the same Tailscale network are blocked from Yado One's port, by design. Use the home address for them."),
        h("li", {}, "The Yado One app does not hold your Tailscale password. Tailscale does the sign-in, on its own pages and in its own app, where Google and Apple are offered."),
        h("li", {}, "With the fingerprint lock on, the app asks again whenever it has been out of sight for half a minute. The phone offers its fingerprint where its lock screen does, and otherwise asks for the PIN, pattern or password. The key is locked in the phone itself, so it cannot be used without that, and it is erased by Android if the screen lock is ever removed: the phone then has to be paired again."),
        h("li", {}, "If the phone is lost, remove it here. Its rule and its app stop working at once."),
        h("li", {}, "Yado One has to be unlocked. While it is locked no phone gets in."),
        h("li", {}, "Both apps check once a day, the first time they connect, whether a newer copy of the app is on this server, and offer Update now or Later (Later asks again in 24 hours). The new copy is made by this server for that phone and signed with this server's key: Android refuses an update signed by anyone else, and still asks the person to confirm. The very first time, Android also asks to allow the app to install updates."),
        h("li", {}, "To send an update to phones, update Yado One itself. Phones are offered the newer app the next time they connect."))));
  }

  // ---------------------------------------------------------------- loading and repainting
  const part = { top: paintTop, warn: paintWarn, ts: paintTs, pub: paintPub, invite: paintInvite, vpn: paintVpn, phones: paintPhones, fw: paintFw };
  const key = (n) => JSON.stringify(n === "top" ? [d.enabled, d.devices.length] : n === "warn" ? [d.https, d.listen, d.template, d.templates, d.firewall.applied.ok, d.firewall.applied.error, d.vpn] : n === "ts" ? [d.tailscale, signing]
    : n === "pub" ? [d.public_host] : n === "invite" ? [d.public_host, d.enabled, d.require_auth, d.block_screenshots, d.enrolling, d.https.ok, d.template, d.addresses, mine().map((i) => [i.id, i.state])]
    : n === "vpn" ? [d.enabled, d.https.ok, d.templates, d.vpn && [d.vpn.ready, d.vpn.hub_host], d.addresses, d.versions, vpnCodes().map((i) => [i.id, i.state])]
    : n === "phones" ? d.devices.map((p) => [p.id, p.state, p.ip, p.online, p.auth, p.hw, p.app, p.vpn_ip, p.approvals, p.appver, d.require_auth, p.note, p.choices, Math.floor(p.last_seen / 60)]) : [d.firewall.plan, d.vpn, d.firewall.applied.ok, d.firewall.applied.applying, d.devices.map((p) => p.name)]);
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
  timer = setInterval(() => { if (dead || document.hidden || document.querySelector("dialog[open]") || editing(el)) return; reload().catch(() => {}); }, POLL_MS);
  tick = setInterval(() => { if (dead || !shown) return; const left = shown.expires - Date.now() / 1000; const e = el.querySelector(".qrleft"); if (e) e.textContent = mmss(left); if (left <= 0) { shown = null; paintQr(); } }, 1000);
  const tickV = setInterval(() => { if (dead || !shownV) return; const left = shownV.expires - Date.now() / 1000; const e = vqrBox.querySelector(".qrleft"); if (e) e.textContent = mmss(left); if (left <= 0) { shownV = null; paintVpnQr(); } }, 1000);
  return { el, update() {}, destroy() { dead = true; clearInterval(timer); clearInterval(tick); clearInterval(tickV); if (lastMade) { lastMade.qr = lastMade.url = null; } shown = null; if (shownV) { shownV.qr = shownV.url = shownV.apk_url = null; } shownV = null; } };
}
