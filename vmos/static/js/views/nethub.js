// Cloud hub: the relay on a cloud machine (Firewall, VPN tab). Phones will reach Yado One through it with the "Connect to Yado One VPN" app; this card sets it up and tests it.
import { h, icon, toast, clear, modal, confirmDialog, copyText, askAdmin, ago } from "../dom.js";
import { api } from "../api.js";
import { change, send, field, input, check, note, toggle } from "./netkit.js";

const STATE = { ok: ["ok", "Connected"], down: ["bad", "Not reachable"], off: ["", "Switched off"], untrusted: ["warn", "Waiting for you to trust it"], unconfigured: ["", "Not set up"] };

export function mountHub() {
  const el = h("div", { class: "card", "data-hub": "1" });
  let d = null, timer = null, dead = false, testing = false;

  async function load() {
    try { d = await api("/api/fw/hub"); } catch (e) { if (!dead) { clear(el).append(h("h3", {}, "Cloud hub"), note("bad", e.message)); } return; }
    if (dead) return;
    paint();
    clearTimeout(timer);
    if (d.available && d.trusted && d.enabled) timer = setTimeout(softLoad, 15000);
  }
  async function softLoad() {
    if (dead) return;
    if (testing || document.querySelector("dialog[open]") || document.hidden || (document.activeElement && el.contains(document.activeElement) && /INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName))) { timer = setTimeout(softLoad, 5000); return; }
    await load();
  }
  /** For the changes that always ask for the password itself (an open admin window is not enough). */
  async function strict(why, fn) {
    const pw = await askAdmin(why, { force: true, choose: false });
    if (pw == null) return false;
    try { const r = await fn(pw); return r === undefined ? true : r; } catch (e) { toast(e.message, "error"); return false; }
  }
  const apply = (r) => { d = r; paint(); clearTimeout(timer); if (d.available && d.trusted && d.enabled) timer = setTimeout(softLoad, 15000); };

  const head = (...more) => [h("h3", {}, "Cloud hub"),
    h("p", { class: "hint", style: { margin: "6px 0 14px" } }, "A small relay on a cloud machine (for example an Ubuntu ARM instance in Oracle Cloud) that lets the Yado One VPN phone app reach Yado One without opening anything on your home network. ",
      "The tunnel stays between the phone and Yado One: the hub only passes along encrypted packets it cannot read, so even a hub that is taken over gives nobody a way in. It is meant to replace Tailscale in time; both can run side by side while you test."), ...more];

  /* ---------------------------------------------------------------------------------------------------------------- not set up yet */
  function codeBox(text) {
    return h("div", { class: "stack", style: { gap: "8px" } },
      h("pre", { class: "mono", style: { whiteSpace: "pre-wrap", wordBreak: "break-all", padding: "12px", border: "1px solid var(--line)", borderRadius: "10px", margin: 0, maxHeight: "200px", overflow: "auto" }, "data-hub-install": "1" }, text),
      h("div", {}, h("button", { class: "btn sm", onclick: () => copyText(text) }, icon("copy", 14), "Copy")));
  }
  function setupView() {
    const kids = [];
    kids.push(h("div", { class: "stack", style: { gap: "6px" } }, h("b", {}, "1. Put the hub program on the cloud machine"),
      h("p", { class: "hint" }, "In the Oracle Cloud console make an Ubuntu instance (the Always Free ARM one is fine). Open TCP 22 (SSH) and, in the network's Security List, UDP 51800–51899. Then log in to it and run this. It installs a relay that can read no keys, a login that can run only one command, and a firewall rule."),
      d.install_command ? codeBox(d.install_command) : h("div", {}, h("button", { class: "btn primary", "data-hub-prepare": "1", onclick: prepare }, icon("key", 16), "Show the install command"),
        h("span", { class: "hint", style: { marginLeft: "10px" } }, "Makes Yado One's own key for the hub (only its public half is ever shown)."))));
    if (d.install_command) {
      const host = input({ "aria-label": "The hub's public IPv4 address", placeholder: "203.0.113.9", autocomplete: "off", spellcheck: "false", "data-hub-host": "1" }, d.host || "");
      const port = input({ type: "number", "aria-label": "The hub's SSH port", min: 1, max: 65535, inputmode: "numeric" }, d.ssh_port || 22);
      kids.push(h("div", { class: "stack", style: { gap: "8px" } }, h("b", {}, "2. Tell Yado One where the hub is"),
        h("div", { class: "grid g2", style: { gap: "12px", alignItems: "start" } }, field("The hub's public IPv4 address (or name)", host, "Shown in the Oracle console as the instance's public IP."), field("SSH port", port, "Usually 22.")),
        h("div", {}, h("button", { class: "btn primary", "data-hub-find": "1", onclick: () => find(host.value.trim(), port.value) }, icon("globe", 16), "Find the hub"))));
    }
    if (d.pending) kids.push(pendingView());
    return kids;
  }
  function pendingView() {
    const p = d.pending;
    const ok = check("It is the same, character for character", false);
    return h("div", { class: "stack", style: { gap: "8px", marginTop: "4px" }, "data-hub-pending": "1" }, h("b", {}, "3. Make sure it is your hub"),
      note("warn", "The hub at ", h("b", {}, `${p.host}:${p.ssh_port}`), " says its SSH identity is:"),
      h("code", { style: { wordBreak: "break-all", fontSize: "15px" }, "data-hub-fpr": "1" }, p.fingerprint),
      h("p", { class: "hint" }, "The installer printed “This hub's SSH fingerprint” when it finished (or run  ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub  on the hub). Compare them. If they differ, something else is answering at that address: do not continue."),
      ok.el,
      h("div", { class: "row", style: { gap: "8px" } }, h("button", { class: "btn primary", "data-hub-trust": "1", onclick: () => { if (!ok.i.checked) { toast("Compare the fingerprints first, then tick the box.", "error"); return; } trust(p.fingerprint); } }, icon("shield", 16), "Trust this hub"),
        h("button", { class: "btn ghost", onclick: () => { d.pending = null; paint(); } }, "Start again")));
  }
  async function prepare() {
    const r = await change("Make Yado One's key for the cloud hub.", (pw) => send("/api/fw/hub/prepare", pw));
    if (r) apply(r);
  }
  async function find(host, port) {
    if (!host) { toast("Type the hub's address first.", "error"); return; }
    const r = await change("Look at the cloud hub's SSH identity.", (pw) => send("/api/fw/hub/setup", pw, { host, ssh_port: Number(port) || 22 }));
    if (r) apply(r);
  }
  async function trust(fingerprint) {
    const r = await change("Trust this cloud hub and connect to it.", (pw) => send("/api/fw/hub/trust", pw, { fingerprint }));
    if (r) { apply(r); toast(r.selftest && r.selftest.ok ? "The hub works." : "Trusted. The test found something: see below.", r.selftest && r.selftest.ok ? "ok" : "info"); }
  }

  /* ---------------------------------------------------------------------------------------------------------------- set up */
  function chip(kind, text, title) { return h("span", { class: `chip ${kind}`, title: title || null }, text); }
  function statusView() {
    const st = d.status || {}, [kind, label] = STATE[st.state] || ["", st.state];
    const kids = [];
    kids.push(h("div", { class: "row", style: { gap: "8px", flexWrap: "wrap", alignItems: "center" } },
      chip(kind, label), st.relay_active != null && st.state === "ok" ? chip(st.relay_active ? "ok" : "bad", st.relay_active ? "Relay running" : "Relay not running") : null,
      h("code", {}, `${d.host}${d.ssh_port !== 22 ? ":" + d.ssh_port : ""}`), st.version ? h("span", { class: "hint" }, `hub version ${st.version}`) : null,
      st.ports ? h("span", { class: "hint" }, `UDP ${st.ports[0]}–${st.ports[1]} · room for ${st.max_lanes} phones`) : null,
      st.last_ok ? h("span", { class: "hint" }, `last heard from ${ago(st.last_ok)}`) : null));
    if (st.state === "down" && st.error) kids.push(note("bad", st.error));
    if (st.seen_ip) kids.push(h("p", { class: "hint" }, `The hub sees Yado One at ${st.seen_ip}. Only that address can speak for Yado One on the hub's UDP ports.`));
    kids.push(h("p", { class: "hint" }, `Trusted identity of the hub: `, h("code", { style: { wordBreak: "break-all" } }, d.hostkey_fpr)));
    kids.push(h("p", { class: "hint" }, `Phones paired through the hub: ${d.lanes}. `, d.lanes ? "" : "Make a Yado One VPN QR code on the Phone app page to pair the first one."));
    kids.push(testView());
    const test = h("button", { class: "btn primary", "data-hub-check": "1", disabled: testing, onclick: runTest }, icon("pulse", 16), testing ? "Testing…" : "Test the hub now");
    kids.push(h("div", { class: "row", style: { gap: "10px", flexWrap: "wrap", alignItems: "center", marginTop: "6px" } }, test,
      h("label", { class: "row", style: { gap: "8px", alignItems: "center" } }, toggle(d.enabled, setEnabled, "Use the cloud hub"), h("span", {}, "Use the hub")),
      h("button", { class: "btn sm ghost", onclick: newKey }, icon("refresh", 14), "Make a new key for the hub"), h("button", { class: "btn sm danger", onclick: forget }, icon("trash", 14), "Remove the hub")));
    if (!d.enabled) kids.push(note("info", "The hub is switched off: Yado One does not contact it and no phone can use it."));
    kids.push(loginView());
    return kids;
  }

  /* ---------------------------------------------------------------------------------------------------------------- log in to the cloud machine yourself */
  const LOGIN = /^[a-z_][a-z0-9_-]{0,31}$/, KEYFILE = /^[^\x00-\x1f"'`$]*$/;                                  // a key path may hold spaces and Windows backslashes, but nothing a shell would act on
  const mem = () => { try { return JSON.parse(localStorage.getItem("vmos.hubssh")) || {}; } catch { return {}; } };
  const remember = (o) => { try { localStorage.setItem("vmos.hubssh", JSON.stringify(o)); } catch { /* it just forgets */ } };
  /** The ssh command for this hub. Nothing secret is in it: the host and port are the ones Yado One already shows, the key is only a path on the administrator's own computer. */
  function sshText(user, key) {
    const port = d.ssh_port && d.ssh_port !== 22 ? ` -p ${d.ssh_port}` : "";
    return `ssh${port}${key ? ` -i "${key}"` : ""} ${user}@${d.host}`;
  }
  function loginView() {
    const m = mem(), box = h("div", { class: "stack", style: { gap: "10px", marginTop: "10px" } });
    const user = h("input", { class: "input", value: m.user || "ubuntu", "aria-label": "Login name on the cloud machine", autocomplete: "off", spellcheck: "false" });
    const key = h("input", { class: "input", value: m.key || "", "aria-label": "Key file on your computer", placeholder: "for example C:\\Users\\you\\.ssh\\oracle.key (optional)", autocomplete: "off", spellcheck: "false" });
    const out = h("pre", { class: "mono", "data-hub-ssh": "1", style: { whiteSpace: "pre-wrap", wordBreak: "break-all", padding: "12px", border: "1px solid var(--line)", borderRadius: "10px", margin: 0 } });
    const err = h("div", { class: "err", hidden: true }), link = h("a", { class: "btn sm", "data-hub-ssh-link": "1", rel: "noopener" }, icon("terminal", 14), "Open in my SSH program");
    const read = () => ({ user: user.value.trim(), key: key.value.trim() });
    function paintCmd() {
      const v = read(), badU = !LOGIN.test(v.user), badK = !KEYFILE.test(v.key);
      err.hidden = !(badU || badK); err.textContent = badU ? "The login name can only hold lower-case letters, digits, - and _." : badK ? "The key file path cannot hold quotes, $ or backticks." : "";
      const u = badU ? "ubuntu" : v.user, k = badK ? "" : v.key;
      out.textContent = sshText(u, k);
      link.href = `ssh://${encodeURIComponent(u)}@${d.host}${d.ssh_port && d.ssh_port !== 22 ? ":" + d.ssh_port : ""}`;
      if (!badU && !badK) remember(v);
    }
    user.addEventListener("input", paintCmd); key.addEventListener("input", paintCmd); paintCmd();
    box.append(
      h("p", { class: "hint" }, "To update the hub program, read its log or restart it, log in to the cloud machine yourself. Use the login Oracle made for the machine (", h("code", {}, "ubuntu"), " on an Ubuntu image) and the key file you were given when you created it. Not ", h("code", {}, "vmoshub"), ": that login can only run the hub's control command."),
      h("div", { class: "grid g2", style: { alignItems: "start" } }, field("Login name", user), field("Key file on your computer", key, "Only a path. It stays in this browser; the key itself never comes to Yado One.")), err,
      h("div", { class: "stack", style: { gap: "8px" } }, out, h("div", { class: "row", style: { gap: "8px" } }, h("button", { class: "btn sm", "data-hub-ssh-copy": "1", onclick: () => copyText(out.textContent) }, icon("copy", 14), "Copy the command"), link)),
      h("p", { class: "hint" }, "Paste it into PowerShell or Windows Terminal on Windows, or Terminal on a Mac or Linux. The button opens your SSH program where the computer has one (a Mac's Terminal does; Windows does not unless you installed one), so the copied command is the sure way."),
      note("info", h("b", {}, "The first time, check the fingerprint. "), "SSH asks “Are you sure you want to continue connecting?”. The fingerprint it shows must be ", h("code", { style: { wordBreak: "break-all" } }, d.hostkey_fpr), ", the identity you trusted for this hub. If it is different, answer no."),
      h("div", { class: "stack", style: { gap: "6px" } }, h("b", {}, "Useful once you are in"),
        h("div", { class: "hint" }, "Update the hub program (keeps Yado One's key):"), h("code", { class: "mono" }, "cd VMOS && git pull && sudo ./hub/install.sh"),
        h("div", { class: "hint" }, "Is the relay running?"), h("code", { class: "mono" }, "systemctl status vmos-hub-relay"),
        h("div", { class: "hint" }, "Does the machine need a restart? (After a kernel update.)"), h("code", { class: "mono" }, "[ -f /var/run/reboot-required ] && echo restart needed || echo fine")));
    return h("details", { class: "card flat", "data-hub-login": "1", style: { marginTop: "14px", padding: "12px 14px" } }, h("summary", { style: { cursor: "pointer", fontWeight: 600 } }, "Log in to the cloud machine (SSH)"), box);
  }
  function testView() {
    const t = d.selftest;
    if (!t) return h("p", { class: "hint" }, "No test has been run yet.");
    return h("div", { class: "stack", style: { gap: "6px" }, "data-hub-test": "1" }, h("b", {}, t.ok ? "The last test passed" : "The last test found a problem", h("span", { class: "hint", style: { fontWeight: 400, marginLeft: "8px" } }, ago(t.at))),
      ...t.steps.map((s) => h("div", { class: "row", style: { gap: "8px", alignItems: "flex-start" } }, h("span", { class: s.ok ? "ok" : "bad", style: { flex: "none" } }, icon(s.ok ? "check" : "alert", 16)), h("div", {}, s.name, s.detail ? h("div", { class: "hint" }, s.detail) : null))),
      t.hint ? note("warn", t.hint) : null);
  }
  async function runTest() {
    testing = true; paint();
    try { apply(await api("/api/fw/hub/check", {})); } catch (e) { toast(e.message, "error"); } finally { testing = false; paint(); }
  }
  async function setEnabled(on) {
    const r = await change(on ? "Switch the cloud hub on." : "Switch the cloud hub off.", (pw) => send("/api/fw/hub/enabled", pw, { enabled: on }));
    if (!r) return false;
    apply(r); return true;
  }
  async function newKey() {
    if (!(await confirmDialog({ title: "Make a new key for the hub?", message: "Use this if you think Yado One's SSH key for the hub leaked. The hub stops accepting Yado One until you run the install command again on it (it carries the new key), and the hub is switched off here until you switch it back on.", confirm: "Make a new key" }))) return;
    const r = await strict("Make a new SSH key for the cloud hub.", (pw) => send("/api/fw/hub/rotate-key", pw));
    if (r) { apply(r); toast("A new key is ready. Run the install command on the hub again.", "ok"); showCommand(); }
  }
  function showCommand() {
    modal({ title: "Run this on the hub", body: [h("p", { class: "hint" }, "Then switch the hub on again here and press “Test the hub now”."), codeBox(d.install_command)], actions: [{ label: "Done", kind: "primary", value: "ok" }] });
  }
  async function forget() {
    if (!(await confirmDialog({ title: "Remove the hub from Yado One?", message: "Yado One forgets the hub's address, its pinned identity and its own key for it. The hub itself is not changed: on it, run  sudo ./hub/install.sh --uninstall  to take the program off, and remove the UDP rule in Oracle Cloud.", confirm: "Remove", danger: true }))) return;
    const r = await strict("Remove the cloud hub from Yado One.", (pw) => send("/api/fw/hub/forget", pw));
    if (r) { apply(r); toast("Removed.", "ok"); }
  }

  function paint() {
    const f = el.contains(document.activeElement) ? document.activeElement : null;
    const keep = f && f.dataset ? f.dataset.hubHost : null, val = f && f.value;
    clear(el);
    if (!d || !d.available) { el.append(...head(), note("info", (d && d.reason) || "Not available here.")); return; }
    el.append(...head(), ...(d.trusted ? statusView() : setupView()));
    if (keep) { const i = el.querySelector("[data-hub-host]"); if (i) { i.value = val; i.focus(); } }
  }

  el.append(h("h3", {}, "Cloud hub"), h("p", { class: "hint" }, "Loading…"));
  load();
  return { el, reload: load, destroy() { dead = true; clearTimeout(timer); } };
}
