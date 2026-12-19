// VPN: remote access for people (WireGuard, one QR code per device) and tunnels to other sites. Both are ordinary zones to the access rules.
import { h, icon, toast, clear, modal, confirmDialog, copyText, fmtBytes } from "../dom.js";
import { api } from "../api.js";
import { change, send, field, input, sel, check, seg, note, toggle } from "./netkit.js";
import { mountHub } from "./nethub.js";

const ROLE_MODE = { none: "The role gives no remote access", own: "Reaches their own machine", zone: "Reaches every machine in the zone" };
const secText = (s) => (s < 60 ? `${s} seconds ago` : s < 3600 ? `${Math.round(s / 60)} min ago` : s < 86400 ? `${Math.round(s / 3600)} h ago` : `${Math.round(s / 86400)} days ago`);
const seen = (st) => (st && st.handshake != null ? secText(st.handshake) : "never");
const online = (st) => !!st && st.handshake != null && st.handshake < 180;                 // WireGuard re-keys about every two minutes while traffic flows

function saveFile(name, text) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  const a = h("a", { href: url, download: name }); document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 2000);
}

export function mount(app) {
  const body = h("div", { class: "stack", style: { gap: "20px" } });
  let data = null, timer = null, dead = false;
  const hub = mountHub();                                                               // the cloud hub card keeps its own state and refresh, so it is made once

  async function load() {
    try { data = await api("/api/fw/vpn"); } catch (e) { if (!dead) { clear(body); body.append(note("bad", e.message)); } return; }
    if (dead) return;
    app.d = null;                                                                       // zones, tunnels and the rules made from roles may have changed: the other tabs load again when opened
    paint();
    clearTimeout(timer);
    if (data.settings.enabled || data.sites.some((s) => s.enabled)) timer = setTimeout(softLoad, 10000);
  }
  async function softLoad() {
    if (dead) return;
    if (document.querySelector("dialog[open]") || document.hidden || (document.activeElement && body.contains(document.activeElement) && /INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName))) { timer = setTimeout(softLoad, 4000); return; }
    await load();
  }
  const card = (title, intro, ...kids) => h("div", { class: "card" }, h("h3", {}, title), intro ? h("p", { class: "hint", style: { margin: "6px 0 14px" } }, intro) : null, ...kids);
  const rulesLink = (id, text) => h("button", { class: "linkbtn", onclick: () => { app.filter = { src: id, dst: "" }; app.go("rules"); } }, text);

  /* ---------------------------------------------------------------------------------------------------------------- remote access */
  async function saveSettings(why, part) {
    if (await change(why, (pw) => send("/api/fw/vpn", pw, part))) { toast("Saved.", "ok"); await load(); return true; }
    return false;
  }
  function accessCard() {
    const s = data.settings;
    const on = check("Let people connect from outside", s.enabled, "Off: no tunnel exists and nobody can connect. Devices you made stay in the list and work again when you switch it back on.");
    const host = input({ "aria-label": "Name or address people connect to", placeholder: location.hostname || "vpn.example.com", autocomplete: "off", spellcheck: "false" }, s.endpoint);
    const port = input({ type: "number", "aria-label": "UDP port", min: 1024, max: 65535, inputmode: "numeric" }, s.port);
    const subnet = input({ "aria-label": "Tunnel network", placeholder: "10.99.0.0/24", autocomplete: "off", spellcheck: "false", disabled: data.devices.length > 0 }, s.subnet);
    const route = seg([["split", "Only my networks"], ["full", "Everything"]], s.route);
    const dns = input({ "aria-label": "DNS servers", placeholder: "for example the server's address in a zone", autocomplete: "off" }, s.dns.join(", "));
    const intra = check("Devices may talk to each other", s.intra === "allow", "Off: two people's phones cannot reach each other, only what the rules give them.");
    const ping = check("Devices may ping the server", s.ping);
    const portal = check("Devices may open the Yado One sign-in page", s.portal, `So people can sign in and open their machine over the VPN (port ${data.web_port}). Nothing else of the server is reachable unless you add a rule.`);
    const keyRow = h("div", { class: "row", style: { gap: "8px", flexWrap: "wrap" } }, h("span", { class: "hint" }, "Server public key"), h("code", { style: { wordBreak: "break-all" } }, data.server_pub),
      h("button", { class: "btn sm ghost", onclick: () => copyText(data.server_pub) }, icon("copy", 14), "Copy"), h("button", { class: "btn sm danger", onclick: () => newKey("access", "remote access", data.devices.length) }, icon("refresh", 14), "Make a new key"));
    return card("Remote access", "People connect from their own phone or laptop with the free WireGuard app. Each device gets its own key and address. What a person may reach is set by their role (Roles → Network → Remote access); you can also add rules for VPN users under Access rules.",
      h("div", { class: "stack", style: { gap: "12px" } }, on.el,
        h("div", { class: "grid g2", style: { gap: "12px", alignItems: "start" } }, field("Name or address people connect to", host, `How this server is seen from outside, for example vpn.example.com. Open UDP port ${s.port} on your router or firewall and forward it to this server (Yado One does not do that for you).`),
          field("UDP port", port, "Between 1024 and 65535.")),
        h("div", { class: "grid g2", style: { gap: "12px", alignItems: "start" } }, field("Tunnel network", subnet, data.devices.length ? "Fixed while devices exist: remove them first to change it." : "Private addresses for devices; the server is the first one. Must not overlap a zone."),
          field("DNS servers for devices", dns, "Optional, up to three, comma separated.")),
        field("What a device sends through the tunnel", route.el, "“Only my networks” sends just traffic for your zones and sites; the rest of the phone's traffic goes the normal way. “Everything” also sends the Internet through this server, which needs a role that gives Internet over the VPN. Applies to files made from now on."),
        h("div", { class: "stack", style: { gap: "10px" } }, intra.el, ping.el, portal.el)),
      h("div", { class: "row", style: { justifyContent: "space-between", marginTop: "14px", gap: "12px" } }, keyRow,
        h("button", { class: "btn primary", onclick: () => saveSettings("Change the VPN settings.", { enabled: on.i.checked, endpoint: host.value.trim(), port: port.value, subnet: subnet.value.trim() || s.subnet, dns: dns.value.split(/[,\s]+/).filter(Boolean), route: route.value, intra: intra.i.checked ? "allow" : "deny", ping: ping.i.checked, portal: portal.i.checked }) }, icon("key", 16), "Save")));
  }

  async function newKey(which, label, n) {
    const ok = await confirmDialog({ title: "Make a new server key?", message: which === "access"
      ? `Every device file made so far contains the old key and stops working. You will have to make a new file (“New key” on each device) for ${n} device${n === 1 ? "" : "s"}. Do this only if you think the key leaked.`
      : "The other site's settings contain the old key. Give them the new one (“Settings for the other site”) or the tunnel stays down.", confirm: "Make a new key", danger: true });
    if (!ok) return;
    if (await change(`Make a new key for ${label}.`, (pw) => send("/api/fw/vpn/key", pw, { which }))) { toast("A new key is in use.", "ok"); load(); }
  }

  /* ---------------------------------------------------------------------------------------------------------------- devices */
  function roleChip(d) {
    if (!d.person) return h("span", { class: "chip warn", title: "A device that belongs to nobody gets no access from roles. Add a rule if it should reach something." }, "belongs to nobody");
    if (!d.person_ok) return h("span", { class: "chip bad" }, "person cannot sign in");
    return h("span", { class: `chip ${d.role_vpn === "none" ? "warn" : "ok"}`, title: d.role_vpn === "none" ? "Open Roles, edit this role, and choose what remote access it gives." : "Made from the person's role" }, ROLE_MODE[d.role_vpn] || d.role_vpn);
  }
  async function toggleDevice(d, on) {
    if (await change(`${on ? "Switch on" : "Switch off"} the device “${d.name}”.`, (pw) => send(`/api/fw/vpn/devices/${d.id}`, pw, { enabled: on }, "PATCH"))) { toast(on ? "Switched on." : "Switched off. It cannot connect.", "ok"); load(); return true; }
    return false;
  }
  async function removeDevice(d) {
    if (!(await confirmDialog({ title: `Remove “${d.name}”?`, message: "The device can no longer connect. Its file and QR code become useless.", confirm: "Remove", danger: true }))) return;
    if (await change(`Remove the device “${d.name}”.`, (pw) => send(`/api/fw/vpn/devices/${d.id}/delete`, pw))) { toast("Removed.", "ok"); load(); }
  }
  async function reissue(d) {
    if (!(await confirmDialog({ title: `Make a new key for “${d.name}”?`, message: "Use this for a lost or replaced phone. The old file stops working the moment you approve; the new QR code is shown once.", confirm: "Make a new key" }))) return;
    const r = await change(`Make a new key for the device “${d.name}”.`, (pw) => send(`/api/fw/vpn/devices/${d.id}/reissue`, pw, { host: location.hostname }));
    if (r) { showPackage(r); load(); }
  }
  /** The private key is on this screen once: only in memory, never stored, and gone when the window closes. */
  function showPackage(r) {
    let cfg = r.config;
    const dev = r.device;
    const qr = r.qr ? h("img", { src: r.qr, alt: `QR code for the device ${dev.name}`, style: { width: "min(320px, 100%)", height: "auto", background: "#fff", borderRadius: "10px", padding: "6px", imageRendering: "pixelated" } }) : null;
    const m = modal({ title: `“${dev.name}” is ready`, wide: true, body: [
      note("warn", h("b", {}, "This is the only time the key is shown. "), "Yado One does not keep it. Whoever has this file or picture can connect as this device, so don't send it by e-mail or leave it on a shared screen."),
      h("div", { class: "grid g2", style: { gap: "18px", marginTop: "14px", alignItems: "start" } },
        h("div", { style: { textAlign: "center" } }, qr || h("p", { class: "hint" }, "The QR code library is not installed on the server, so use the file."), h("p", { class: "hint", style: { marginTop: "8px" } }, "Phone: open the WireGuard app, tap +, then “Scan from QR code”.")),
        h("div", { class: "stack", style: { gap: "10px" } }, h("div", {}, h("b", {}, "Laptop: "), "download the file and choose “Import tunnel(s) from file” in the WireGuard app."),
          h("div", { class: "row", style: { gap: "8px" } }, h("button", { class: "btn primary", onclick: () => saveFile(r.filename, cfg) }, icon("download", 16), "Download file"), h("button", { class: "btn", onclick: () => copyText(cfg) }, icon("copy", 16), "Copy text")),
          h("p", { class: "hint" }, `Address ${dev.ip} · ${dev.person ? `belongs to ${dev.person}` : "belongs to nobody"}.`), h("p", { class: "hint" }, "Nothing works until the server's UDP port is reachable from outside and the person's role (or a rule) gives them something to reach."))),
    ], actions: [{ label: "Done", kind: "primary", value: "ok" }] });
    m.done.then(() => { cfg = null; if (qr) qr.removeAttribute("src"); r.config = r.qr = null; });
  }
  function addDevice() {
    const s = data.settings;
    const name = input({ "aria-label": "Device name", placeholder: "for example Anna's phone", maxlength: 40, autocomplete: "off" });
    const person = sel([["", "Nobody in particular"], ...data.people.map((p) => [p.name, `${p.display || p.name}${p.display ? ` (${p.name})` : ""} · ${p.role}`])], "", { "aria-label": "Whose device" });
    const host = s.endpoint ? null : input({ "aria-label": "Name or address people connect to", placeholder: location.hostname, autocomplete: "off", spellcheck: "false" }, location.hostname);
    const m = modal({ title: "Add a device", body: [h("div", { class: "stack", style: { gap: "12px" } },
      field("Device name", name, "Just to tell devices apart in this list."), field("Whose device is it?", person, "What the person may reach is set by their role. A device that belongs to nobody can reach nothing until you add a rule."),
      host ? field("Name or address people connect to", host, "Not set under Remote access yet. It is saved there and written into the file.") : null,
      !s.enabled ? note("warn", "Remote access is switched off. The device is made now but cannot connect until you switch it on.") : null,
      data.devices.length >= data.limits.devices ? note("bad", `This server supports up to ${data.limits.devices} devices.`) : null)],
    actions: [{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Make the file", kind: "admin", icon: "key", close: false, onclick: async () => {
      if (!name.value.trim()) { toast("Give the device a name.", "error"); return false; }
      const r = await change(`Add the VPN device “${name.value.trim()}”.`, async (pw) => {
        if (host && host.value.trim() && !s.endpoint) await send("/api/fw/vpn", pw, { endpoint: host.value.trim() });
        return send("/api/fw/vpn/devices", pw, { name: name.value.trim(), person: person.value, host: location.hostname });
      });
      if (!r) return false;
      m.close("ok"); showPackage(r); load();
    } }] });
    setTimeout(() => name.focus(), 50);
  }
  function devicesCard() {
    const rows = data.devices.map((d) => {
      const st = d.status, up = online(st);
      return h("tr", {}, h("td", {}, h("b", {}, d.name), h("div", { class: "hint" }, d.person ? `${d.person}${d.role_label ? ` · ${d.role_label}` : ""}` : "nobody's device")),
        h("td", {}, h("code", {}, d.ip)), h("td", {}, h("span", { class: `chip ${up ? "ok" : ""}` }, up ? "connected" : "not connected"), h("div", { class: "hint" }, data.settings.enabled && d.enabled ? `last seen ${seen(st)}` : d.enabled ? "remote access is off" : "switched off"),
          st && st.endpoint ? h("div", { class: "hint mono" }, st.endpoint) : null, st && (st.rx || st.tx) ? h("div", { class: "hint" }, `↓ ${fmtBytes(st.tx)} · ↑ ${fmtBytes(st.rx)}`) : null),
        h("td", {}, roleChip(d)), h("td", {}, toggle(d.enabled, (v) => toggleDevice(d, v), `Device ${d.name} is allowed`)),
        h("td", { class: "end" }, h("button", { class: "btn sm", onclick: () => reissue(d) }, "New key"), " ", h("button", { class: "btn sm danger", onclick: () => removeDevice(d) }, "Remove")));
    });
    return card("Devices", "One per phone or laptop. A device is switched off automatically when its person can no longer sign in.",
      rows.length ? h("div", { style: { overflowX: "auto" } }, h("table", { class: "tbl" }, h("thead", {}, h("tr", {}, ["Device", "Address", "Status", "May reach", "Allowed", ""].map((t) => h("th", {}, t)))), h("tbody", {}, rows))) : h("p", { class: "hint" }, "No devices yet."),
      h("div", { class: "row", style: { marginTop: "14px", justifyContent: "space-between" } }, h("span", { class: "hint" }, `${data.devices.length} of ${data.limits.devices}`), h("button", { class: "btn primary", onclick: addDevice }, icon("plus", 16), "Add a device")));
  }

  /* ---------------------------------------------------------------------------------------------------------------- sites */
  function siteForm(st) {
    const make = !st;
    const name = input({ "aria-label": "Site name", placeholder: "for example Head office", maxlength: 40, autocomplete: "off" }, st && st.name);
    const nets = h("textarea", { class: "input", rows: 3, "aria-label": "Networks at the other site", placeholder: "192.168.50.0/24\n192.168.51.0/24", spellcheck: "false" }); nets.value = st ? st.nets.join("\n") : "";
    const pub = input({ "aria-label": "Their public key", placeholder: "44 characters ending in =", autocomplete: "off", spellcheck: "false" }, st && st.pub);
    const endpoint = input({ "aria-label": "Their address", placeholder: "hq.example.com:51820", autocomplete: "off", spellcheck: "false" }, st && st.endpoint);
    const keep = input({ type: "number", "aria-label": "Keep-alive", min: 0, max: 120 }, st ? st.keepalive : 25);
    const port = input({ type: "number", "aria-label": "UDP port", min: 1024, max: 65535 }, st ? st.port : "");
    const on = check("Tunnel switched on", st ? st.enabled : true);
    const noteIn = input({ "aria-label": "Note", maxlength: 200 }, st && st.note);
    const m = modal({ title: make ? "Add a site tunnel" : `Edit “${st.name}”`, wide: true, body: [h("div", { class: "stack", style: { gap: "12px" } },
      note("info", "A tunnel joins this server to another office's WireGuard (another Yado One, a router, a Linux box). Traffic between the two is then judged by your access rules like traffic between any two zones: nothing passes until you add a rule. The addresses at the two sites must be different (no NAT between them)."),
      field("Name", name), field("Networks at the other site", nets, "Private networks only, one per line, for example 192.168.50.0/24. They must not overlap your zones or each other."),
      field("Their public key", pub, make ? "The other site's WireGuard shows it (wg show, or the router's WireGuard page). On the next screen you get ours to give them." : "The key the other site gave you."),
      field("Their address (optional)", endpoint, "host:port the other site listens on. Leave empty if only they connect to you."),
      h("div", { class: "grid g2", style: { gap: "12px", alignItems: "start" } }, field("Keep-alive (seconds)", keep, "25 keeps the tunnel open through home routers. 0 turns it off."), field("Our UDP port", port, make ? "Chosen for you if empty." : "Each tunnel listens on its own port.")),
      field("Note", noteIn), on.el)],
    actions: [{ label: "Cancel", kind: "ghost", value: "no" }, { label: make ? "Add the tunnel" : "Save", kind: "admin", icon: "key", close: false, onclick: async () => {
      const b = { name: name.value.trim(), nets: nets.value, pub: pub.value.trim(), endpoint: endpoint.value.trim(), keepalive: keep.value, enabled: on.i.checked, note: noteIn.value.trim() };
      if (port.value) b.port = port.value;
      const r = await change(make ? `Add the tunnel “${b.name}”.` : `Change the tunnel “${st.name}”.`, (pw) => send(make ? "/api/fw/vpn/sites" : `/api/fw/vpn/sites/${st.id}`, pw, b, make ? "POST" : "PATCH"));
      if (!r) return false;
      m.close("ok"); await load();
      if (make && r.id) otherSide(r.id, b.name);
    } }] });
    setTimeout(() => name.focus(), 50);
  }
  async function otherSide(sid, label) {
    let r;
    try { r = await api(`/api/fw/vpn/sites/${sid}/snippet`, { host: location.hostname }); } catch (e) { toast(e.message, "error"); return; }
    const m = modal({ title: `Settings for the other site (${label})`, wide: true, body: [
      note("info", "Give this to whoever runs the other end. It holds no secret: our public key and what to route to us. They add it as a peer in their WireGuard (replace the placeholder with their own private key if they are making a new interface)."),
      h("p", { style: { marginTop: "12px" } }, h("b", {}, "Our public key: "), h("code", { style: { wordBreak: "break-all" } }, r.our_pub)),
      h("pre", { class: "mono", style: { whiteSpace: "pre-wrap", wordBreak: "break-all", padding: "12px", border: "1px solid var(--line)", borderRadius: "10px", marginTop: "10px", maxHeight: "260px", overflow: "auto" } }, r.text),
      h("p", { class: "hint", style: { marginTop: "10px" } }, "The tunnel opens traffic to nothing yet: add a rule under Access rules (zone ", h("b", {}, label), ").")],
    actions: [{ label: "Copy settings", kind: "", close: false, onclick: () => { copyText(r.text); return false; } }, { label: "Download", kind: "", close: false, onclick: () => { saveFile(`vmos-${sid}-peer.conf`, r.text); return false; } }, { label: "Done", kind: "primary", value: "ok" }] });
    return m;
  }
  async function toggleSite(st, on) {
    if (await change(`${on ? "Switch on" : "Switch off"} the tunnel “${st.name}”.`, (pw) => send(`/api/fw/vpn/sites/${st.id}`, pw, { enabled: on }, "PATCH"))) { toast(on ? "Switched on." : "Switched off.", "ok"); load(); return true; }
    return false;
  }
  async function removeSite(st) {
    if (!(await confirmDialog({ title: `Remove the tunnel “${st.name}”?`, message: "The tunnel and its key are deleted. If an access rule still uses it, you are told which one and nothing is removed.", confirm: "Remove", danger: true }))) return;
    if (await change(`Remove the tunnel “${st.name}”.`, (pw) => send(`/api/fw/vpn/sites/${st.id}/delete`, pw))) { toast("Removed.", "ok"); load(); }
  }
  function sitesCard() {
    const rows = data.sites.map((st) => {
      const up = online(st.status);
      return h("tr", {}, h("td", {}, h("b", {}, st.name), st.note ? h("div", { class: "hint" }, st.note) : null),
        h("td", {}, st.nets.map((n) => h("div", {}, h("code", {}, n)))),
        h("td", {}, st.enabled ? h("span", { class: `chip ${up ? "ok" : ""}` }, up ? "connected" : "not connected") : h("span", { class: "chip" }, "switched off"), st.enabled ? h("div", { class: "hint" }, `last seen ${seen(st.status)}`) : null, st.status && (st.status.rx || st.status.tx) ? h("div", { class: "hint" }, `↓ ${fmtBytes(st.status.tx)} · ↑ ${fmtBytes(st.status.rx)}`) : null),
        h("td", {}, h("div", { class: "hint" }, `UDP ${st.port}`), st.endpoint ? h("div", { class: "hint mono" }, st.endpoint) : h("div", { class: "hint" }, "they connect to us"),
          h("div", { style: { marginTop: "4px" } }, h("button", { class: "btn sm", onclick: () => otherSide(st.id, st.name) }, "Settings for the other site"), rulesLink(st.id, "its rules"))),
        h("td", {}, toggle(st.enabled, (v) => toggleSite(st, v), `Tunnel ${st.name} is on`)),
        h("td", { class: "end" }, h("button", { class: "btn sm", onclick: () => siteForm(st) }, "Edit"), " ",
          h("button", { class: "btn sm ghost", title: "Make a new key for this tunnel", onclick: () => newKey(st.id, `the tunnel “${st.name}”`, 0) }, icon("refresh", 14)), " ", h("button", { class: "btn sm danger", onclick: () => removeSite(st) }, "Remove")));
    });
    return card("Site tunnels", "Join this server to another office or network. Each tunnel is a zone of its own: choose who may talk to whom under Access rules.",
      rows.length ? h("div", { style: { overflowX: "auto" } }, h("table", { class: "tbl" }, h("thead", {}, h("tr", {}, ["Site", "Networks", "Status", "Connection", "On", ""].map((t) => h("th", {}, t)))), h("tbody", {}, rows))) : h("p", { class: "hint" }, "No tunnels yet."),
      h("div", { class: "row", style: { marginTop: "14px", justifyContent: "space-between" } }, h("span", { class: "hint" }, `${data.sites.length} of ${data.limits.sites}`), h("button", { class: "btn primary", disabled: data.sites.length >= data.limits.sites, onclick: () => siteForm(null) }, icon("plus", 16), "Add a site tunnel")));
  }

  /* ---------------------------------------------------------------------------------------------------------------- page */
  function paint() {
    const s = data.settings, errs = Object.entries(data.errors || {});
    const connected = data.devices.filter((d) => online(d.status)).length, tunnels = data.sites.filter((x) => online(x.status)).length;
    const stat = (t, v, sub, kind) => h("div", { class: "card", style: { flex: "1 1 190px", padding: "14px 16px" } }, h("div", { class: "hint" }, t), h("div", { style: { fontSize: "22px", fontWeight: 700, margin: "2px 0" }, class: kind || "" }, v), h("div", { class: "hint" }, sub));
    const status = h("div", { class: "row", style: { gap: "14px", alignItems: "stretch" } },
      stat("Remote access", s.enabled ? "On" : "Off", s.enabled ? `UDP port ${s.port} · network ${s.subnet}` : "nobody can connect"),
      stat("Devices", String(data.devices.length), data.live && s.enabled ? `${connected} connected now` : "none can connect now"),
      stat("Site tunnels", String(data.sites.length), data.live ? `${tunnels} connected now` : "not enforced"));
    const warn = [];
    if (!data.wg && (s.enabled || data.sites.some((x) => x.enabled))) warn.push(note("bad", h("b", {}, "WireGuard is not installed on this server. "), "Nothing can connect. Install it with ", h("code", {}, "sudo apt install wireguard-tools"), ", then press Save again (or reinstall Yado One with deploy/install.sh, which installs it)."));
    for (const [id, msg] of errs) warn.push(note("bad", h("b", {}, `${id === "access" ? "Remote access" : (data.sites.find((x) => x.id === id) || {}).name || id} could not start. `), msg));
    if (!data.live) warn.push(note("warn", h("b", {}, "Saved but not running. "), "Machine networking is switched off on this server (VMOS_NET=none), so no tunnel is created. Settings still work as a preview."));
    warn.push(note("info", h("b", {}, "Before you start. "), "The tunnel only works if its UDP port is open on this server's firewall (for example ", h("code", {}, "sudo ufw allow 51820/udp"), ") and forwarded from your router. Yado One opens nothing on the outside by itself. The tunnels start only after the vault is unlocked, and use WireGuard's encryption (no pre-shared keys)."));
    clear(body).append(...warn, status, accessCard(), devicesCard(), sitesCard(), hub.el);
  }

  body.append(h("p", { class: "hint" }, "Loading…"));
  load();
  return { el: body, destroy() { dead = true; clearTimeout(timer); hub.destroy(); } };
}
