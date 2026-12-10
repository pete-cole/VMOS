// Publish: let someone from outside reach a service on a machine (port forward), and decide how zones share the server's Internet address.
import { h, icon, toast, confirmDialog, modal } from "../dom.js";
import { change, send, field, input, check, seg, sel, addressItems, toggle, addrLabel, svcLabel, zoneLabel, svcText, FIXED, note } from "./netkit.js";

const WHERE = { wan: "the Internet", lan: "the local network", any: "the Internet or the local network" };

export function mount(app) {
  const { cx } = app, pol = cx.pol;
  const fwd = pol.nat.filter((n) => n.kind === "dnat"), share = pol.nat.filter((n) => n.kind !== "dnat");
  const flip = (n) => toggle(n.enabled, async (want) => { const ok = await change(`Turn “${n.name}” ${want ? "on" : "off"}.`, (pw) => send(`/api/fw/nat/${n.id}`, pw, { enabled: want }, "PATCH")); if (ok) app.reload(); return !!ok; }, `${n.name} on or off`);
  const buttons = (n, edit) => h("div", { class: "row", style: { gap: "4px", flexWrap: "nowrap" } }, h("button", { class: "btn sm", onclick: () => edit(n) }, "Edit"), h("button", { class: "icon-btn sm", "aria-label": `Remove ${n.name}`, onclick: () => del(app, n) }, icon("trash", 16)));
  const fwdRow = (n) => h("div", { class: `rrow ${n.enabled ? "" : "off"}` }, flip(n), h("div", { style: { minWidth: 0 } }, h("div", { class: "rn" }, n.name),
    h("div", { class: "hint" }, `From ${WHERE[n.in_zone]}, ${svcLabel(pol, n.service)} (${svcText(pol.services.find((s) => s.id === n.service) || { type: "single", entries: [] }, pol)}) goes to ${addrLabel(cx, n.to)}${n.to_port ? `, port ${n.to_port}` : ""}${n.src && n.src !== "any" ? `, but only from ${addrLabel(cx, n.src)}` : ""}.`),
    n.auto_rule === false ? h("div", { class: "hint faint" }, "You manage the access rule for it yourself.") : null), buttons(n, (x) => publishEditor(app, x)));
  const shareRow = (n) => h("div", { class: `rrow ${n.enabled ? "" : "off"}` }, flip(n), h("div", { style: { minWidth: 0 } }, h("div", { class: "rn" }, n.name),
    h("div", { class: "hint" }, n.kind === "masquerade" ? `Traffic from ${zoneLabel(pol, n.src_zone)} goes out using the server's own address.` : `Traffic from ${zoneLabel(pol, n.src_zone)} goes out as ${n.to_ip}.`),
    n.origin === "system" ? h("div", { class: "chips", style: { marginTop: "6px" } }, h("span", { class: "chip" }, "built in")) : null), buttons(n, (x) => shareEditor(app, x)));
  const el = h("div", { class: "stack", style: { gap: "22px" } },
    h("div", {}, h("div", { class: "row", style: { marginBottom: "10px" } }, h("div", { style: { flex: 1, minWidth: "240px" } }, h("h3", {}, "Published services"), h("p", { class: "hint", style: { marginTop: "4px" } }, "Let people outside reach one service on one machine, such as a web site or remote desktop. The access rule for it is made for you.")),
        h("button", { class: "btn primary", onclick: () => publishEditor(app, null) }, icon("plus", 16), "Publish a service")),
      fwd.length ? h("div", { class: "rlist" }, fwd.map(fwdRow)) : h("p", { class: "hint" }, "Nothing is published. Machines can't be reached from outside their zone unless a rule allows it.")),
    h("div", {}, h("div", { class: "row", style: { marginBottom: "10px" } }, h("div", { style: { flex: 1, minWidth: "240px" } }, h("h3", {}, "Sharing the server's address"), h("p", { class: "hint", style: { marginTop: "4px" } }, "Zones use private addresses, so on the way out they borrow the server's. A zone with Internet access has this set up automatically.")),
        h("button", { class: "btn", onclick: () => shareEditor(app, null) }, icon("plus", 16), "Add")),
      share.length ? h("div", { class: "rlist" }, share.map(shareRow)) : h("p", { class: "hint" }, "None.")));
  return { el };
}
async function del(app, n) {
  if (!(await confirmDialog({ title: `Remove “${n.name}”?`, message: n.kind === "dnat" ? "The service is no longer reachable from outside, and its access rule goes with it." : "Machines in that zone can no longer reach outside networks this way. You can go back from History.", confirm: "Remove", danger: true }))) return;
  if (await change(`Remove “${n.name}”.`, (pw) => send(`/api/fw/nat/${n.id}/delete`, pw))) { toast("Removed.", "ok"); app.reload(); }
}

function publishEditor(app, n) {
  const { cx } = app, pol = cx.pol, make = !n;
  const name = input({ "aria-label": "Name", maxlength: 80, placeholder: "for example Web site" }, n && n.name);
  const single = (s) => s.type === "single" && s.entries.length && s.entries.every((e) => ["tcp", "udp"].includes(e.proto));
  const to = sel([{ group: "Machines", items: Object.values(cx.machines).map((m) => [`machine:${m.vid}`, `${m.name} (${m.ip})`]) }, { group: "Saved addresses", items: pol.addresses.filter((a) => a.type === "host").map((a) => [a.id, a.name]) }], n ? n.to : null, { "aria-label": "Machine" });
  const svc = sel(pol.services.filter(single).map((s) => [s.id, `${s.name} (${svcText(s, pol)})`]), n ? n.service : "https", { "aria-label": "Service" });
  const port = input({ type: "number", min: 1, max: 65535, "aria-label": "Port on the machine", placeholder: "same as above" }, n && n.to_port ? n.to_port : "");
  const where = seg([["wan", "The Internet"], ["lan", "The local network"], ["any", "Both"]], n ? n.in_zone : "wan");
  const from = sel(addressItems(cx), n ? n.src : "any", { "aria-label": "Only from" }), auto = check("Also make the access rule for it", n ? n.auto_rule !== false : true, "Turn this off only if you want to write the rule yourself.");
  const dlg = modal({ title: make ? "Publish a service" : `Edit ${n.name}`, kind: "admin", wide: true, body: [field("Name", name), field("Machine to reach", to), field("Service people ask for", svc, "The port they connect to on the server's address."),
    field("Port on the machine", port, "Leave empty when the machine listens on the same port. Only works with a service that has one port."), field("Reachable from", where.el), field("Only from this address", from), h("div", { class: "stack", style: { marginBottom: "6px" } }, auto.el),
    note("info", "People connect to the server's own address and port. Make sure your router passes that port on to this server if they come from the Internet.")],
    actions: [{ label: "Cancel", kind: "ghost" }, { label: make ? "Publish" : "Save", kind: "admin", icon: "key", close: false, onclick: async () => {
      if (!to.value) { toast("There is no machine to publish yet.", "error"); return; }
      const body = { kind: "dnat", name: name.value.trim(), in_zone: where.value, service: svc.value, to: to.value, to_port: port.value ? +port.value : null, src: from.value, auto_rule: auto.i.checked };
      if (await change(make ? "Publish a service." : `Change “${n.name}”.`, (pw) => make ? send("/api/fw/nat", pw, { ...body, enabled: true }) : send(`/api/fw/nat/${n.id}`, pw, body, "PATCH"))) { dlg.close("ok"); toast("Saved.", "ok"); app.reload(); } } }] });
  setTimeout(() => name.focus(), 30);
}

function shareEditor(app, n) {
  const { cx } = app, pol = cx.pol, make = !n;
  const name = input({ "aria-label": "Name", maxlength: 80, placeholder: "for example Finance shares the server's address" }, n && n.name);
  const kind = seg([["masquerade", "Share the server's address"], ["snat", "Appear as a fixed address"]], n ? n.kind : "masquerade", () => paint());
  const zone = sel(pol.zones.map((z) => [z.id, z.name]), n ? n.src_zone : null, { "aria-label": "Zone" }), from = sel(addressItems(cx), n ? n.src : "any", { "aria-label": "Only from" }), ip = input({ "aria-label": "Address", placeholder: "an address that belongs to this server", inputmode: "decimal" }, n && n.to_ip);
  const ipF = field("Appear as", ip, "One of the server's own addresses."); const paint = () => (ipF.style.display = kind.value === "snat" ? "" : "none");
  const dlg = modal({ title: make ? "Share an address" : `Edit ${n.name}`, kind: "admin", body: [field("Name", name), field("How", kind.el), field("Machines in", zone), field("Only from this address", from), ipF],
    actions: [{ label: "Cancel", kind: "ghost" }, { label: make ? "Add" : "Save", kind: "admin", icon: "key", close: false, onclick: async () => {
      const body = { kind: kind.value, name: name.value.trim(), src_zone: zone.value, src: from.value, ...(kind.value === "snat" ? { to_ip: ip.value.trim() } : {}) };
      if (await change(make ? "Add address sharing." : `Change “${n.name}”.`, (pw) => make ? send("/api/fw/nat", pw, { ...body, enabled: true }) : send(`/api/fw/nat/${n.id}`, pw, body, "PATCH"))) { dlg.close("ok"); toast("Saved.", "ok"); app.reload(); } } }] });
  paint();
}
