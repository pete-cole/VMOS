// Share & network, "My set-ups": everything the Start here wizard made, with a friendly way to change, test, switch off or remove it,
// and the ways to change a firewall or VPN that already exists.
import { h, icon, toast, clear, confirmDialog } from "../dom.js";
import { api } from "../api.js";
import { change, send, note } from "./netkit.js";

export function mount(app) {
  const root = h("div", { class: "stack nw" });
  let dead = false;

  const open = (id, setup) => { app.pending = { scenario: id, setup }; app.go("start"); };

  async function load() {
    let d;
    try { d = await api("/api/fw/wizard"); } catch (e) { clear(root).append(note("bad", e.message)); return; }
    if (dead) return;
    const adjust = d.catalog.scenarios.filter((s) => s.group === "adjust"), v = d.context.vpn;
    const adj = (s) => h("button", { class: "nw-card", type: "button", onclick: () => (s.tab ? app.go(s.tab) : open(s.id)) }, h("span", { class: "nw-ic" }, icon(s.icon || "sliders", 22)),
      h("span", { class: "nw-tx" }, h("b", {}, s.title), h("small", {}, s.blurb)), h("span", { class: "nw-go" }, icon("right", 18)));
    const card = (s) => {
      const out = h("div", { class: "nw-res" });
      return h("div", { class: `card nw-set ${s.enabled ? "" : "off"}` }, h("div", { class: "row", style: { flexWrap: "nowrap", alignItems: "flex-start" } }, h("span", { class: "nw-ic" }, icon(s.icon || "sliders", 22)),
        h("div", { style: { flex: 1, minWidth: 0 } }, h("div", { class: "hint" }, s.title), h("h3", {}, s.name), h("div", { class: "hint" }, s.at ? `Made ${new Date(s.at * 1000).toLocaleDateString()}` : "")), h("span", { class: `chip ${s.enabled ? "ok" : "warn"}` }, s.enabled ? "In force" : "Switched off")),
        s.lines.length ? h("ul", { class: "nw-lines" }, s.lines.map((l) => h("li", {}, l)), s.more ? h("li", { class: "hint" }, `…and ${s.more} more`) : null) : null,
        s.zones.length ? h("p", { class: "hint" }, "Its zone: ", s.zones.map((z) => `${z.name} (${z.machines} machine${z.machines === 1 ? "" : "s"})`).join(", ")) : null,
        h("div", { class: "row", style: { marginTop: "10px" } },
          h("button", { class: "btn primary", onclick: () => open(s.scenario, s.id) }, icon("sliders", 16), "Change"),
          h("button", { class: "btn", onclick: async () => {
            clear(out).append(h("span", { class: "spin sm" }));
            try { const r = await api(`/api/fw/setups/${s.id}/test`, {}); clear(out).append(h("ul", { class: "nw-checks-l" }, r.checks.length ? r.checks.map((c) => h("li", { class: c.ok ? "ok" : "bad" }, icon(c.ok ? "check" : "alert", 15), c.text, h("small", {}, c.ok ? ` — ${c.expect === "allow" ? "allowed" : "blocked"}` : ` — not as expected (${c.rule})`))) : h("li", { class: "hint" }, "This set-up has nothing to check."))); } catch (e) { clear(out).append(note("bad", e.message)); }
          } }, icon("check", 16), "Test it again"),
          h("button", { class: "btn", onclick: async () => { if (await change(`${s.enabled ? "Switch off" : "Switch on"} the set-up “${s.name}”.`, (pw) => send(`/api/fw/setups/${s.id}/toggle`, pw, { enabled: !s.enabled }))) { toast(s.enabled ? "Switched off. Its rules stay, but do nothing." : "Switched on.", "ok"); app.stale(); load(); } } }, s.enabled ? "Switch off" : "Switch on"),
          h("button", { class: "btn danger", onclick: async () => {
            if (!(await confirmDialog({ title: `Remove “${s.name}”?`, message: "Its rules, port forwards and addresses are removed. Zones it made, machines, VPN devices and the VPN's settings stay as they are. You can go back from History.", confirm: "Remove", danger: true }))) return;
            if (await change(`Remove the set-up “${s.name}”.`, (pw) => send(`/api/fw/setups/${s.id}/delete`, pw))) { toast("Removed.", "ok"); app.stale(); load(); } } }, icon("trash", 16), "Remove")), out);
    };
    clear(root).append(
      h("div", { class: "card" }, h("h2", {}, "Change my firewall or VPN"), h("p", { class: "hint", style: { margin: "4px 0 12px" } },
        v.enabled ? `Remote access (VPN) is on: devices connect to ${v.endpoint || "(no address yet)"} on port ${v.port}. ${v.devices} device${v.devices === 1 ? "" : "s"}, ${v.sites} site tunnel${v.sites === 1 ? "" : "s"}.` : "Remote access (VPN) is off. “Let people connect from outside” on Start here turns it on."),
        h("div", { class: "nw-grid" }, adjust.map(adj))),
      h("div", {}, h("h3", { class: "nw-gh" }, "My set-ups", h("small", {}, "Everything made with Start here. Change one and the wizard opens with your answers filled in.")),
        d.setups.length ? h("div", { class: "stack" }, d.setups.map(card)) : h("div", { class: "card" }, h("p", { class: "muted" }, "Nothing yet. Rules you made by hand are on the Access rules tab."), h("button", { class: "btn primary", onclick: () => app.go("start") }, "Start here", icon("right", 16)))));
  }
  load();
  return { el: root, destroy() { dead = true; } };
}
