// Share & network, "Outside computers": computers that are not inside Yado One but need to sign in to Active Directory, which lives in a Yado One zone.
import { h, icon, toast, clear, copyText } from "../dom.js";
import { api } from "../api.js";
import { change, send, note, sel, input, seg } from "./netkit.js";

const OS = [["windows", "Windows"], ["linux", "Linux"], ["mac", "Mac"]];
const code = (text, label) => h("div", { class: "dir-code" }, h("button", { class: "btn sm", type: "button", onclick: () => copyText(text), "aria-label": `Copy ${label || "this"}` }, icon("copy", 14), "Copy"), h("pre", {}, text));

export function mount(app) {
  const root = h("div", { class: "stack nw" });
  let dead = false, which = "windows";

  async function load() {
    let d;
    try { d = await api("/api/fw/outside"); } catch (e) { clear(root).append(note("bad", e.message)); return; }
    if (dead) return;
    if (!d.directory) {
      clear(root).append(h("div", { class: "card" }, h("h2", {}, "Computers outside Yado One and Active Directory"), h("p", { class: "muted", style: { margin: "6px 0 12px" } }, "Your directory is not set up yet. When it is, you can let computers on your network, and people on the VPN, sign in to it from here."),
        h("a", { class: "btn primary", href: "#/directory" }, icon("key", 16), "Open Directory Services")));
      return;
    }
    if (!d.setup) {
      clear(root).append(h("div", { class: "card" }, h("h2", {}, "Computers outside Yado One and Active Directory"), h("p", { class: "muted", style: { margin: "6px 0 12px" } },
        `Your directory (${d.domain}) lives in a zone of its own, so nothing outside Yado One can reach it yet. A short guided set-up lets in only the computers you choose, then tells you exactly what to type on each.`),
        h("button", { class: "btn primary", onclick: () => { app.pending = { scenario: "ad-outside" }; app.go("start"); } }, "Start the guided set-up", icon("right", 16))));
      return;
    }
    const s = d.setup, ins = d.instructions;
    let hs = {};                                                                           // what the check-in program says about each listed computer, by address
    try { for (const c of (await api("/api/health")).computers) hs[c.ip] = c; } catch (e) { hs = {}; }
    const HS = { secluded: ["bad", "Cut off"], warning: ["warn", "Needs attention"], waiting: ["", "Waiting to enrol"], healthy: ["ok", "Healthy"] };
    const add = { n: input({ placeholder: "Name, for example Front desk", maxlength: 30, "aria-label": "Computer name" }), ip: input({ placeholder: "192.168.1.50", maxlength: 15, class: "input mono", "aria-label": "Its address" }), os: sel(OS, "windows", { "aria-label": "Kind of computer" }) };
    const who = [s.lan ? (s.mode === "listed" ? "Only the computers listed below" : "Any computer on the local network") : null, s.vpn ? "People on the VPN" : null].filter(Boolean);
    const table = d.computers.length ? h("table", { class: "dir-table" }, h("thead", {}, h("tr", {}, ["Computer", "Address", "Kind", "Health", ""].map((t) => h("th", {}, t)))),
      h("tbody", {}, d.computers.map((c) => h("tr", {}, h("td", {}, c.name), h("td", { class: "mono" }, c.ip), h("td", {}, (OS.find((o) => o[0] === c.os) || [])[1] || c.os),
        h("td", {}, hs[c.ip] ? h("span", { class: `chip ${HS[hs[c.ip].status][0]}` }, HS[hs[c.ip].status][1]) : s.health ? h("button", { class: "btn sm", onclick: () => app.go("seclusion") }, "Enrol…") : h("span", { class: "hint" }, "Not watched")),
        h("td", { class: "end" }, h("button", { class: "btn sm", onclick: () => { which = c.os; paintHelp(); help.scrollIntoView({ behavior: "smooth" }); } }, "What to type"), " ",
          h("button", { class: "btn sm danger", onclick: async () => { if (await change(`Take ${c.name} off the list of computers that may reach the directory.`, (pw) => send("/api/fw/outside", pw, { op: "remove", ip: c.ip }))) { toast("Removed.", "ok"); app.stale(); load(); } } }, "Remove"))))))
      : h("p", { class: "hint" }, s.mode === "any" ? "Any computer on your local network may reach the directory, so there is no list." : "No computers are listed.");
    const help = h("div", { class: "card" });
    function paintHelp() {
      clear(help).append(h("h3", {}, "What to type on each computer"), h("p", { class: "hint", style: { margin: "4px 0 12px" } }, "Do these in order on the computer. Each box has a Copy button."),
        h("div", { class: "grid g3 dir-facts" }, ins.facts.map(([k, v]) => h("div", {}, h("small", {}, k), h("b", {}, v)))),
        ins.host_ip ? null : note("warn", "Yado One could not read its own address on your local network. Replace “<Yado One server address>” below with the address this server has on your local network."),
        seg([...OS, ["router", "On my router (all computers at once)"]], which, (v) => { which = v; paintHelp(); }).el,
        which === "router" ? h("ol", { class: "dir-steps" }, ins.router.map((t) => h("li", {}, h("p", {}, t)))) : h("ol", { class: "dir-steps" }, ins[which].map((st) => h("li", {}, h("b", {}, st.title), h("p", {}, st.text), code(st.code, st.title)))),
        h("h4", { style: { marginTop: "18px" } }, "Good to know"), h("ul", { class: "hint nw-lines" }, ins.limits.map((l) => h("li", {}, l))));
    }
    clear(root).append(
      h("div", { class: "card" }, h("div", { class: "row", style: { flexWrap: "nowrap", alignItems: "flex-start" } }, icon("key", 22, "faint"), h("div", { style: { flex: 1 } }, h("h2", {}, `Who can reach ${d.domain}`),
        h("p", { class: "muted", style: { margin: "4px 0 0" } }, `${who.join(" and ")} can sign in to the directory (${d.dc_ip}). Nothing else outside Yado One can.`)), h("span", { class: `chip ${s.enabled ? "ok" : "warn"}` }, s.enabled ? "In force" : "Switched off")),
        h("div", { class: "row", style: { marginTop: "12px" } }, h("button", { class: "btn", onclick: () => { app.pending = { scenario: "ad-outside", setup: s.id }; app.go("start"); } }, icon("sliders", 16), "Change who may reach it"))),
      h("div", { class: "card" }, h("h3", {}, "Computers that may reach the directory"), table, s.lan && s.mode === "listed" ? h("div", { class: "nw-addcomp" }, h("h4", {}, "Add a computer"),
        h("div", { class: "nw-comp" }, add.n, add.ip, add.os, h("button", { class: "btn admin", onclick: async () => {
          if (await change(`Let ${add.n.value.trim() || "this computer"} reach the directory.`, (pw) => send("/api/fw/outside", pw, { op: "add", name: add.n.value.trim(), ip: add.ip.value.trim(), os: add.os.value }))) { toast("Added. Now give it the steps below.", "ok"); app.stale(); which = add.os.value; load(); } } }, icon("key", 16), "Add"))) : null),
      help);
    if (ins) paintHelp(); else clear(help).append(note("warn", "The directory's address is not known yet. Open the Directory page and wait until it says it is running."));
  }
  load();
  return { el: root, destroy() { dead = true; } };
}
