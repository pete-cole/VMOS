import { h, icon, toast, clear, fmtBytes } from "../dom.js";
import { api } from "../api.js";
import { S, refreshCore } from "../store.js";
import { go } from "../nav.js";
import { withAdmin, helperDialog } from "../actions.js";

export function mount() {
  const outbox = h("div"), outSel = h("select", { class: "input", "aria-label": "File to send" }), dst = h("select", { class: "input", "aria-label": "Destination machine" });
  let files = [];
  async function loadOut() {
    files = S.active ? (await api("/api/outbox").catch(() => ({ files: [] }))).files : [];
    clear(outSel).append(...(files.length ? files.map((f) => h("option", { value: f.name }, `${f.name} (${fmtBytes(f.size)})`)) : [h("option", { value: "" }, "No files waiting")]));
    clear(dst).append(...S.shared.filter((v) => v.id !== S.active).map((v) => h("option", { value: v.id }, v.name)));
    send.disabled = !files.length || !dst.children.length;
  }
  const send = h("button", { class: "btn admin", onclick: async () => {
    try { await withAdmin("Approve sending this file between machines.", async (pw) => { const r = await api("/api/transfer", { src_vm: S.active, dst_vm: dst.value, name: outSel.value, admin_password: pw }); toast(`Sent. It arrives at ${r.path} inside the destination.`, "ok", 6000); await refreshCore(); loadOut(); }); } catch { /* shown */ }
  } }, icon("key", 16), "Approve and send");
  const ip = h("input", { class: "input", placeholder: "192.168.1.20", inputmode: "decimal", "aria-label": "Address" }), port = h("input", { class: "input", type: "number", value: 445, min: 1, max: 65535, "aria-label": "Port" });
  let proto = "tcp"; const ttlOut = h("b", {}, "10 seconds"), ttl = h("input", { class: "range", type: "range", min: 5, max: 60, step: 5, value: 10, "aria-label": "Duration", oninput: () => (ttlOut.textContent = `${ttl.value} seconds`) });
  const seg = h("div", { class: "seg" }, ["tcp", "udp"].map((p) => h("button", { "aria-pressed": String(p === proto), onclick: () => { proto = p; [...seg.children].forEach((b, i) => b.setAttribute("aria-pressed", String(["tcp", "udp"][i] === p))); } }, p.toUpperCase())));
  const win = h("button", { class: "btn admin", onclick: async () => {
    try { await withAdmin("Open a short network window for the running machine.", async (pw) => { const r = await api("/api/gateway/window", { dst_ip: ip.value.trim(), port: +port.value, proto, ttl: +ttl.value, admin_password: pw }); toast(`Open to ${r.dst}:${r.port} for ${r.expires_in_s} seconds, then it closes by itself.`, "ok", 6500); }); } catch { /* shown */ }
  } }, icon("key", 16), "Open the window");
  const el = h("div", {}, h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Share & network"), h("p", {}, "Machines are walled off from each other and from your network. When you do want something to cross, you approve it here, with your admin password."))),
    h("div", { class: "grid g2" },
      h("div", { class: "card" }, h("h3", {}, "Send a file between machines"), h("p", { class: "lead" }, "From the machine that is awake, to a machine that is sealed. It lands in the destination's inbox."),
        h("div", { class: "field" }, h("label", {}, "File from the awake machine"), outSel), h("div", { class: "field" }, h("label", {}, "Send to"), dst),
        h("div", { class: "row" }, send), h("p", { class: "hint", style: { marginTop: "12px" } }, "To put a file here, drop it in the helper's outbox folder inside the machine (Linux: ", h("code", {}, "/var/spool/vmos/outbox"), "). ", h("button", { class: "btn sm ghost", onclick: helperDialog }, "Install the helper"), " To send from a machine that is switched off, use ", h("a", { href: "#/files" }, "Find files"), ".")),
      h("div", { class: "card" }, h("h3", {}, "Open a network window"), h("p", { class: "lead" }, "Machines can reach the internet but not your home or office network. A window lets the running machine reach exactly one address for a few seconds, then it closes by itself."),
        h("div", { class: "grid g2", style: { gap: "12px" } }, h("div", { class: "field" }, h("label", {}, "Address"), ip), h("div", { class: "field" }, h("label", {}, "Port"), port)),
        h("div", { class: "field" }, h("label", {}, "Protocol"), seg), h("div", { class: "field" }, h("label", {}, "Stays open for ", ttlOut), ttl), h("div", { class: "row" }, win))),
    h("div", { class: "card", style: { marginTop: "18px" } }, h("h3", {}, "How machines are kept apart"), h("div", { class: "grid g3", style: { marginTop: "12px" } },
      [["cpu", "One awake at a time", "Only one machine is ever decrypted in memory. The rest are sealed files."], ["wifi", "Walled-off network", "Machines can't reach VMOS itself, other machines, or your local network."], ["key", "You approve crossings", "Anything that crosses needs your admin password and is written to the activity log."]].map(([i, t, d]) => h("div", { class: "tile" }, icon(i, 22, "faint"), h("div", {}, h("b", {}, t), h("div", { class: "hint" }, d)))))));
  loadOut();
  return { el, update: loadOut };
}
