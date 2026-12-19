// Threat blocking: lists of known-bad addresses, whole countries, flood protection with a quarantine, addresses that are never blocked, and an address checker.
import { h, icon, toast, clear, ago } from "../dom.js";
import { api } from "../api.js";
import { change, send, field, input, sel, check, note, seg, addrLabel } from "./netkit.js";

const countText = (n) => (n >= 1e6 ? `${(n / 1e6).toFixed(1)} million` : n >= 1e3 ? `${Math.round(n / 1e3).toLocaleString()} thousand` : String(n));
const secText = (s) => (s >= 120 ? `${Math.round(s / 60)} minutes` : `${s} seconds`);
const FLOOD_FIELDS = [
  ["machine_new", "New connections a machine may start", "per second", "A machine that starts more than this is put in quarantine. Browsing, updates and downloads stay far below it; a port scan or a flood does not."],
  ["machine_conns", "Connections a machine may hold open", "at once", "New connections beyond this are refused until old ones close."],
  ["source_new", "New connections one outside address may start", "per second", "Towards your published services. An address over the limit is put in quarantine."],
  ["icmp", "Pings (echo requests) from one address", "per second", "Machines pinging out, and outsiders pinging your published machines. The excess is dropped."],
  ["ban_min", "Quarantine time", "minutes", "How long an address stays cut off. 0 only drops the excess and quarantines nobody."],
];

export function mount(app) {
  const { cx } = app, body = h("div", { class: "stack", style: { gap: "20px" } });
  let data = null, hits = {}, timer = null, dead = false;

  async function load() {
    try { data = await api("/api/fw/threat"); hits = data.live ? ((await api("/api/fw/stats").catch(() => ({ hits: {} }))).hits || {}) : {}; } catch (e) { if (!dead) { clear(body); body.append(note("bad", e.message)); } return; }
    if (dead) return;
    paint();
    clearTimeout(timer);
    if (data.job.running || data.bans.length) timer = setTimeout(softLoad, data.job.running ? 2000 : 10000);
  }
  async function softLoad() { if (dead) return; if (document.querySelector("dialog[open]") || document.hidden) { timer = setTimeout(softLoad, 4000); return; } if (document.activeElement && body.contains(document.activeElement) && /INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) { timer = setTimeout(softLoad, 4000); return; } await load(); }

  const saved = () => JSON.parse(JSON.stringify(data.settings));
  async function save(why, part) {
    const s = saved(), merged = { ...s, ...part };
    if (await change(why, (pw) => send("/api/fw/threat", pw, merged))) { toast("Saved.", "ok"); await load(); return true; }
    return false;
  }
  async function update(which) {
    if (await change("Download the threat lists again.", (pw) => send("/api/fw/threat/update", pw, { which }))) { toast("Downloading…", "ok", 2500); setTimeout(load, 700); }
  }
  const card = (title, intro, ...kids) => h("div", { class: "card" }, h("h3", {}, title), intro ? h("p", { class: "hint", style: { margin: "6px 0 14px" } }, intro) : null, ...kids);
  const saveRow = (label, fn) => h("div", { class: "row", style: { marginTop: "14px", justifyContent: "flex-end" } }, h("button", { class: "btn primary", onclick: fn }, icon("key", 16), label));

  function paint() {
    const s = data.settings, last = data.last || {}, j = data.job;
    const dl = j.running ? h("span", { class: "chip warn" }, `Downloading ${j.done + 1} of ${j.total}…`) : null;
    const waiting = (last.waiting || []).length;

    /* ---- status */
    const stat = (title, value, sub, kind) => h("div", { class: "card", style: { flex: "1 1 190px", padding: "14px 16px" } }, h("div", { class: "hint" }, title), h("div", { style: { fontSize: "22px", fontWeight: 700, margin: "2px 0" }, class: kind || "" }, value), h("div", { class: "hint" }, sub));
    const nBad = (hits["known-bad-out"] || 0) + (hits["known-bad-in"] || 0), nGeo = (hits["country-out"] || 0) + (hits["country-in"] || 0);
    const nFlood = ["flood-machine-new", "flood-machine-conns", "flood-machine-icmp", "flood-source-new", "flood-source-icmp", "flood-quarantine"].reduce((a, k) => a + (hits[k] || 0), 0);
    const status = h("div", { class: "row", style: { gap: "14px", alignItems: "stretch" } },
      stat("Known attackers", s.known.lists.length ? (!data.live ? "Saved" : last.known ? countText(last.known) : "waiting") : "Off", s.known.lists.length ? (!data.live ? "not enforced: machine networking is off" : last.known ? `address blocks active · ${nBad.toLocaleString()} packets stopped` : "for the lists to download") : "no list switched on"),
      stat("Countries", s.geo.codes.length ? (s.geo.mode === "only" ? `Only ${s.geo.codes.length}` : `${s.geo.codes.length} blocked`) : "Off", s.geo.codes.length ? (!data.live ? "not enforced: machine networking is off" : waiting ? `${waiting} list${waiting === 1 ? "" : "s"} still to download` : `${countText(last.geo || 0)} address blocks · ${nGeo.toLocaleString()} packets stopped`) : "no country chosen"),
      stat("Flood protection", s.flood.level === "off" ? "Off" : s.flood.level[0].toUpperCase() + s.flood.level.slice(1), s.flood.level === "off" ? "machines and services unprotected" : `${data.live ? nFlood.toLocaleString() + " packets stopped" : "saved"}`),
      stat("In quarantine now", String(data.bans.length), data.bans.length ? "see Flood protection below" : "nobody", data.bans.length ? "warn" : ""));

    /* ---- known attackers */
    const chosen = new Set(s.known.lists);
    const groupName = { attackers: "Attackers and scanners", botnet: "Botnets", anonymizers: "Anonymous networks" };
    const listBoxes = ["attackers", "botnet", "anonymizers"].map((g) => h("div", { class: "field" }, h("label", {}, groupName[g]), h("div", { class: "pick", style: { maxHeight: "none" } },
      data.lists.filter((l) => l.group === g).map((l) => {
        const i = h("input", { type: "checkbox", value: l.id }); i.checked = chosen.has(l.id); i.onchange = () => { i.checked ? chosen.add(l.id) : chosen.delete(l.id); };
        const st = l.ready ? `${countText(l.entries)} addresses · updated ${ago(l.at)}` : "not downloaded yet";
        return h("label", { class: "check" }, i, h("span", {}, l.label, h("span", { class: "hint", style: { display: "block" } }, l.about), h("span", { class: "hint", style: { display: "block" } }, `${st} · ${l.licence}`),
          data.errors[l.id] ? h("span", { class: "hint", style: { display: "block", color: "var(--bad)" } }, `Could not download: ${data.errors[l.id]} The old copy stays in use.`) : null));
      }))));
    const kOut = check("Stop machines reaching them", s.known.out, "Blocks connections from your machines to these addresses (this is what stops an infected machine reporting to its controller).");
    const kIn = check("Stop them reaching your published services", s.known.in, "Blocks these addresses from connecting to services you publish.");
    const known = card("Known attackers", "Public lists of addresses that scan, attack or run botnets, refreshed automatically every few hours. Addresses of your own network, this server and your name servers are never blocked, whatever a list says.",
      ...listBoxes, h("div", { class: "stack", style: { gap: "10px", margin: "8px 0" } }, kOut.el, kIn.el),
      h("div", { class: "row", style: { justifyContent: "space-between" } }, h("div", { class: "row", style: { gap: "8px" } }, h("button", { class: "btn", disabled: j.running, onclick: () => update("known") }, "Update now"), dl),
        h("button", { class: "btn primary", onclick: () => save("Change the lists of known attackers.", { known: { lists: [...chosen], out: kOut.i.checked, in: kIn.i.checked } }) }, icon("key", 16), "Save")));

    /* ---- countries */
    const codes = new Set(s.geo.codes), byCode = Object.fromEntries(data.countries.map((c) => [c.code, c]));
    const mode = seg([["block", "Block these countries"], ["only", "Allow only these countries"]], s.geo.mode, () => paintCount());
    const gOut = check("Judge connections from my machines", s.geo.out, "Where a machine is going.");
    const gIn = check("Judge connections to my published services", s.geo.in, "Where a visitor is coming from.");
    const count = h("span", { class: "hint" }), warn = h("div"), q = input({ type: "search", "aria-label": "Search countries", placeholder: "Search countries", autocomplete: "off" });
    const only = check("Show only the ones I picked", false);
    const grid = h("div", { class: "pick", style: { maxHeight: "340px", display: "grid", gridTemplateColumns: "repeat(auto-fill,minmax(230px,1fr))" } });
    const items = data.countries.map((c) => {
      const i = h("input", { type: "checkbox", value: c.code }); i.checked = codes.has(c.code); i.onchange = () => { i.checked ? codes.add(c.code) : codes.delete(c.code); paintCount(); };
      const lab = h("label", { class: "check", "data-name": `${c.name} ${c.code}`.toLowerCase() }, i, h("span", {}, c.name, h("span", { class: "hint" }, ` ${c.code}`)));
      return { c, i, lab };
    });
    grid.append(...items.map((x) => x.lab));
    const filterGrid = () => { const t = q.value.trim().toLowerCase(); items.forEach((x) => { x.lab.hidden = (t && !x.lab.dataset.name.includes(t)) || (only.i.checked && !x.i.checked); }); };
    q.oninput = filterGrid; only.i.onchange = filterGrid;
    function paintCount() {
      const sel_ = [...codes], missing = sel_.filter((c) => !byCode[c].ready).length, n = sel_.reduce((a, c) => a + (byCode[c].entries || 0), 0);
      count.textContent = sel_.length ? `${sel_.length} chosen · ${countText(n)} address blocks${missing ? ` · ${missing} still to download` : ""}` : "No country chosen: nothing is blocked.";
      clear(warn);
      if (mode.value === "only" && sel_.length) warn.append(note("warn", h("b", {}, "Everything outside the chosen countries is cut off. "), "That includes websites that are served from abroad, which is most of the Internet; machines would lose access to anything not hosted in these countries. The local network and your name servers are never blocked, and you can list more exceptions below."));
      else if (mode.value === "block" && sel_.length) warn.append(note("info", "A country here means where the address block was registered, not where a server physically stands. Content networks and VPN services can sit in a different country than their name suggests."));
    }
    paintCount();
    const countries = card("Countries", "Stop traffic to or from whole countries, using the public registry lists of which networks belong to which country.",
      h("div", { style: { marginBottom: "12px" } }, mode.el), h("div", { class: "stack", style: { gap: "10px", marginBottom: "12px" } }, gOut.el, gIn.el),
      h("div", { class: "row", style: { gap: "12px", marginBottom: "8px" } }, h("div", { style: { flex: 1, minWidth: "200px" } }, q), only.el), grid, h("div", { style: { margin: "8px 0" } }, count), warn,
      h("div", { class: "row", style: { justifyContent: "space-between", marginTop: "10px" } }, h("div", { class: "row", style: { gap: "8px" } }, h("button", { class: "btn", disabled: j.running, onclick: () => update("used") }, "Update country lists"), dl),
        h("button", { class: "btn primary", onclick: () => save("Change the countries that are blocked.", { geo: { mode: mode.value, codes: [...codes], out: gOut.i.checked, in: gIn.i.checked } }) }, icon("key", 16), "Save")),
      Object.entries(data.errors).filter(([f]) => f.startsWith("cc-")).length ? note("bad", h("b", {}, "Some country lists could not be downloaded. "), Object.entries(data.errors).filter(([f]) => f.startsWith("cc-")).map(([f, e]) => `${f.slice(3).toUpperCase()}: ${e}`).join(" · ")) : null);

    /* ---- never block */
    const ex = [...s.exempt], exBox = h("div", { class: "chips" });
    const exName = (v) => (cx.pol.addresses.some((a) => a.id === v) ? addrLabel(cx, v) : v);
    const paintEx = () => clear(exBox).append(...(ex.length ? ex.map((v) => h("span", { class: "chip" }, exName(v), h("button", { class: "icon-btn sm", type: "button", "aria-label": `Remove ${exName(v)}`, onclick: () => { ex.splice(ex.indexOf(v), 1); paintEx(); } }, icon("x", 12)))) : [h("span", { class: "hint" }, "No exceptions. Your name servers and local network are always exempt.")]));
    paintEx();
    const pickAddr = sel([["", "Pick a saved address…"], ...cx.pol.addresses.map((a) => [a.id, a.name])], "", { "aria-label": "Saved address" });
    const typed = input({ "aria-label": "Address", placeholder: "or type 203.0.113.7, 203.0.113.0/24 or 203.0.113.5-203.0.113.20", autocomplete: "off", spellcheck: "false" });
    const addEx = () => { const v = (typed.value.trim() || pickAddr.value); if (!v) return; if (!ex.includes(v)) ex.push(v); typed.value = ""; pickAddr.value = ""; paintEx(); };
    typed.onkeydown = (e) => { if (e.key === "Enter") { e.preventDefault(); addEx(); } };
    const never = card("Never block these addresses", "A partner, a branch office or a service you rely on. They skip the lists and the countries, and flood protection does not quarantine them when they connect to your published services.",
      exBox, h("div", { class: "row", style: { gap: "8px", marginTop: "12px", flexWrap: "wrap" } }, h("div", { style: { flex: "1 1 200px" } }, pickAddr), h("div", { style: { flex: "2 1 260px" } }, typed), h("button", { class: "btn", onclick: addEx }, icon("plus", 14), "Add")),
      saveRow("Save", () => save("Change the addresses that are never blocked.", { exempt: ex })));

    /* ---- floods */
    const lvl = seg([["off", "Off"], ["standard", "Standard"], ["strict", "Strict"], ["custom", "Custom"]], s.flood.level, () => paintFlood());
    const vals = { ...(data.levels.standard), ...Object.fromEntries(FLOOD_FIELDS.map(([k]) => [k, s.flood[k]])) };
    const nums = Object.fromEntries(FLOOD_FIELDS.map(([k]) => [k, input({ type: "number", "aria-label": k, inputmode: "numeric", min: data.bounds[k][0], max: data.bounds[k][1] }, vals[k])]));
    const flBox = h("div");
    function paintFlood() {
      clear(flBox);
      const v = lvl.value;
      if (v === "off") { flBox.append(note("warn", "Machines and published services are not protected against floods. A machine that gets infected can scan or flood freely.")); return; }
      const src = v === "custom" ? Object.fromEntries(FLOOD_FIELDS.map(([k]) => [k, +nums[k].value || 0])) : data.levels[v];
      if (v !== "custom") flBox.append(note("info", `A machine may start ${src.machine_new} new connections a second and keep ${src.machine_conns.toLocaleString()} open. An outside address may start ${src.source_new} a second towards your published services, and ${src.icmp} pings a second. `,
        src.ban_min ? `Whoever goes over is cut off for ${src.ban_min} minutes.` : "The excess is dropped; nobody is cut off."));
      else flBox.append(h("div", { class: "stack", style: { gap: "12px" } }, FLOOD_FIELDS.map(([k, label, unit, hint]) => field(`${label} (${unit})`, nums[k], `${hint} Between ${data.bounds[k][0].toLocaleString()} and ${data.bounds[k][1].toLocaleString()}.`))));
    }
    paintFlood();
    const bansTbl = data.bans.length ? h("div", { style: { overflowX: "auto", marginTop: "14px" } }, h("table", { class: "tbl" }, h("thead", {}, h("tr", {}, ["Address", "Who", "Time left", ""].map((t) => h("th", {}, t)))), h("tbody", {}, data.bans.map((b) =>
      h("tr", {}, h("td", {}, h("code", {}, b.ip)), h("td", {}, b.machine ? h("b", {}, b.machine) : h("span", { class: "hint" }, "outside address")), h("td", {}, secText(b.seconds_left)), h("td", { class: "end" }, h("button", { class: "btn sm", onclick: () => release(b) }, "Release"))))))) : null;
    const flood = card("Flood protection", "Stops a machine that has been taken over, or an outsider, from scanning or flooding. Whoever goes over a limit is put in quarantine: all their traffic is dropped for a while. Quarantine lifts by itself.",
      h("div", { style: { marginBottom: "12px" } }, lvl.el), flBox, bansTbl, h("p", { class: "hint", style: { marginTop: "10px" } }, "This stops floods of new connections and pings. It does not absorb a flood big enough to fill your Internet line; only your provider can do that."),
      saveRow("Save", () => { const f = { level: lvl.value }; if (f.level === "custom") for (const [k] of FLOOD_FIELDS) f[k] = nums[k].value; return save("Change flood protection.", { flood: f }); }));

    /* ---- checker */
    const qa = input({ "aria-label": "Address to check", placeholder: "203.0.113.7", inputmode: "decimal", autocomplete: "off" }), out = h("div", { style: { marginTop: "12px" } });
    const go = async () => {
      clear(out);
      try {
        const r = await api("/api/fw/threat/check", { address: qa.value.trim() });
        if (r.kind === "local") { out.append(note("info", r.verdict)); return; }
        out.append(note(r.out || r.in ? "bad" : "ok", h("b", {}, r.exempt ? "Never blocked (it is on your exceptions list). " : r.out || r.in ? "Blocked. " : "Not blocked. "),
          r.out ? `Machines cannot reach it: ${r.why_out.join(", ")}. ` : "Machines can reach it. ", r.in ? `It cannot reach your published services: ${r.why_in.join(", ")}.` : "It can reach your published services."));
        if (r.in_lists.length) out.append(h("p", { class: "hint" }, `On the list${r.in_lists.length === 1 ? "" : "s"}: ${r.in_lists.map((l) => l.label + (l.on ? "" : " (not switched on)")).join(", ")}.`));
        if (r.countries.length) out.append(h("p", { class: "hint" }, `Belongs to ${r.countries.map((c) => c.name + (c.on ? " (chosen)" : "")).join(", ")}.`));
        else out.append(h("p", { class: "hint" }, `Not in any of the ${r.countries_known} country lists downloaded so far.`));
      } catch (e) { out.append(note("bad", e.message)); }
    };
    qa.onkeydown = (e) => { if (e.key === "Enter") go(); };
    const checker = card("Check an address", "Type an address to see whether threat blocking would stop it, and why.", h("div", { class: "row" }, h("div", { style: { flex: 1, minWidth: "220px" } }, qa), h("button", { class: "btn primary", onclick: go }, "Check")), out);

    const intro = note("info", h("b", {}, "How threat blocking works. "), "It judges traffic between your machines and the Internet, before your access rules see it, and never judges your local network. ",
      "It does not cover the Yado One server's own ports (use your server's firewall for that), and it cannot see inside encrypted traffic. Lists are public and automatic: they are not perfect, so use ", h("b", {}, "Check an address"), " when something is blocked that should not be, and add it to the exceptions.");
    clear(body).append(intro, status, known, countries, never, flood, checker);
  }

  async function release(b) {
    if (await change(`Release ${b.machine || b.ip} from quarantine.`, (pw) => send("/api/fw/threat/release", pw, { ip: b.ip }))) { toast("Released.", "ok"); load(); }
  }

  body.append(h("p", { class: "hint" }, "Loading…"));
  load();
  return { el: body, destroy() { dead = true; clearTimeout(timer); } };
}
