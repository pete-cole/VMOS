// Share & network, "Start here": pick what you are trying to do, answer a few plain questions, read what will happen, press one button.
// The scenarios and their questions come from the server (fw/wizard.py); this file only draws them.
import { h, icon, clear, copyText } from "../dom.js";
import { api } from "../api.js";
import { change, send, note, check, sel, input } from "./netkit.js";
import { tip } from "./directory.js";

const OS_LABEL = { windows: "Windows", linux: "Linux", mac: "Mac" };
const dig = (o, path) => path.split(".").reduce((a, k) => (a == null ? a : a[k]), o);
const hasVal = (v) => (Array.isArray(v) ? v.length > 0 : v !== undefined && v !== null && String(v).trim() !== "");
const code = (text, label) => h("div", { class: "dir-code" }, h("button", { class: "btn sm", type: "button", onclick: () => copyText(text), "aria-label": `Copy ${label || "this"}` }, icon("copy", 14), "Copy"), h("pre", {}, text));

/** A list of big choices (one, or several). */
function cards(options, value, multi, onchange) {
  const cur = new Set(multi ? value || [] : [value]);
  const wrap = h("div", { class: "nw-choices", role: multi ? "group" : "radiogroup" });
  const paint = () => [...wrap.children].forEach((b, i) => { const on = cur.has(options[i][0]); b.setAttribute("aria-pressed", String(on)); b.setAttribute("aria-checked", String(on)); });
  options.forEach(([v, label, desc]) => wrap.append(h("button", { type: "button", class: "nw-choice", role: multi ? "checkbox" : "radio", onclick: () => {
    if (multi) { cur.has(v) ? cur.delete(v) : cur.add(v); } else { cur.clear(); cur.add(v); }
    paint(); onchange(multi ? [...cur] : v); } }, h("span", { class: "tick" }, icon("check", 14)), h("span", {}, h("b", {}, label), desc ? h("small", {}, desc) : null))));
  paint(); return wrap;
}

/** One list of computers: name, address, kind. The answer is a list of "name|address|kind" lines. */
function computersEditor(value, onchange) {
  const rows = (value || []).map((l) => l.split("|")).map(([n, ip, os]) => ({ n: n || "", ip: ip || "", os: os || "windows" }));
  if (!rows.length) rows.push({ n: "", ip: "", os: "windows" });
  const box = h("div", { class: "nw-comps" });
  const emit = () => onchange(rows.filter((r) => r.n.trim() || r.ip.trim()).map((r) => `${r.n.trim()}|${r.ip.trim()}|${r.os}`));
  const paint = () => {
    clear(box).append(...rows.map((r, i) => h("div", { class: "nw-comp" },
      input({ placeholder: "Name, for example Front desk", maxlength: 30, "aria-label": "Computer name", oninput: (e) => { r.n = e.target.value; emit(); } }, r.n),
      input({ placeholder: "192.168.1.50", maxlength: 15, "aria-label": "Its address", class: "input mono", oninput: (e) => { r.ip = e.target.value; emit(); } }, r.ip),
      (() => { const s = sel(Object.entries(OS_LABEL), r.os, { "aria-label": "Kind of computer" }); s.onchange = () => { r.os = s.value; emit(); }; return s; })(),
      h("button", { class: "btn sm ghost", type: "button", "aria-label": "Remove this computer", onclick: () => { rows.splice(i, 1); if (!rows.length) rows.push({ n: "", ip: "", os: "windows" }); paint(); emit(); } }, icon("x", 14)))),
      h("button", { class: "btn sm", type: "button", onclick: () => { rows.push({ n: "", ip: "", os: "windows" }); paint(); } }, icon("plus", 14), "Add another computer"));
  };
  paint(); return box;
}

export function mountStart(app) {
  const root = h("div", { class: "stack nw" });
  let data = null, dead = false;

  async function load() { data = await api("/api/fw/wizard"); }
  const ctx = () => data.context;

  /* ------------------------------------------------------------------------------------------------ the home: what are you trying to do? */
  function home() {
    const sc = data.catalog.scenarios, groups = data.catalog.groups;
    const find = input({ type: "search", placeholder: "Search: database, web, VPN, directory…", "aria-label": "Find what you are trying to do" });
    const list = h("div", { class: "stack", style: { gap: "22px" } });
    const mine = data.setups.length;
    const card = (s) => {
      const needs = s.needs === "directory" && !ctx().directory.enabled;
      return h("button", { class: `nw-card ${needs ? "dim" : ""}`, type: "button", onclick: () => s.tab ? app.go(s.tab) : run(s), "aria-label": s.title },
        h("span", { class: "nw-ic" }, icon(s.icon || "sliders", 22)), h("span", { class: "nw-tx" }, h("b", {}, s.title), h("small", {}, s.blurb), needs ? h("span", { class: "chip warn" }, "Set up the Directory first") : null),
        h("span", { class: "nw-go" }, icon("right", 18)));
    };
    const paint = () => {
      const f = find.value.trim().toLowerCase();
      clear(list).append(...groups.map((g) => {
        const items = sc.filter((s) => s.group === g.id && (!f || `${s.title} ${s.blurb} ${g.title}`.toLowerCase().includes(f)));
        return items.length ? h("section", {}, h("h3", { class: "nw-gh" }, g.title, h("small", {}, g.text)), h("div", { class: "nw-grid" }, items.map(card))) : null;
      }), f && !sc.some((s) => `${s.title} ${s.blurb}`.toLowerCase().includes(f)) ? h("p", { class: "hint" }, "Nothing matches. Try “Something else: build my own” below, which can make any rule.") : null);
    };
    find.oninput = paint; paint();
    clear(root).append(
      h("div", { class: "card nw-hero" }, h("div", {}, h("h2", {}, "What are you trying to do?"),
        h("p", {}, "Pick the thing closest to what you want. Yado One asks a few plain questions, shows you exactly what it will do, checks that it works, and only then changes anything. You can undo it from History."),
        h("div", { class: "row", style: { marginTop: "10px" } }, mine ? h("button", { class: "btn", onclick: () => app.go("setups") }, icon("list", 16), `My set-ups (${mine})`) : null,
          h("button", { class: "btn ghost", onclick: () => app.go("overview") }, "Show me the zones and machines instead"))), h("div", { class: "nw-find" }, find)), list);
  }

  /* ------------------------------------------------------------------------------------------------ the wizard */
  function run(scenario, existing) {
    const st = { answers: {}, idx: 0, plan: null, error: "", busy: false, done: null };
    const known = ctx();
    // defaults first, then what the person did last time (when changing a set-up)
    for (const stp of scenario.steps) for (const f of stp.fields) {
      let d = f.default; if (f.ctx_default) d = dig(known, f.ctx_default) ?? d;
      if (d !== undefined) st.answers[f.key] = d;
    }
    if (existing) Object.assign(st.answers, existing.answers);
    else if (st.answers.name !== undefined) st.answers.name = uniqueName(st.answers.name);
    const shown = (f) => !f.when || Object.entries(f.when).every(([k, vals]) => { const v = st.answers[k]; return Array.isArray(v) ? v.some((x) => vals.includes(x)) : vals.includes(v); });
    const steps = () => scenario.steps.filter((s) => s.fields.some(shown));
    const labels = () => [...steps().map((s) => s.short || s.title.replace(/^Start here: /, "")), "Review", "Done"];
    function uniqueName(n) { const have = new Set(data.setups.map((s) => s.name.toLowerCase())); let c = n, i = 2; while (have.has(c.toLowerCase())) c = `${n} ${i++}`; return c; }

    function flow() {
      const l = labels(); const at = st.done ? l.length - 1 : st.idx;
      return h("ol", { class: "dir-flow nw-flow", style: { gridTemplateColumns: `repeat(${l.length},1fr)` }, "aria-label": "Steps" }, l.map((t, i) => h("li", { class: i < at ? "done" : i === at ? "now" : "", "aria-current": i === at ? "step" : null },
        h("span", { class: "no" }, i < at ? icon("check", 16) : String(i + 1)), h("span", { class: "tx" }, h("b", {}, t)))));
    }
    function head() {
      return h("div", { class: "nw-head" }, h("button", { class: "btn sm ghost", type: "button", onclick: leave }, icon("right", 14, "flipx"), existing ? "Back" : "All choices"),
        h("div", {}, h("h2", {}, existing ? `Changing “${existing.name}”` : scenario.title), h("p", { class: "hint" }, scenario.blurb)));
    }
    function leave() { if (existing) app.go("setups"); else { home(); } }

    function control(f) {
      const set = (v) => { st.answers[f.key] = v; st.error = ""; };
      const k = f.kind, v = st.answers[f.key], c = ctx();
      let el;
      if (k === "text") el = input({ maxlength: f.max || 120, placeholder: f.placeholder || "", "aria-label": f.label, oninput: (e) => set(e.target.value) }, v);
      else if (k === "address") el = input({ maxlength: 253, placeholder: f.placeholder || "", "aria-label": f.label, oninput: (e) => set(e.target.value) }, v);
      else if (k === "number") el = input({ type: "number", min: f.min, max: f.max, "aria-label": f.label, oninput: (e) => set(e.target.value === "" ? "" : Number(e.target.value)) }, v);
      else if (k === "bool") { const cb = check(f.label, !!v, f.help); cb.i.onchange = () => { set(cb.i.checked); paintStep(); }; return h("div", { class: "nw-fld" }, cb.el); }
      else if (k === "choice") el = cards(f.options, v, false, (x) => { set(x); paintStep(); });
      else if (k === "multi") el = cards(f.options, v, true, (x) => { set(x); paintStep(); });
      else if (k === "machine") {
        const ms = c.machines.filter((m) => !m.fixed);
        el = sel([["", "Choose a machine…"], ...ms.map((m) => [m.vid, `${m.name} · ${(c.zones.find((z) => z.id === m.zone) || {}).name || m.zone} · ${m.ip}${m.awake ? " · awake" : ""}`])], v || "", { "aria-label": f.label });
        el.onchange = () => set(el.value);
        if (!ms.length) return h("div", { class: "nw-fld" }, h("label", {}, f.label), note("warn", "There are no machines yet. Make one on the Machines page first."));
      } else if (k === "machines") {
        const ms = c.machines.filter((m) => !m.fixed);
        el = cards(ms.map((m) => [m.vid, m.name, `${(c.zones.find((z) => z.id === m.zone) || {}).name || m.zone} · ${m.ip}${m.awake ? " · awake now" : ""}`]), v || [], true, set);
      } else if (k === "zone") {
        const list = [...(f.any ? c.all_zones : c.zones).map((z) => [z.id, z.name]), ...(f.host ? [["host", "Yado One server"]] : [])];
        el = sel([["", "Choose a zone…"], ...list], v || "", { "aria-label": f.label }); el.onchange = () => set(el.value);
      } else if (k === "zones") {
        el = cards(c.zones.map((z) => [z.id, z.name, z.subnet]), v || [], true, set);
        if (!c.zones.length) return h("div", { class: "nw-fld" }, h("label", {}, f.label), note("info", "There are no zones yet."));
      } else if (k === "person") {
        el = sel([["", "Nobody in particular"], ...c.people.map((p) => [p.name, p.display])], v || "", { "aria-label": f.label }); el.onchange = () => set(el.value);
      } else if (k === "service") {
        const only = f.only, list = c.services.filter((s) => !only || only.includes(s.id)), custom = v === "custom";
        el = h("div", { class: "stack", style: { gap: "8px" } });
        const s = sel([...(only ? [] : [["all", "Everything (every port and protocol)"]]), ...list.map((x) => [x.id, x.name]), ["custom", "A port number I choose"]], v || f.default || "all", { "aria-label": f.label });
        s.onchange = () => { set(s.value); paintStep(); };
        el.append(s);
        if (custom) {
          const pr = sel([["tcp", "TCP"], ["udp", "UDP"]], st.answers[`${f.key}_proto`] || "tcp", { "aria-label": "Protocol" }); pr.onchange = () => (st.answers[`${f.key}_proto`] = pr.value); st.answers[`${f.key}_proto`] ||= "tcp";
          el.append(h("div", { class: "row" }, pr, input({ placeholder: "Port or range, for example 8080 or 8000-8100", "aria-label": "Ports", oninput: (e) => (st.answers[`${f.key}_ports`] = e.target.value) }, st.answers[`${f.key}_ports`])));
        }
      } else if (k === "computers") el = computersEditor(v, set);
      else el = h("span");
      return h("div", { class: "nw-fld" }, h("label", {}, f.label, f.help ? tip(f.help, f.label) : null), f.help && ["choice", "multi", "machines", "zones", "computers"].includes(k) ? h("span", { class: "hint" }, f.help) : null, el);
    }

    const body = h("div", { class: "card dir-step nw-step" });
    const nav = h("div", { class: "dir-nav" });
    const mainEl = h("div", { class: "stack" });

    function problems(stp) {
      for (const f of stp.fields.filter(shown)) {
        const v = st.answers[f.key];
        const must = !f.optional && (f.required || ["machine", "machines", "zone", "address", "computers"].includes(f.kind));
        if (must && !hasVal(v)) return f.key === "name" ? "Give it a name first. It is only for you." : `Please answer “${f.label}”.`;
        if (f.kind === "service" && v === "custom" && !hasVal(st.answers[`${f.key}_ports`])) return "Type the port number.";
      }
      return "";
    }

    function paintStep() {
      const list = steps();
      if (st.idx >= list.length) return review();
      const stp = list[st.idx];
      clear(body).append(h("h2", {}, stp.title), stp.text ? h("p", { class: "muted", style: { margin: "4px 0 16px" } }, stp.text) : null,
        h("div", { class: "stack", style: { gap: "16px" } }, stp.fields.filter(shown).map(control)), st.error ? note("bad", st.error) : null);
      clear(nav).append(st.idx > 0 ? h("button", { class: "btn ghost", onclick: () => { st.idx--; st.error = ""; paintStep(); paintFlow(); } }, "Back") : h("button", { class: "btn ghost", onclick: leave }, "Cancel"),
        h("button", { class: "btn primary", onclick: () => { const p = problems(stp); if (p) { st.error = p; paintStep(); return; } st.error = ""; st.idx++; if (st.idx >= steps().length) review(); else paintStep(); paintFlow(); } },
          st.idx === list.length - 1 ? "Review what will happen" : "Next", icon("right", 16)));
      body.append(nav); paintFlow();
      const first = body.querySelector("input,select"); first && setTimeout(() => first.focus({ preventScroll: true }), 30);
    }
    const flowHost = h("div", { class: "card dir-flowcard" });
    function paintFlow() { clear(flowHost).append(flow()); }

    async function review() {
      st.idx = steps().length; st.plan = null; paintFlow();
      clear(body).append(h("h2", {}, "Here is what will happen"), h("p", { class: "muted" }, "Nothing has been changed yet."), h("div", { class: "row", style: { margin: "16px 0" } }, h("span", { class: "spin" }), "Working out the rules and checking them…"));
      clear(nav);
      try { st.plan = await api("/api/fw/wizard/plan", { scenario: scenario.id, answers: st.answers, setup: existing ? existing.id : null }); } catch (e) { if (dead) return; st.plan = null; st.error = e.message; }
      if (dead) return;
      clear(body).append(h("h2", {}, st.plan ? "Here is what will happen" : "This does not work yet"), h("p", { class: "muted", style: { margin: "4px 0 14px" } }, st.plan ? "Nothing has been changed yet. Read it through, then press the button." : "Nothing has been changed. Go back and change an answer."));
      if (!st.plan) body.append(note("bad", st.error)); else {
        const p = st.plan;
        body.append(h("ol", { class: "nw-will" }, p.will.map((t) => h("li", {}, t))));
        if (p.warnings.length) body.append(h("div", { class: "stack", style: { gap: "8px", marginTop: "14px" } }, p.warnings.map((w) => note("warn", w))));
        if (p.checks.length) body.append(h("div", { class: "nw-checks" }, h("h3", {}, "What Yado One will check afterwards", tip("After the change, Yado One asks the firewall itself whether each of these connections would be allowed or blocked, and tells you the answer. This is the same as the Test tab.", "Checks")),
          h("ul", {}, p.checks.map((c) => h("li", { class: c.ok ? "ok" : "bad" }, icon(c.ok ? "check" : "alert", 16), h("span", {}, c.text, h("small", {}, c.ok ? ` — ${c.expect === "allow" ? "allowed" : "blocked"}` : ` — would not work as expected (${c.rule})`)))))));
        if (p.moves.length) body.append(note("info", h("b", {}, "Machines that move: "), p.moves.map((m) => `${m.name} → ${m.zone_name}${m.awake ? " (awake: you will be asked to switch it off or freeze it)" : ""}`).join("; ") + "."));
      }
      body.append(nav);
      clear(nav).append(h("button", { class: "btn ghost", onclick: () => { st.idx = Math.max(0, steps().length - 1); st.error = ""; paintStep(); paintFlow(); } }, "Back"),
        st.plan ? h("button", { class: "btn admin", onclick: apply, disabled: st.busy }, icon("key", 16), existing ? "Save these changes" : "Make it happen") : null);
    }

    async function apply() {
      const ok = await change(existing ? `Change the set-up “${existing.name}”.` : `Make the set-up “${st.answers.name || scenario.title}”.`, async (pw) => {
        st.busy = true; try { return await send("/api/fw/wizard/apply", pw, { scenario: scenario.id, answers: st.answers, setup: existing ? existing.id : null }); } finally { st.busy = false; }
      });
      if (!ok || dead) return;
      st.done = ok; app.stale(); try { await load(); } catch { /* the page is still right */ }
      finish();
    }

    function finish() {
      const r = st.done; paintFlow();
      const ex = r.extras || {};
      clear(body).append(h("div", { class: "nw-done" }, h("span", { class: "dir-bigok" }, icon("check", 34)), h("div", {}, h("h2", {}, existing ? "Saved" : scenario.action ? "Done" : "It is done"),
        h("p", { class: "muted" }, r.setup ? `“${r.setup.name}” is now in force. It is one line in History, so you can go back.` : "The change is in force."))));
      if (r.checks && r.checks.length) body.append(h("div", { class: "nw-checks" }, h("h3", {}, "Yado One checked it"), h("ul", {}, r.checks.map((c) => h("li", { class: c.ok ? "ok" : "bad" }, icon(c.ok ? "check" : "alert", 16),
        h("span", {}, c.text, h("small", {}, c.ok ? ` — ${c.expect === "allow" ? "allowed" : "blocked"}, as it should be` : ` — NOT as expected (${c.rule})`)))))));
      if (r.moved && r.moved.length) body.append(note("ok", `Moved: ${r.moved.map((m) => `${m.name} → ${m.zone_name}`).join(", ")}. They get their new address the next time they start.`));
      for (const m of r.pending || []) body.append(note("warn", h("b", {}, `${m.name} has not moved yet. `), m.why, " Then use “Move a machine to another zone” to finish."));
      for (const w of r.warnings || []) body.append(note("warn", w));
      if (ex.vpn_device) body.append(deviceCard(ex.vpn_device));
      if (ex.site) body.append(h("div", { class: "card" }, h("h3", {}, "Give this to the other site"), h("p", { class: "hint" }, "Its WireGuard needs this, with the public key of this server:"), code(ex.site.text, "the site's settings"), h("p", { class: "hint" }, `This server's public key: ${ex.site.our_pub}`)));
      if (ex.outside) body.append(note("ok", h("b", {}, "One more thing: each computer needs a route and a name setting. "), "The next page tells you exactly what to type on Windows, Linux and Mac."));
      clear(nav).append(h("button", { class: "btn", onclick: () => { st.done = null; home(); } }, "Do something else"),
        ex.outside ? h("button", { class: "btn primary", onclick: () => app.go("outside") }, "Show me what to type on each computer", icon("right", 16)) : h("button", { class: "btn primary", onclick: () => app.go("setups") }, "See My set-ups", icon("right", 16)),
        scenario.action ? null : h("button", { class: "btn ghost", onclick: () => app.go("test") }, "Test a connection myself"));
      body.append(nav);
    }

    clear(root).append(head(), flowHost, mainEl);
    mainEl.append(body);
    paintStep();
  }

  function deviceCard(pkg) {
    const dl = () => { const a = h("a", { href: URL.createObjectURL(new Blob([pkg.config], { type: "text/plain" })), download: pkg.filename }); document.body.append(a); a.click(); a.remove(); };
    return h("div", { class: "card nw-device" }, h("h3", {}, `Set up “${pkg.device.name}”`), note("warn", h("b", {}, "This is shown once. "), "It contains the device's private key. Scan it now, or save the file, and do not share it."),
      h("div", { class: "nw-dev" }, h("img", { src: pkg.qr, alt: "QR code for the WireGuard app", width: 220, height: 220 }), h("div", { class: "stack" }, h("p", {}, "On a phone: open the WireGuard app, tap +, choose “Scan from QR code”."),
        h("p", {}, "On a computer: install WireGuard, choose “Import tunnel(s) from file”, and pick the file."), h("div", { class: "row" }, h("button", { class: "btn", onclick: dl }, icon("download", 16), `Save ${pkg.filename}`),
          h("button", { class: "btn ghost", onclick: () => copyText(pkg.config) }, icon("copy", 16), "Copy the settings")))));
  }

  app.openWizard = (id, existing) => { const s = data.catalog.scenarios.find((x) => x.id === id); if (s) run(s, existing); };

  (async () => {
    try { await load(); } catch (e) { clear(root).append(note("bad", e.message)); return; }
    if (dead) return;
    const p = app.pending; app.pending = null;
    if (p) { const s = data.catalog.scenarios.find((x) => x.id === p.scenario); const ex = p.setup && data.setups.find((x) => x.id === p.setup); if (s) { run(s, ex || undefined); return; } }
    home();
  })();
  return { el: root, destroy() { dead = true; } };
}
