// Directory Services Policy: Group Policy for the domain's computers, in plain words.
// 1. a wizard that picks a recommended policy for the whole domain, 2. the same for single computers, 3. a studio for building a policy setting by setting (and saving it for later),
// 4. a list of the computers with what each one ends up with, and the policies in force. The catalog of settings and the ready-made policies come from the server
// (vmos/dirpolicy.py); the page only chooses, explains and sends. Every change needs the administrator's password.
import { h, icon, clear, toast, askAdmin, confirmDialog, modal } from "../dom.js";
import { api } from "../api.js";
import { tip } from "./directory.js";
import { templateBrowser, INFO } from "./dirtemplates.js";

const AREA_COLOR = ["var(--ice)", "var(--ok)", "var(--bad)", "var(--lit)", "var(--admin)", "var(--warn)", "var(--ice)", "var(--ok)", "var(--lit)", "var(--admin)", "var(--warn)"];
const WORKS = { windows: ["Windows PCs and Windows servers", "Linux computers"], windows_client: ["Windows PCs", "Windows servers and Linux computers"], windows_server: ["Windows servers", "Windows PCs and Linux computers"], linux: ["Linux computers", "Windows computers"] };
const KIND_ICON = { windows_client: "monitor", windows_server: "drive", linux: "terminal", mac: "monitor", unknown: "monitor" };
const PW_FIELDS = [["min_len", "Shortest password", "characters", 8, 64, "Longer is stronger than more complicated: 14 or more is the usual advice."],
  ["history", "Passwords remembered", "passwords", 0, 24, "A person cannot go back to one of their last passwords."],
  ["lock_threshold", "Lock the account after", "wrong tries", 0, 999, "0 never locks. 5 stops somebody guessing, and still forgives a typing slip."],
  ["lock_minutes", "Stay locked for", "minutes", 1, 1440, "After this long the account can be tried again."],
  ["max_age", "Ask for a new password every", "days (0 = never)", 0, 999, "Modern advice is never: forced changes lead to weaker passwords. Choose a number if a rule or an auditor needs one."],
  ["min_age", "Keep a new password for at least", "days", 0, 998, "Stops somebody changing it five times to get back their old one."]];

const templateFits = (tos, kind) => {
  if (kind === "unknown") return "";
  if (kind === "mac") return "Mac computers do not use Group Policy.";
  if (tos === "linux") return kind === "linux" ? "" : "Linux-only policy — it cannot be applied to a Windows computer.";
  if (kind === "linux") return "Windows-only policy — it cannot be applied to a Linux computer.";
  if (tos === "windows_client" && kind === "windows_server") return "This policy is made for Windows PCs, not servers.";
  if (tos === "windows_server" && kind === "windows_client") return "This policy is made for Windows servers, not PCs.";
  return "";
};
const settingsFit = (cat, values, raw, kind, admx) => {
  if (kind === "unknown") return "";
  if (kind === "mac") return "Mac computers do not use Group Policy.";
  const oses = new Set(Object.keys(values).map((s) => cat.by[s] && cat.by[s].os).filter(Boolean));
  if ((raw && raw.length) || admx) oses.add("windows");
  if (kind === "linux") return oses.has("linux") ? "" : "Windows-only policy — it cannot be applied to a Linux computer.";
  return oses.has("windows") ? "" : "Linux-only policy — it cannot be applied to a Windows computer.";
};
const plural = (n, one, many) => `${n} ${n === 1 ? one : many || one + "s"}`;
const note = (kind, ...kids) => h("div", { class: `dir-note ${kind}`, role: kind === "bad" ? "alert" : "note" }, icon(kind === "bad" || kind === "warn" ? "alert" : kind === "ok" ? "check" : "info", 18), h("div", {}, ...kids));
const clone = (x) => JSON.parse(JSON.stringify(x));

export function mountPolicy(host, { goDirectory } = {}) {
  let cat = null, ov = null, dead = false, groups = [];
  const closers = [];
  const root = h("div", { class: "pol" });
  host.append(root);
  const W = { step: 0, tid: "", name: "", settings: {}, account: null, plan: null, done: null, picking: "" };
  const M = { tid: "", name: "", picked: [], plan: null, done: null, touched: false };
  const C = { name: "", desc: "", values: {}, raw: [], admx: {}, src: "rec", mode: "domain", picked: [], q: "", area: "All", guid: "", libId: "", template: "", plan: null, done: null, review: false };
  const TB = {};                                                                         // the Windows template browser's own state (search, category, open setting)
  let tb = null;
  const V = { sel: "", eff: null, busy: false, err: "" };
  const F = { open: {} };
  const sec = Object.fromEntries(["domain", "machine", "custom", "comps", "force"].map((k) => [k, h("section", { class: "card pol-sec", id: `pol-${k}` })]));
  const top = h("div");
  const err = (e) => toast(e.message || String(e), "error");
  const comps = () => (ov ? ov.computers : []);
  const live = () => !!ov && !ov.needs_update && !ov.offline;

  // ---------------------------------------------------------------------------------------------------------------------------------------------------
  async function start() {
    try {
      const [c, o] = await Promise.all([api("/api/directory/policies/catalog"), api("/api/directory/policies")]);
      cat = c; cat.by = Object.fromEntries(c.settings.map((s) => [s.id, s])); cat.tby = Object.fromEntries(c.templates.map((t) => [t.id, t]));
      ov = o;
      api("/api/directory/groups").then((g) => { groups = (g.groups || []).map((x) => x.name); }).catch(() => {});
    } catch (e) { clear(root).append(note("bad", e.message)); return; }
    if (dead) return;
    layout();
    renderAll();
  }
  async function reload() {
    try { ov = await api("/api/directory/policies"); } catch (e) { err(e); }
    if (!dead) renderAll();
  }
  function layout() {
    const pill = (id, label, ic) => h("button", { class: "pol-pill", type: "button", onclick: () => { const t = sec[id]; if (t) t.scrollIntoView({ behavior: "smooth", block: "start" }); } }, icon(ic, 16), label);
    root.replaceChildren(top,
      h("div", { class: "pol-nav", role: "navigation", "aria-label": "Policy sections" }, pill("domain", "Domain policy", "shield"), pill("machine", "Single computers", "monitor"), pill("custom", "Custom policy studio", "sliders"),
        pill("comps", "Computers", "list"), pill("force", "Policies in force", "check")),
      sec.domain, sec.machine, sec.custom, sec.comps, sec.force);
  }
  function renderAll() {
    drawTop(); drawDomain(); drawMachine(); drawCustom(); drawComps(); drawForce();
  }
  function drawTop() {
    const n = ov ? ov.policies.filter((p) => !p.builtin).length : 0;
    clear(top).append(h("div", { class: "pol-hero" },
      h("div", { class: "pol-hero-t" }, h("h2", {}, "Directory Services Policy"),
        h("p", { class: "muted" }, "Policies are rules that every computer of the domain follows by itself: the firewall, updates, sign-in screen, USB drives, remote access and more. Make them once here and every Windows PC and server (and, for a few things, Linux computers) reads them from the directory. Nothing has to be set up on each computer.")),
      h("div", { class: "pol-stats" }, h("div", {}, h("b", {}, String(n)), h("span", {}, n === 1 ? "policy in force" : "policies in force")), h("div", {}, h("b", {}, String(comps().length)), h("span", {}, comps().length === 1 ? "computer in the domain" : "computers in the domain")),
        h("button", { class: "btn sm", type: "button", onclick: reload, title: "Read the policies from the directory server again" }, icon("refresh", 15), "Refresh"))),
      ov.demo ? note("info", "This is a preview: the policies here are made-up samples and what you make stays in this preview.") : null,
      ov.needs_update ? note("warn", h("b", {}, "The directory server needs a newer system disc. "), "It was built before it could manage policies. Open the Directory tab, press “Build a newer system disc” (it takes 10 to 25 minutes and nothing is interrupted), then “Switch to the newer system”. You can look at everything here meanwhile.",
        goDirectory ? h("div", { style: { marginTop: "8px" } }, h("button", { class: "btn sm", type: "button", onclick: goDirectory }, "Go to the Directory tab")) : null) : null,
      ov.offline ? note("warn", h("b", {}, "The directory server cannot be reached right now. "), ov.offline, " You can look around, but nothing can be applied yet.") : null);
  }

  // ---- building blocks ---------------------------------------------------------------------------------------------------------------------------
  const areaDot = (area) => h("span", { class: "pol-dot", style: { background: cat.areas.includes(area) ? AREA_COLOR[cat.areas.indexOf(area) % AREA_COLOR.length] : "var(--faint)" } });
  function osChips(t) {
    const w = WORKS[t.os] || WORKS.windows;
    return h("div", { class: "pol-works" }, h("span", { class: "chip ok" }, icon("check", 13), "Works on: " + w[0]), h("span", { class: "chip bad" }, icon("x", 13), "Cannot be applied to: " + w[1]));
  }
  /** The description under a policy dropdown: what it is, why it is recommended, what exactly it changes, what to know. */
  function descPanel(t) {
    const li = (x) => h("li", {}, x);
    return h("div", { class: "pol-desc", "aria-live": "polite" },
      h("div", { class: "pol-desc-h" }, h("b", {}, t.title)),
      h("p", { class: "pol-blurb" }, t.blurb),
      osChips(t),
      h("div", { class: "pol-why" }, icon("spark", 18), h("div", {}, h("b", {}, "Why it is recommended"), h("p", {}, t.why), t.source ? h("small", {}, "Based on: " + t.source) : null)),
      h("details", { class: "pol-changes" }, h("summary", {}, `What it changes (${t.changes.length})`), h("ul", {}, t.changes.map(li))),
      t.notes && t.notes.length ? h("div", { class: "pol-notes" }, t.notes.map((n) => note("info", n))) : null);
  }
  function groupedSelect(id, list, current, onchange, placeholder) {
    const groups = [];
    for (const t of list) { let g = groups.find((x) => x[0] === t.group); if (!g) groups.push(g = [t.group, []]); g[1].push(t); }
    const sel = h("select", { id, class: "pol-select", "aria-label": placeholder, onchange: (e) => onchange(e.target.value) },
      h("option", { value: "" }, placeholder), groups.map(([g, ts]) => h("optgroup", { label: g }, ts.map((t) => h("option", { value: t.id }, t.title)))));
    sel.value = current || "";
    return sel;
  }
  /** The value control of one setting. `set(value)` is called with the new value, `clear()` (if given) removes the setting. */
  function control(st, value, set, { unset = false } = {}) {
    const wrap = h("div", { class: "pol-ctl" });
    const label = (t) => { const l = h("label", { class: "sr" }, t); return l; };
    if (st.kind === "toggle") {
      const opts = (unset ? [["", "Not set"]] : []).concat(st.values.map((v) => [v.key, v.label]));
      wrap.append(h("div", { class: "seg pol-seg", role: "group", "aria-label": st.title }, opts.map(([k, l]) => h("button", { type: "button", "aria-pressed": String((value === undefined ? "" : value) === k), onclick: () => set(k === "" ? undefined : k) }, l))));
    } else if (st.kind === "choice") {
      const sel = h("select", { class: "pol-select sm", "aria-label": st.title, onchange: (e) => set(e.target.value === "" ? undefined : e.target.value) },
        unset ? h("option", { value: "" }, "Not set") : null, st.values.map((v) => h("option", { value: v.key }, v.label)));
      sel.value = value === undefined ? "" : value;
      wrap.append(sel);
    } else if (st.kind === "number") {
      const inp = h("input", { type: "number", class: "pol-num", min: st.lo, max: st.hi, step: 1, value: value === undefined ? st.default : value, "aria-label": st.title });
      inp.addEventListener("change", () => { const v = Number(inp.value); if (Number.isInteger(v) && v >= st.lo && v <= st.hi) set(v); else { inp.value = value === undefined ? st.default : value; toast(`Enter a whole number from ${st.lo} to ${st.hi}.`, "error"); } });
      wrap.append(inp, h("span", { class: "muted" }, st.unit));
    } else {
      const multi = st.multiline;
      const inp = h(multi ? "textarea" : "input", { class: "pol-text", maxlength: st.maxlen, rows: multi ? 3 : null, value: value === undefined ? "" : value, "aria-label": st.title, list: st.kind === "group" ? "pol-groups" : null, placeholder: st.default || "" });
      inp.addEventListener("change", () => { const v = inp.value.trim(); if (v) set(v); else toast("This cannot be empty. Use the remove button to take the setting out.", "error"); });
      wrap.append(inp);
      if (st.kind === "group") wrap.append(h("datalist", { id: "pol-groups" }, groups.map((g) => h("option", { value: g }))));
    }
    return wrap;
  }
  const valueText = (st, v) => st.kind === "toggle" || st.kind === "choice" ? (st.values.find((x) => x.key === v) || { label: v }).label : st.kind === "number" ? `${v} ${st.unit}` : String(v).length > 60 ? String(v).slice(0, 57) + "…" : String(v);
  /** A computer chooser: a drop-down with a tick box for each computer. Computers the policy cannot go to are listed but cannot be ticked, with the reason. */
  function picker({ get, reason, picked, onChange, label = "Choose computers" }) {
    const wrap = h("div", { class: "pol-pick" });
    const btn = h("button", { type: "button", class: "pol-pickbtn", "aria-haspopup": "listbox", "aria-expanded": "false" });
    const pop = h("div", { class: "pol-pop", role: "listbox", "aria-multiselectable": "true", hidden: true });
    const text = () => { clear(btn).append(h("span", {}, picked.length ? picked.length === 1 ? picked[0] : `${picked.length} computers: ${picked.slice(0, 2).join(", ")}${picked.length > 2 ? "…" : ""}` : label), icon("down", 16)); };
    const close = () => { pop.hidden = true; btn.setAttribute("aria-expanded", "false"); };
    const fill = () => {
      clear(pop);
      const all = get(), ok = all.filter((c) => !reason(c)), bad = all.filter((c) => reason(c));
      for (let i = picked.length - 1; i >= 0; i--) if (!ok.some((c) => c.name === picked[i])) picked.splice(i, 1);
      if (!all.length) pop.append(h("p", { class: "muted pol-pop-empty" }, "No computer has joined the domain yet."));
      if (ok.length > 1) pop.append(h("div", { class: "pol-pop-top" }, h("button", { type: "button", class: "btn sm", onclick: () => { picked.splice(0, picked.length, ...ok.map((c) => c.name)); fill(); text(); onChange(picked); } }, "Select all that fit"),
        h("button", { type: "button", class: "btn sm ghost", onclick: () => { picked.splice(0); fill(); text(); onChange(picked); } }, "Clear")));
      for (const c of ok.concat(bad)) {
        const why = reason(c);
        const cb = h("input", { type: "checkbox", checked: picked.includes(c.name), disabled: !!why, onchange: (e) => { const i = picked.indexOf(c.name); if (e.target.checked && i < 0) picked.push(c.name); if (!e.target.checked && i >= 0) picked.splice(i, 1); text(); onChange(picked); } });
        pop.append(h("label", { class: `pol-opt ${why ? "off" : ""}`, role: "option", "aria-disabled": String(!!why) }, cb, icon(KIND_ICON[c.kind] || "monitor", 18),
          h("span", { class: "pol-opt-t" }, h("b", {}, c.name), h("small", {}, c.os || cat.kinds[c.kind]), why ? h("small", { class: "pol-why-not" }, why) : null)));
      }
    };
    btn.addEventListener("click", (e) => { e.stopPropagation(); const open = pop.hidden; if (open) { fill(); pop.hidden = false; } else pop.hidden = true; btn.setAttribute("aria-expanded", String(open)); });
    pop.addEventListener("click", (e) => e.stopPropagation());
    const away = () => { if (!pop.hidden) close(); };
    document.addEventListener("click", away); closers.push(() => document.removeEventListener("click", away));
    wrap.append(btn, pop); text();
    return { el: wrap, refresh() { text(); if (!pop.hidden) fill(); }, text };
  }
  /** What will happen, before it does: problems in red, then what is set, what needs a restart, and the cautions. */
  function review(plan, target, { applyLabel, onApply, onEdit, busy }) {
    if (!plan) return h("div", { class: "pol-review" }, h("p", { class: "muted" }, "Checking…"));
    const items = plan.changes.map((c) => h("li", {}, areaDot(c.area), h("span", {}, h("b", {}, c.title), h("small", {}, c.label))));
    return h("div", { class: "pol-review" },
      h("h3", {}, "Review"),
      plan.problems.length ? note("bad", h("b", {}, "This cannot be applied yet. "), h("ul", { class: "pol-plain" }, plan.problems.map((p) => h("li", {}, p)))) : note("ok", h("b", {}, "Ready. "), target),
      plan.account ? h("div", { class: "pol-acct-sum" }, icon("key", 18), h("div", {}, h("b", {}, "Password rules for every account in the domain"), h("small", {}, `At least ${plan.account.min_len} characters · remembers ${plan.account.history} passwords · locks for ${plan.account.lock_minutes} min after ${plan.account.lock_threshold || "no"} wrong tries${plan.account.max_age ? ` · new password every ${plan.account.max_age} days` : ""}`))) : null,
      items.length ? h("ul", { class: "pol-list" }, items) : null,
      plan.raw && plan.raw.length ? h("p", { class: "muted" }, `${plural(plan.raw.length, "registry value")} added by hand.`) : null,
      plan.restart.length ? note("warn", h("b", {}, "Needs a restart: "), plan.restart.join("; "), ".") : null,
      plan.notes.map((n) => note("info", n)),
      h("div", { class: "row pol-actions" }, onEdit ? h("button", { class: "btn", type: "button", onclick: onEdit }, "Back") : null, h("span", { class: "spacer" }),
        h("button", { class: "btn primary", type: "button", id: "pol-apply", disabled: !!plan.problems.length || !!busy, onclick: onApply }, icon("check", 17), applyLabel)));
  }
  async function planOf(spec) {
    try { return await api("/api/directory/policies/plan", { spec }); } catch (e) { return { ok: false, problems: [e.message], changes: [], raw: [], restart: [], notes: [], account: null }; }
  }
  async function applyPolicy(spec, why) {
    const pw = await askAdmin(why);
    if (pw == null) return null;
    try {
      const r = await api("/api/directory/policies/apply", { admin_password: pw, spec });
      ov = r.overview;
      return r;
    } catch (e) { err(e); return null; }
  }
  const targetText = (mode, picked) => mode === "domain" ? `It will apply to every computer of the domain (${comps().length}) and to the people who sign in to them.` : `It will apply only to ${picked.length ? picked.join(", ") : "the computers you choose"}.`;
  const after = (done) => h("div", { class: "pol-done" }, icon("check", 26), h("div", {}, h("h3", {}, done.title), h("p", { class: "muted" }, "Computers pick up a new policy when they start, when someone signs in, and about every 90 minutes. On a Windows computer, “gpupdate /force” does it at once. Linux computers need Samba's policy client (samba-gpupdate)."),
    h("div", { class: "row" }, h("button", { class: "btn sm primary", type: "button", onclick: () => { done.again(); } }, "Make another"), h("button", { class: "btn sm", type: "button", onclick: () => { if (done.guid) { V.sel = ""; } sec.comps.scrollIntoView({ behavior: "smooth", block: "start" }); } }, "See what a computer gets"))));

  // ---- 1. the domain wizard ----------------------------------------------------------------------------------------------------------------------
  const STEPS = ["Choose", "Adjust", "Review and apply"];
  function steps(at) {
    return h("ol", { class: "pol-steps", "aria-label": "Steps" }, STEPS.map((s, i) => h("li", { class: `${i < at ? "done" : ""} ${i === at ? "now" : ""}`.trim(), "aria-current": i === at ? "step" : null }, h("span", { class: "no" }, i < at ? icon("check", 13) : String(i + 1)), h("b", {}, s))));
  }
  const domTemplates = () => cat.templates.filter((t) => t.target === "domain");
  function pickDomain(id) {
    const t = cat.tby[id];
    W.tid = id; W.plan = null; W.done = null;
    if (!t) { W.settings = {}; W.account = null; W.name = ""; return drawDomain(); }
    W.settings = Object.fromEntries(t.settings.map((s) => [s.id, s.value])); W.account = t.account ? clone(t.account) : null; W.name = t.settings.length ? t.title : "";
    drawDomain();
  }
  function drawDomain() {
    const s = sec.domain; clear(s);
    s.append(h("div", { class: "pol-head" }, h("span", { class: "pol-no" }, "1"), h("div", {}, h("h2", {}, "Directory Services Policy"), h("p", { class: "muted" }, "Pick a recommended policy for the whole domain, adjust it if you like, and apply it. A wizard takes you through it in three steps.")),
      tip("A policy for the whole domain applies to every computer that has joined it, and to the people who sign in to those computers. Use “Single computers” below when only some computers should get a policy.", "Directory Services Policy")));
    if (W.done) { s.append(after({ title: W.done, again: () => { W.done = null; W.step = 0; W.tid = ""; drawDomain(); } })); return; }
    s.append(steps(W.step));
    const t = cat.tby[W.tid];
    if (W.step === 0) {
      s.append(h("label", { class: "pol-lab", for: "pol-dom-select" }, "Recommended policy"), groupedSelect("pol-dom-select", domTemplates(), W.tid, pickDomain, "Choose a recommended policy…"),
        t ? descPanel(t) : h("div", { class: "pol-empty" }, icon("shield", 28), h("p", {}, "Choose a policy to see what it does and why it is recommended."), h("small", {}, `${domTemplates().length} policies, from a complete recommended baseline to single topics such as USB drives or Remote Desktop.`)),
        h("div", { class: "row pol-actions" }, h("span", { class: "spacer" }), h("button", { class: "btn primary", type: "button", id: "pol-dom-next", disabled: !t, onclick: () => { W.step = 1; drawDomain(); sec.domain.scrollIntoView({ block: "start" }); } }, "Next: adjust", icon("right", 17))));
      return;
    }
    if (W.step === 1) {
      const nm = h("input", { id: "pol-dom-name", class: "pol-text", maxlength: 64, value: W.name, "aria-label": "Policy name", oninput: (e) => { W.name = e.target.value; } });
      s.append(h("div", { class: "pol-grid2" }, h("div", { class: "field" }, h("label", { for: "pol-dom-name" }, "Name of this policy", tip("The name you will see in the list of policies, and the name Windows shows in its own Group Policy tools.", "Name")), nm),
        h("div", { class: "pol-target" }, icon("globe", 20), h("div", {}, h("b", {}, "Applies to the whole domain"), h("small", {}, `${plural(comps().length, "computer")} today, and every computer that joins later.`)))));
      if (W.account) s.append(accountCard(W.account, () => {}));
      const keys = Object.keys(W.settings);
      if (keys.length) {
        s.append(h("h3", { class: "pol-h3" }, "Settings in this policy"));
        s.append(h("div", { class: "pol-cards" }, keys.map((id) => settingCard(cat.by[id], W.settings[id], (v) => { W.settings[id] = v; drawDomain(); }, () => { delete W.settings[id]; drawDomain(); }, { always: true }))));
      }
      const addable = cat.settings.filter((x) => !(x.id in W.settings) && x.os !== "linux" || (t && t.os === "linux" && !(x.id in W.settings) && x.os === "linux"));
      s.append(h("div", { class: "pol-add" }, h("label", { for: "pol-dom-add" }, "Add another setting"),
        (() => { const sel = h("select", { id: "pol-dom-add", class: "pol-select sm", onchange: (e) => { const st = cat.by[e.target.value]; if (st) { W.settings[st.id] = st.default; drawDomain(); } } }, h("option", { value: "" }, "Choose a setting to add…"),
          cat.areas.map((a) => { const l = addable.filter((x) => x.area === a); return l.length ? h("optgroup", { label: a }, l.map((x) => h("option", { value: x.id }, x.title))) : null; })); return sel; })()));
      s.append(h("div", { class: "row pol-actions" }, h("button", { class: "btn", type: "button", onclick: () => { W.step = 0; drawDomain(); } }, "Back"), h("span", { class: "spacer" }),
        h("button", { class: "btn primary", type: "button", id: "pol-dom-review", onclick: async () => { if (!W.name.trim() && keys.length) return toast("Give the policy a name.", "error"); W.plan = null; W.step = 2; drawDomain(); W.plan = await planOf(specDomain()); if (!dead && W.step === 2) drawDomain(); } }, "Next: review", icon("right", 17))));
      return;
    }
    s.append(review(W.plan, targetText("domain", []), { applyLabel: "Apply to the whole domain", onEdit: () => { W.step = 1; drawDomain(); }, busy: W.busy, onApply: async () => {
      W.busy = true; drawDomain();
      const r = await applyPolicy(specDomain(), `Apply “${W.name || t.title}” to every computer of the domain.`);
      W.busy = false;
      if (r) { W.done = Object.keys(W.settings).length ? `“${W.name}” is in force for the whole domain.` : "The domain's password rules were changed."; W.step = 0; renderAll(); } else drawDomain();
    } }));
  }
  const specDomain = () => ({ name: W.name.trim(), description: (cat.tby[W.tid] || {}).blurb || "", template: W.tid, custom: false, settings: W.settings, raw: [], target: { mode: "domain", computers: [] }, account: W.account });
  /** The domain's password rules: the one part of a policy that is not a Group Policy object (Samba keeps it in the directory itself). */
  function accountCard(a, changed) {
    return h("div", { class: "pol-account" }, h("div", { class: "row" }, icon("key", 20), h("h3", {}, "Password rules for every account"), tip("These are the domain's own password and lock-out rules. They apply to every account of the domain at once and cannot be limited to some computers. They are the same rules as on the Directory tab.", "Password rules")),
      h("div", { class: "pol-pwgrid" }, PW_FIELDS.map(([k, l, u, lo, hi, hint]) => h("div", { class: "field" }, h("label", {}, l), h("div", { class: "row", style: { gap: "8px" } },
        h("input", { type: "number", class: "pol-num", min: lo, max: hi, value: a[k], "aria-label": l, onchange: (e) => { const v = Number(e.target.value); if (Number.isInteger(v) && v >= lo && v <= hi) { a[k] = v; changed(); } else { e.target.value = a[k]; toast(`Enter a whole number from ${lo} to ${hi}.`, "error"); } } }), h("span", { class: "muted" }, u)), h("div", { class: "hint" }, hint)))),
      h("label", { class: "pol-check" }, h("input", { type: "checkbox", checked: !!a.complexity, onchange: (e) => { a.complexity = e.target.checked; changed(); } }), h("span", {}, h("b", {}, "Require a mix of letters, numbers and symbols"), h("small", {}, "Length matters more, but this blocks the worst passwords."))));
  }
  /** One setting as a card: what it is, why, and its control. */
  function settingCard(st, value, set, remove, { always = false, studio = false, blocked = "" } = {}) {
    const isSet = value !== undefined;
    const body = !isSet ? (st.kind === "toggle" ? control(st, value, set, { unset: true })
      : h("button", { class: "btn sm", type: "button", disabled: !!blocked, title: blocked, onclick: () => set(st.default) }, icon("plus", 15), "Add to policy"))
      : h("div", { class: "pol-ctlrow" }, control(st, value, set, { unset: studio && st.kind === "toggle" }), remove ? h("button", { class: "icon-btn sm", type: "button", "aria-label": `Remove ${st.title}`, title: "Take this setting out of the policy", onclick: remove }, icon("x", 15)) : null);
    return h("div", { class: `pol-card ${isSet ? "on" : ""}`, "data-id": st.id, style: { "--a": AREA_COLOR[Math.max(0, cat.areas.indexOf(st.area)) % AREA_COLOR.length] } },
      h("div", { class: "pol-card-h" }, h("b", {}, st.title), h("div", { class: "pol-chips" }, st.scope === "user" ? h("span", { class: "chip ice", title: "Follows the person who signs in, not the computer" }, "Per person") : null,
        st.os === "linux" ? h("span", { class: "chip warn" }, "Linux only") : h("span", { class: "chip" }, "Windows only"), st.restart ? h("span", { class: "chip warn", title: "Needs a restart" }, "Restart") : null)),
      h("p", { class: "pol-help" }, st.help), st.note ? h("small", { class: "pol-small" }, st.note) : null,
      blocked && !isSet ? h("small", { class: "pol-small bad" }, blocked) : null, body);
  }

  // ---- 2. a policy for single computers ----------------------------------------------------------------------------------------------------------
  let mpick = null;
  const machTemplates = () => cat.templates.filter((t) => t.target === "machine");
  function drawMachine() {
    const s = sec.machine; clear(s); mpick = null;
    const t = cat.tby[M.tid];
    s.append(h("div", { class: "pol-head" }, h("span", { class: "pol-no" }, "2"), h("div", {}, h("h2", {}, "Individual Machine Policy"), h("p", { class: "muted" }, "Pick a recommended policy for particular computers: a kiosk, a server, an administrator's PC, a Linux server. Then choose which computers get it.")),
      tip("Only the computers you choose get this policy. The list of computers shows only those it can be applied to; the others are listed, greyed out, with the reason.", "Single computers")));
    if (M.done) { s.append(after({ title: M.done, again: () => { M.done = null; M.tid = ""; M.picked = []; M.name = ""; drawMachine(); } })); return; }
    s.append(h("label", { class: "pol-lab", for: "pol-mach-select" }, "Recommended policy"), groupedSelect("pol-mach-select", machTemplates(), M.tid, (id) => { M.tid = id; M.plan = null; const x = cat.tby[id]; M.picked = M.picked.filter((n) => { const c = comps().find((k) => k.name === n); return c && !templateFits(x ? x.os : "windows", c.kind); }); if (!M.touched) M.name = x ? x.title : ""; drawMachine(); refreshMachPlan(); }, "Choose a policy for single computers…"),
      t ? descPanel(t) : h("div", { class: "pol-empty" }, icon("monitor", 28), h("p", {}, "Choose a policy to see what it does, then choose the computers."), h("small", {}, `${machTemplates().length} policies for Windows PCs, servers and Linux computers.`)));
    if (!t) return;
    mpick = picker({ get: comps, reason: (c) => templateFits(t.os, c.kind), picked: M.picked, onChange: () => refreshMachPlan() });
    s.append(h("div", { class: "pol-grid2" }, h("div", { class: "field" }, h("label", {}, "Apply to these computers", tip("Computers of the domain that can use this policy. A Windows-only policy cannot be applied to a Linux computer, and a Linux-only policy cannot be applied to a Windows computer: those are shown greyed out.", "Apply to")), mpick.el),
      h("div", { class: "field" }, h("label", { for: "pol-mach-name" }, "Name of this policy"), h("input", { id: "pol-mach-name", class: "pol-text", maxlength: 64, value: M.name, oninput: (e) => { M.name = e.target.value; M.touched = true; } }))));
    const compat = comps().filter((c) => !templateFits(t.os, c.kind));
    if (!compat.length) s.append(note("warn", comps().length ? `No computer of the domain can use this policy: it is for ${WORKS[t.os][0]}.` : "No computer has joined the domain yet. Join a computer first (the Directory tab has the steps)."));
    s.append(h("div", { class: "pol-actions row" }, h("button", { class: "btn", type: "button", onclick: () => loadInStudio({ values: Object.fromEntries(t.settings.map((x) => [x.id, x.value])), name: t.title, desc: t.blurb, template: t.id, mode: "machines", picked: M.picked.slice() }) }, icon("sliders", 16), "Adjust in the custom studio"), h("span", { class: "spacer" })));
    const box = h("div", { id: "pol-mach-review" });
    s.append(box);
    M.box = box; drawMachReview();
  }
  const specMach = () => ({ name: M.name.trim(), description: (cat.tby[M.tid] || {}).blurb || "", template: M.tid, custom: false, settings: Object.fromEntries((cat.tby[M.tid] || { settings: [] }).settings.map((x) => [x.id, x.value])), raw: [], target: { mode: "machines", computers: M.picked }, account: null });
  let mseq = 0;
  async function refreshMachPlan() {
    const n = ++mseq;
    M.plan = null;
    if (!M.picked.length || !M.tid) return drawMachReview();
    drawMachReview();
    const p = await planOf(specMach());
    if (n === mseq && !dead) { M.plan = p; drawMachReview(); }
  }
  function drawMachReview() {
    const box = M.box; if (!box || !box.isConnected) return;
    clear(box);
    if (!M.picked.length) return box.append(h("p", { class: "muted pol-hint" }, "Choose at least one computer to see the review."));
    box.append(review(M.plan, targetText("machines", M.picked), { applyLabel: `Apply to ${plural(M.picked.length, "computer")}`, busy: M.busy, onApply: async () => {
      if (!M.name.trim()) return toast("Give the policy a name.", "error");
      M.busy = true; drawMachReview();
      const r = await applyPolicy(specMach(), `Apply “${M.name}” to ${M.picked.join(", ")}.`);
      M.busy = false;
      if (r) { M.done = `“${M.name}” is in force on ${plural(M.picked.length, "computer")}.`; M.picked = []; M.plan = null; M.touched = false; renderAll(); } else drawMachReview();
    } }));
  }

  // ---- 3. the custom studio --------------------------------------------------------------------------------------------------------------------------
  let cpick = null, cardsBox = null, basketBox = null;
  function loadInStudio(p) {
    Object.assign(C, { name: "", desc: "", values: {}, raw: [], admx: {}, mode: "domain", picked: [], q: "", area: "All", guid: "", libId: "", template: "", plan: null, done: null, review: false }, p);
    drawCustom();
    sec.custom.scrollIntoView({ behavior: "smooth", block: "start" });
  }
  function drawCustom() {
    const s = sec.custom; clear(s); cpick = null;
    s.append(h("div", { class: "pol-head" }, h("span", { class: "pol-no" }, "3"), h("div", {}, h("h2", {}, "Custom policy studio"), h("p", { class: "muted" }, "Build your own policy: search for what you want to control, switch it on or off, name the policy, and send it to the whole domain or to single computers. Save it to the library to use again.")),
      tip("This is the do-it-yourself way: a friendlier version of Windows' Group Policy editor. Each card is one setting. Anything you do not touch is left as it is.", "Custom policy studio")));
    if (C.done) { s.append(after({ title: C.done, again: () => { C.done = null; drawCustom(); } })); return; }
    // start from
    const lib = ov.library, tm = cat.templates;
    const from = h("select", { id: "pol-from", class: "pol-select sm", "aria-label": "Start from" }, h("option", { value: "" }, "Start from a saved or ready-made policy…"),
      lib.length ? h("optgroup", { label: "Your saved policies" }, lib.map((l) => h("option", { value: "lib:" + l.id }, l.name))) : null,
      h("optgroup", { label: "Ready-made policies" }, tm.filter((t) => t.settings.length).map((t) => h("option", { value: "tpl:" + t.id }, t.title))));
    from.addEventListener("change", () => {
      const [k, id] = from.value.split(/:(.*)/);
      if (k === "lib") { const l = lib.find((x) => x.id === id); if (l) loadInStudio({ name: l.name, desc: l.description, values: clone(l.settings), raw: clone(l.raw), admx: clone(l.admx || {}), libId: l.id, src: Object.keys(l.admx || {}).length && !Object.keys(l.settings).length ? "win" : "rec" }); }
      if (k === "tpl") { const t = cat.tby[id]; if (t) loadInStudio({ name: t.title, desc: t.blurb, values: Object.fromEntries(t.settings.map((x) => [x.id, x.value])), template: t.id, mode: t.target === "machine" ? "machines" : "domain" }); }
    });
    s.append(h("div", { class: "row pol-from" }, h("div", { style: { flex: 1, minWidth: "240px" } }, from), C.guid ? h("span", { class: "chip lit" }, icon("sliders", 13), "Editing a policy in force") : null,
      h("button", { class: "btn sm ghost", type: "button", onclick: () => loadInStudio({}) }, icon("x", 14), "Start again")));
    cardsBox = h("div", { class: "pol-cards pol-scroll", tabindex: "0", role: "region", "aria-label": "Settings you can add" });
    basketBox = h("div", { class: "pol-basket" });
    const q = h("input", { id: "pol-q", class: "pol-search", type: "search", placeholder: "Search settings: firewall, USB, password, update…", value: C.q, "aria-label": "Search settings", oninput: (e) => { C.q = e.target.value; drawCards(); } });
    const areas = ["All"].concat(cat.areas);
    const chips = h("div", { class: "pol-areas", role: "group", "aria-label": "Areas" });
    const drawChips = () => { clear(chips).append(areas.map((a) => { const n = a === "All" ? Object.keys(C.values).length : Object.keys(C.values).filter((id) => cat.by[id] && cat.by[id].area === a).length; return h("button", { type: "button", class: "pol-areachip", "aria-pressed": String(C.area === a), onclick: () => { C.area = a; drawChips(); drawCards(); } }, a === "All" ? null : areaDot(a), a, n ? h("span", { class: "cnt" }, String(n)) : null); })); };
    drawChips(); C.drawChips = drawChips;
    const recBox = h("div", { class: "pol-rec" }, h("div", { class: "pol-searchrow" }, icon("search", 18), q), chips, cardsBox);
    const tplHost = h("div", { class: "pol-tplhost" });
    const winCount = h("span", { class: "cnt" });
    const setCount = () => { winCount.textContent = ov.templates && ov.templates.imported ? ov.templates.count.toLocaleString() : "import"; };
    tb = templateBrowser({ C, T: TB, status: () => ov.templates, onStatus: (st) => { ov.templates = st; setCount(); }, err, changed: (light) => { C.plan = null; C.review = false; if (light) drawBasketBody(); else drawBasket(); } });
    tplHost.append(tb.el);
    setCount();
    const src = h("div", { class: "seg pol-seg pol-src", role: "group", "aria-label": "Where the settings come from" }, [["rec", "Recommended settings"], ["win", "All Windows policies"]].map(([k, l]) =>
      h("button", { type: "button", id: `pol-src-${k}`, "aria-pressed": String(C.src === k), onclick: () => { C.src = k; showSrc(); } }, l, k === "win" ? winCount : h("span", { class: "cnt" }, String(cat.settings.length)))));
    const showSrc = () => { recBox.hidden = C.src !== "rec"; tplHost.hidden = C.src !== "win"; for (const b of src.children) b.setAttribute("aria-pressed", String(b.id === `pol-src-${C.src}`)); if (C.src === "win") tb.show(); };
    s.append(h("div", { class: "pol-studio" }, h("div", { class: "pol-browser" }, src, recBox, tplHost), basketBox));
    showSrc(); drawCards(); drawBasket();
  }
  function drawCards() {
    if (!cardsBox || !cardsBox.isConnected) return;
    const q = C.q.trim().toLowerCase();
    const list = cat.settings.filter((st) => (C.area === "All" || st.area === C.area) && (!q || `${st.title} ${st.help} ${st.area}`.toLowerCase().includes(q)));
    clear(cardsBox);
    if (!list.length) return cardsBox.append(h("div", { class: "pol-empty" }, icon("search", 26), h("p", {}, "No setting matches that."), h("small", {}, "Try another word, or choose All areas.")));
    for (const st of list) {
      const blocked = C.mode === "machines" && st.scope === "user" ? "Follows the person, so it cannot be limited to chosen computers. Switch to “Whole domain”." : "";
      cardsBox.append(settingCard(st, C.values[st.id], (v) => { if (v === undefined) delete C.values[st.id]; else C.values[st.id] = v; C.plan = null; C.review = false; drawCards(); drawBasket(); C.drawChips && C.drawChips(); }, () => { delete C.values[st.id]; C.plan = null; C.review = false; drawCards(); drawBasket(); C.drawChips && C.drawChips(); }, { studio: true, blocked }));
    }
  }
  const specCustom = () => ({ guid: C.guid, name: C.name.trim(), description: C.desc.trim(), template: C.template, custom: true, settings: C.values, raw: C.raw, admx: C.admx, target: { mode: C.mode, computers: C.picked }, account: null });
  const admxIds = () => Object.keys(C.admx);
  const admxLabel = (e) => e.state === "enabled" ? "Enabled" + (Object.keys(e.values || {}).length ? ` · ${plural(Object.keys(e.values).length, "value")} set` : "") : "Disabled";
  function drawBasket() {
    const b = basketBox; if (!b || !b.isConnected) return;
    clear(b);
    const ids = Object.keys(C.values), n = ids.length + C.raw.length + admxIds().length;
    cpick = picker({ get: comps, reason: (c) => settingsFit(cat, C.values, C.raw, c.kind, admxIds().length), picked: C.picked, onChange: () => { C.plan = null; C.review = false; drawBasketBody(); } });
    b.append(h("div", { class: "pol-basket-h" }, icon("sliders", 20), h("h3", {}, C.guid ? "Edit this policy" : "Your policy"), h("span", { class: "chip" }, plural(n, "setting"))),
      h("div", { class: "field" }, h("label", { for: "pol-c-name" }, "Name", tip("A short name to tell this policy from the others. Windows shows it in its own Group Policy tools too.", "Name")), h("input", { id: "pol-c-name", class: "pol-text", maxlength: 64, value: C.name, placeholder: "For example: Front desk lock-down", oninput: (e) => { C.name = e.target.value; } })),
      h("div", { class: "field" }, h("label", { for: "pol-c-desc" }, "Note (optional)"), h("input", { id: "pol-c-desc", class: "pol-text", maxlength: 400, value: C.desc, placeholder: "What it is for", oninput: (e) => { C.desc = e.target.value; } })),
      h("div", { class: "field" }, h("label", {}, "Apply to"), h("div", { class: "seg pol-seg", role: "group", "aria-label": "Apply to" }, [["domain", "Whole domain"], ["machines", "Chosen computers"]].map(([k, l]) => h("button", { type: "button", "aria-pressed": String(C.mode === k), id: `pol-c-${k}`, onclick: () => { C.mode = k; C.plan = null; C.review = false; drawCards(); drawBasket(); } }, l)))),
      C.mode === "machines" ? h("div", { class: "field" }, cpick.el) : null);
    basketBody = h("div", {});
    b.append(basketBody);
    drawBasketBody();
  }
  let basketBody = null;
  function drawBasketBody() {
    const b = basketBody; if (!b || !b.isConnected) return;
    clear(b);
    const ids = Object.keys(C.values).sort((x, y) => cat.areas.indexOf(cat.by[x].area) - cat.areas.indexOf(cat.by[y].area));
    b.append(h("h4", { class: "pol-h4" }, "Settings in this policy"),
      ids.length || C.raw.length || admxIds().length ? h("ul", { class: "pol-list sm" }, ids.map((id) => { const st = cat.by[id]; return h("li", {}, areaDot(st.area), h("span", {}, h("b", {}, st.title), h("small", {}, valueText(st, C.values[id]))),
        h("button", { class: "icon-btn sm", type: "button", "aria-label": `Remove ${st.title}`, onclick: () => { delete C.values[id]; C.plan = null; C.review = false; drawCards(); drawBasket(); C.drawChips && C.drawChips(); } }, icon("x", 14))); })
        .concat(C.raw.map((r, i) => h("li", {}, h("span", { class: "pol-dot", style: { background: "var(--faint)" } }), h("span", {}, h("b", {}, r.name), h("small", {}, `${r.scope === "user" ? "Person" : "Computer"} · ${r.key} = ${Array.isArray(r.data) ? r.data.join(", ") : r.data}`)),
          h("button", { class: "icon-btn sm", type: "button", "aria-label": `Remove ${r.name}`, onclick: () => { C.raw.splice(i, 1); C.plan = null; C.review = false; drawBasket(); } }, icon("x", 14)))))
        .concat(admxIds().sort().map((pid) => { const inf = INFO.get(pid) || { title: pid, path: "" }; return h("li", { "data-admx": pid }, h("span", { class: "pol-dot", style: { background: "var(--ice)" } }), h("span", {}, h("b", {}, inf.title), h("small", {}, `${admxLabel(C.admx[pid])}${inf.path ? " · " + inf.path : ""}`)),
          h("button", { class: "icon-btn sm", type: "button", "aria-label": `Remove ${inf.title}`, onclick: () => { delete C.admx[pid]; C.plan = null; C.review = false; drawBasket(); if (tb) tb.refresh(); } }, icon("x", 14))); })))
        : h("p", { class: "muted pol-hint" }, "Nothing yet. Add settings from the cards on the left."),
      h("button", { class: "btn sm", type: "button", id: "pol-raw", onclick: rawDialog }, icon("plus", 15), "Add a registry value (advanced)"));
    if (C.mode === "machines" && (ids.some((id) => cat.by[id].scope === "user") || admxIds().some((p) => p.endsWith("@u")))) b.append(note("warn", "Some settings follow the person, not the computer, so they cannot be limited to chosen computers. Remove them or choose “Whole domain”."));
    if (C.review) {
      b.append(review(C.plan, targetText(C.mode, C.picked), { applyLabel: C.guid ? "Save changes" : "Apply policy", busy: C.busy, onEdit: () => { C.review = false; drawBasketBody(); }, onApply: async () => {
        C.busy = true; drawBasketBody();
        const r = await applyPolicy(specCustom(), C.guid ? `Save the changes to “${C.name}”.` : `Apply “${C.name}” to ${C.mode === "domain" ? "every computer of the domain" : C.picked.join(", ")}.`);
        C.busy = false;
        if (r) { const nm = C.name; C.done = C.guid ? `“${nm}” was updated.` : `“${nm}” is in force${C.mode === "domain" ? " for the whole domain" : ` on ${plural(C.picked.length, "computer")}`}.`; Object.assign(C, { values: {}, raw: [], admx: {}, picked: [], guid: "", libId: "", template: "", name: "", desc: "", plan: null, review: false }); renderAll(); } else drawBasketBody();
      } }));
    } else {
      b.append(h("div", { class: "row pol-actions" }, h("button", { class: "btn", type: "button", id: "pol-save", onclick: saveToLibrary, title: "Keep this policy in your library to use again" }, icon("folder", 16), "Save for later"), h("span", { class: "spacer" }),
        h("button", { class: "btn primary", type: "button", id: "pol-c-review", onclick: async () => {
          if (!C.name.trim()) return toast("Give the policy a name.", "error");
          if (C.mode === "machines" && !C.picked.length) return toast("Choose at least one computer.", "error");
          if (!Object.keys(C.values).length && !C.raw.length && !admxIds().length) return toast("Add at least one setting.", "error");
          C.plan = null; C.review = true; drawBasketBody();
          C.plan = await planOf(specCustom()); if (!dead && C.review) drawBasketBody();
        } }, "Review", icon("right", 17))));
    }
    if (ov.library.length) {
      b.append(h("h4", { class: "pol-h4" }, "Your library"), h("ul", { class: "pol-lib" }, ov.library.map((l) => h("li", {}, h("div", {}, h("b", {}, l.name), h("small", {}, `${plural(Object.keys(l.settings).length + l.raw.length + Object.keys(l.admx || {}).length, "setting")}${l.description ? " · " + l.description : ""}`)),
        h("button", { class: "btn sm", type: "button", onclick: () => openSaved(l) }, "Open"),
        h("button", { class: "icon-btn sm", type: "button", "aria-label": `Delete ${l.name} from the library`, onclick: async () => { if (!(await confirmDialog({ title: "Delete from the library?", message: `“${l.name}” is removed from your saved policies. Policies already in force are not touched.`, confirm: "Delete", danger: true }))) return; try { const r = await api("/api/directory/policies/library/delete", { id: l.id }); ov.library = r.library; drawBasketBody(); } catch (e) { err(e); } } }, icon("trash", 14)))))); }
  }
  function openSaved(l) {
    loadInStudio({ name: l.name, desc: l.description, values: clone(l.settings), raw: clone(l.raw), admx: clone(l.admx || {}), libId: l.id });
    if (tb) tb.know(Object.keys(l.admx || {})).then(() => { if (!dead) drawBasketBody(); });
  }
  async function saveToLibrary() {
    if (!C.name.trim()) return toast("Give the policy a name first.", "error");
    if (!Object.keys(C.values).length && !C.raw.length && !admxIds().length) return toast("Add at least one setting first.", "error");
    try {
      const r = await api("/api/directory/policies/library", { name: C.name.trim(), description: C.desc.trim(), settings: C.values, raw: C.raw, admx: C.admx, id: C.libId });
      ov.library = r.library; C.libId = (r.library.find((x) => x.name.toLowerCase() === C.name.trim().toLowerCase()) || {}).id || C.libId;
      toast(`“${C.name.trim()}” is saved in your library.`, "ok"); drawBasketBody(); drawCustom_from();
    } catch (e) { err(e); }
  }
  function drawCustom_from() { const sel = document.getElementById("pol-from"); if (sel) { /* the list of saved policies is read again the next time the studio is drawn */ } }
  function rawDialog() {
    const scope = h("select", { class: "pol-select sm", id: "raw-scope", "aria-label": "Applies to" }, h("option", { value: "machine" }, "The computer (HKEY_LOCAL_MACHINE)"), h("option", { value: "user" }, "The person (HKEY_CURRENT_USER)"));
    const key = h("input", { class: "pol-text", id: "raw-key", placeholder: "Software\\Policies\\Contoso\\App", "aria-label": "Key" });
    const nm = h("input", { class: "pol-text", id: "raw-name", placeholder: "ValueName", "aria-label": "Value name" });
    const typ = h("select", { class: "pol-select sm", id: "raw-type", "aria-label": "Type" }, [["dword", "Number (DWORD)"], ["sz", "Text (String)"], ["expand", "Text with variables (Expandable string)"], ["multi", "List of texts (one per line)"]].map(([v, l]) => h("option", { value: v }, l)));
    const data = h("textarea", { class: "pol-text", id: "raw-data", rows: 3, "aria-label": "Value" });
    const m = modal({ title: "Add a registry value", wide: true, body: [h("p", { class: "muted" }, "For a setting that is not in the cards. Write the key without HKEY_LOCAL_MACHINE or HKEY_CURRENT_USER in front. Windows' own policies live under Software\\Policies."),
      h("div", { class: "stack", style: { gap: "10px" } }, h("div", { class: "field" }, h("label", {}, "Applies to"), scope), h("div", { class: "field" }, h("label", {}, "Key"), key), h("div", { class: "field" }, h("label", {}, "Value name"), nm), h("div", { class: "field" }, h("label", {}, "Type"), typ), h("div", { class: "field" }, h("label", {}, "Value"), data))],
      actions: [{ label: "Cancel", kind: "ghost", close: true }, { label: "Add", kind: "primary", close: false, onclick: () => {
        const e = { scope: scope.value, key: key.value.trim(), name: nm.value.trim(), type: typ.value, data: typ.value === "dword" ? Number(data.value) : typ.value === "multi" ? data.value.split("\n").filter(Boolean) : data.value };
        if (!e.key || !e.name) return toast("Give the key and the value name.", "error"), false;
        if (typ.value === "dword" && (!Number.isInteger(e.data) || e.data < 0 || e.data > 4294967295)) return toast("A number type needs a whole number from 0 to 4294967295.", "error"), false;
        C.raw.push(e); C.plan = null; C.review = false; drawBasket(); m.close("ok"); return false;
      } }] });
  }

  // ---- 4. the computers and what each ends up with ---------------------------------------------------------------------------------------------------
  function reach(c) {
    return ov.policies.filter((p) => p.enabled && !p.builtin && (p.applies.all || p.applies.names.some((n) => n.toLowerCase() === c.name.toLowerCase()))).length;
  }
  function drawComps() {
    const s = sec.comps; clear(s);
    s.append(h("div", { class: "pol-head" }, h("span", { class: "pol-no" }, "4"), h("div", {}, h("h2", {}, "Computers and their effective policy"), h("p", { class: "muted" }, "Choose a computer to see exactly what it ends up with: which policies reach it, which one wins for each setting, and what cannot be applied to it.")),
      tip("Several policies can reach one computer. They are applied from the weakest to the strongest, and the strongest one that sets something wins. This shows the result.", "Effective policy")));
    if (!comps().length) { s.append(h("div", { class: "pol-empty" }, icon("monitor", 28), h("p", {}, "No computer has joined the domain yet."), h("small", {}, "When a Windows or Linux computer joins, it appears here."))); return; }
    s.append(h("div", { class: "pol-comps", role: "list" }, comps().map((c) => h("button", { class: `pol-comp ${V.sel === c.name ? "on" : ""}`, type: "button", role: "listitem", "aria-pressed": String(V.sel === c.name), "data-name": c.name, onclick: () => selectComputer(c.name) },
      icon(KIND_ICON[c.kind] || "monitor", 22), h("span", { class: "pol-comp-t" }, h("b", {}, c.name), h("small", {}, c.os || c.kind_label), h("span", { class: `chip ${c.kind === "linux" ? "warn" : ""}` }, c.kind_label)),
      ov.needs_update ? null : h("span", { class: "pol-count", title: "Policies that reach this computer" }, String(reach(c)))))));
    const box = h("div", { class: "pol-eff", id: "pol-eff", "aria-live": "polite" });
    s.append(box); V.box = box; drawEff();
  }
  async function selectComputer(name) {
    V.sel = name; V.eff = null; V.err = ""; V.busy = true;
    drawComps();
    try { V.eff = await api("/api/directory/policies/effective?computer=" + encodeURIComponent(name)); } catch (e) { V.err = e.message; }
    V.busy = false;
    if (!dead) drawComps();
  }
  function drawEff() {
    const b = V.box; if (!b) return;
    clear(b);
    if (!V.sel) return b.append(h("p", { class: "muted pol-hint" }, "Choose a computer above."));
    if (V.busy) return b.append(h("p", { class: "muted" }, "Working it out…"));
    if (V.err) return b.append(note("warn", V.err));
    const e = V.eff; if (!e) return;
    const byArea = {};
    for (const x of e.settings) (byArea[x.area] = byArea[x.area] || []).push(x);
    b.append(h("div", { class: "pol-eff-h" }, icon(KIND_ICON[e.computer.kind] || "monitor", 24), h("div", {}, h("h3", {}, `What ${e.computer.name} gets`), h("small", {}, `${e.computer.os || "Operating system not reported"} · ${e.computer.kind_label}`))),
      h("div", { class: "pol-chain" }, h("b", {}, "Policies that reach it, weakest first: "), e.policies.length ? e.policies.map((p, i) => h("span", { class: "pol-link" }, h("span", { class: "chip ice" }, `${i + 1}. ${p.name}`), i < e.policies.length - 1 ? icon("right", 14) : null)) : h("span", { class: "muted" }, "none")),
      e.skipped.length ? h("p", { class: "pol-skipped" }, h("b", {}, "Not reaching it: "), e.skipped.map((x) => `${x.name} (${x.why.toLowerCase()})`).join("; ")) : null,
      e.settings.length || e.raw.length ? null : note("info", "No policy sets anything for this computer. It uses its own settings."));
    for (const a of cat.areas.concat(Object.keys(byArea).filter((x) => !cat.areas.includes(x)).sort())) {
      if (!byArea[a]) continue;
      b.append(h("div", { class: "pol-eff-area" }, h("h4", {}, areaDot(a), a), h("ul", { class: "pol-eff-list" }, byArea[a].map((x) => h("li", { "data-id": x.id }, h("div", { class: "pol-eff-main" }, h("b", {}, x.title), h("small", {}, x.help || (x.id.startsWith("admx:") ? "A Windows policy setting" : ""))),
        h("div", { class: "pol-eff-val" }, h("span", { class: `chip ${x.value === "disabled" ? "warn" : "ok"}` }, x.label), h("span", { class: "pol-by", title: x.overridden.length ? "Overrides: " + x.overridden.map((o) => `${o.by} (${o.label})`).join("; ") : "" }, "from ", h("b", {}, x.by), x.overridden.length ? h("span", { class: "chip warn sm" }, `overrides ${x.overridden.length}`) : null),
          x.scope === "user" ? h("small", {}, "For the people who sign in") : null, x.restart ? h("small", {}, "Needs a restart") : null))))));
    }
    if (e.raw.length) b.append(h("div", { class: "pol-eff-area" }, h("h4", {}, "Registry values added by hand"), h("ul", { class: "pol-eff-list" }, e.raw.map((r) => h("li", {}, h("div", { class: "pol-eff-main" }, h("b", {}, r.name), h("small", {}, `${r.key}`)), h("div", { class: "pol-eff-val" }, h("span", { class: "chip" }, Array.isArray(r.data) ? r.data.join(", ") : String(r.data)), h("span", { class: "pol-by" }, "from ", h("b", {}, r.by))))))));
    if (e.not_applicable.length) b.append(h("details", { class: "pol-eff-area na", open: e.not_applicable.length <= 6 }, h("summary", {}, icon("x", 16), `Cannot be applied to this computer (${e.not_applicable.length})`, h("small", {}, "Settings of policies that reach it but are made for another kind of computer. Show or hide")), h("ul", { class: "pol-eff-list" }, e.not_applicable.map((x) => h("li", {}, h("div", { class: "pol-eff-main" }, h("b", {}, x.title), h("small", {}, x.why)), h("div", { class: "pol-eff-val" }, h("span", { class: "chip bad" }, x.label), h("span", { class: "pol-by" }, "from ", h("b", {}, x.by))))))));
    if (e.account) b.append(h("div", { class: "pol-eff-area" }, h("h4", {}, icon("key", 16), "Password rules of the domain"), h("p", { class: "muted" }, `At least ${e.account.min_len} characters · remembers ${e.account.history} passwords · locks for ${e.account.lock_minutes} min after ${e.account.lock_threshold || "no"} wrong tries${e.account.max_age ? ` · new password every ${e.account.max_age} days` : ""}. ${e.account_note}`)));
    e.notes.forEach((n) => b.append(note("info", n)));
  }

  // ---- policies in force -----------------------------------------------------------------------------------------------------------------------------
  function editPolicy(p) {
    for (const a of p.admx || []) INFO.set(a.id, { title: a.title, path: a.path });
    loadInStudio({ guid: p.guid, name: p.name, desc: p.description || "", values: clone(p.values), raw: clone(p.raw).map(({ friendly, ...e }) => e), admx: Object.fromEntries((p.admx || []).map((a) => [a.id, { state: a.state, values: clone(a.values || {}) }])),
      template: p.template, mode: p.mode === "domain" ? "domain" : "machines", picked: p.applies.names.slice(), src: (p.admx || []).length && !Object.keys(p.values).length ? "win" : "rec" });
  }
  function drawForce() {
    const s = sec.force; clear(s);
    s.append(h("div", { class: "pol-head" }, h("span", { class: "pol-no" }, "5"), h("div", {}, h("h2", {}, "Policies in force"), h("p", { class: "muted" }, "Every policy of the domain, strongest first: when two policies set the same thing, the one higher in the list wins.")),
      tip("The built-in Default Domain Policy comes with the directory and stays where it is. Policies made here can be switched off, edited, moved and deleted. Policies made with other tools are shown and can be switched off or deleted, but not edited here.", "Policies in force")));
    if (ov.needs_update || ov.offline) { s.append(h("p", { class: "muted pol-hint" }, ov.offline || "The list appears once the directory server has been updated.")); return; }
    const by = Object.fromEntries(ov.policies.map((p) => [p.guid, p]));
    const order = ov.strongest_first.map((g) => by[g]).filter(Boolean).concat(ov.policies.filter((p) => !p.linked && !ov.strongest_first.includes(p.guid)));
    const mine = order.filter((p) => !p.builtin);
    if (!mine.length) s.append(h("div", { class: "pol-empty" }, icon("shield", 28), h("p", {}, "No policy of yours is in force yet."), h("small", {}, "Choose one in step 1 or 2 above.")));
    const move = async (p, d) => {
      const ids = mine.map((x) => x.guid); const i = ids.indexOf(p.guid); const j = i + d; if (j < 0 || j >= ids.length) return;
      [ids[i], ids[j]] = [ids[j], ids[i]];
      const pw = await askAdmin(`Change the order of the policies: “${p.name}” moves ${d < 0 ? "up (stronger)" : "down (weaker)"}.`); if (pw == null) return;
      try { ov = await api("/api/directory/policies/order", { admin_password: pw, guids: ids }); renderAll(); } catch (e) { err(e); }
    };
    const list = h("ol", { class: "pol-force" });
    order.forEach((p) => {
      const idx = mine.indexOf(p);
      const open = !!F.open[p.guid];
      const dcOnly = p.builtin && p.guid.toUpperCase() === "6AC1786C-016F-11D2-945F-00C04FB984F9";
      const where = dcOnly ? "Domain controllers" : p.builtin ? "Whole domain" : p.mode === "domain" ? "Whole domain" : p.applies.names.length > 2 ? `${p.applies.names.slice(0, 2).join(", ")} +${p.applies.names.length - 2}` : p.applies.names.join(", ") || "No computers";
      const kind = p.builtin ? ["Built-in", ""] : !p.managed ? ["Made outside Yado One", "warn"] : p.kind === "template" ? ["Ready-made", "ice"] : ["Custom", "admin"];
      list.append(h("li", { class: `pol-pol ${p.enabled || dcOnly ? "" : "off"}`, "data-guid": p.guid },
        h("div", { class: "pol-pol-h" }, h("span", { class: "pol-rank" }, p.builtin ? icon("lock", 14) : String(idx + 1)),
          h("div", { class: "pol-pol-t" }, h("b", {}, p.name), h("small", {}, p.builtin ? "Comes with the directory" : p.description || p.template_title || (p.empty ? "No settings in it" : plural(p.settings.length + p.raw.length + (p.admx || []).length, "setting")))),
          h("div", { class: "pol-chips" }, h("span", { class: `chip ${kind[1]}` }, kind[0]), h("span", { class: "chip" }, icon(p.mode === "domain" || p.builtin ? "globe" : "monitor", 13), where), dcOnly ? null : h("span", { class: `chip ${p.enabled ? "ok" : "bad"}` }, p.enabled ? "In force" : "Switched off")),
          p.builtin ? null : h("div", { class: "pol-pol-a" },
            h("button", { class: "icon-btn sm", type: "button", "aria-label": `Move ${p.name} up`, title: "Stronger", disabled: idx === 0, onclick: () => move(p, -1) }, icon("up", 15)),
            h("button", { class: "icon-btn sm", type: "button", "aria-label": `Move ${p.name} down`, title: "Weaker", disabled: idx === mine.length - 1, onclick: () => move(p, 1) }, icon("down", 15)),
            h("button", { class: "btn sm", type: "button", "aria-expanded": String(open), onclick: () => { F.open[p.guid] = !open; drawForce(); } }, open ? "Hide" : "Details"),
            p.managed ? h("button", { class: "btn sm", type: "button", onclick: () => editPolicy(p) }, icon("sliders", 14), "Edit") : null,
            h("button", { class: "btn sm", type: "button", onclick: async () => { const pw = await askAdmin(`${p.enabled ? "Switch off" : "Switch on"} the policy “${p.name}”.`); if (pw == null) return; try { ov = await api("/api/directory/policies/state", { admin_password: pw, guid: p.guid, enabled: !p.enabled }); renderAll(); toast(p.enabled ? "Switched off." : "Switched on.", "ok"); } catch (e) { err(e); } } }, p.enabled ? "Switch off" : "Switch on"),
            h("button", { class: "icon-btn sm", type: "button", "aria-label": `Delete ${p.name}`, title: "Delete this policy", onclick: async () => {
              if (!(await confirmDialog({ title: "Delete this policy?", message: `“${p.name}” stops applying and is removed from the directory. Settings that Windows keeps after a policy is removed stay on the computers until you set the opposite choice.`, confirm: "Delete", danger: true }))) return;
              const pw = await askAdmin(`Delete the policy “${p.name}”.`); if (pw == null) return;
              try { ov = await api("/api/directory/policies/delete", { admin_password: pw, guid: p.guid }); renderAll(); toast("The policy was deleted.", "ok"); } catch (e) { err(e); } } }, icon("trash", 15))) ),
        open ? h("div", { class: "pol-pol-d" }, p.unreadable ? note("warn", "The policy's files could not be read.") : null, p.settings.length ? h("ul", { class: "pol-list sm" }, p.settings.map((x) => h("li", {}, areaDot(x.area), h("span", {}, h("b", {}, x.title), h("small", {}, x.label))))) : null,
          (p.admx || []).length ? h("ul", { class: "pol-list sm" }, p.admx.map((x) => h("li", {}, h("span", { class: "pol-dot", style: { background: "var(--ice)" } }), h("span", {}, h("b", {}, x.title), h("small", {}, `${x.label}${x.path ? " · " + x.path : ""}`))))) : null,
          p.raw.length ? h("ul", { class: "pol-list sm" }, p.raw.map((r) => h("li", {}, h("span", { class: "pol-dot", style: { background: "var(--faint)" } }), h("span", {}, h("b", {}, r.friendly || r.name), h("small", {}, `${r.key}${r.friendly ? "\\" + r.name : ""} = ${Array.isArray(r.data) ? r.data.join(", ") : r.data}`))))) : null,
          !p.settings.length && !p.raw.length && !(p.admx || []).length && !p.unreadable ? h("p", { class: "muted" }, p.builtin ? "This built-in policy sets nothing of its own here." : "This policy sets nothing that Yado One can show.") : null,
          p.account ? h("p", { class: "muted" }, "Also changed the domain's password rules when it was applied.") : null) : null));
    });
    s.append(list);
  }

  start();
  return { destroy() { dead = true; closers.forEach((f) => f()); }, refresh: reload };
}
