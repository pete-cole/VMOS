// Web filtering: profiles that block categories of websites by name, with allowed and blocked lists, safe search, and a schedule; the lists they use; a checker.
import { h, icon, toast, confirmDialog, modal, clear, ago } from "../dom.js";
import { api } from "../api.js";
import { change, send, field, input, sel, check, note } from "./netkit.js";
import { section, empty, whoText, whoItems } from "./netservices.js";

const sizeText = (b) => (b >= 1e6 ? `${(b / 1e6).toFixed(1)} MB` : `${Math.max(1, Math.round(b / 1e3))} kB`);
const countText = (n) => (n >= 1e6 ? `${(n / 1e6).toFixed(1)} million` : n >= 1e3 ? `${Math.round(n / 1e3)} thousand` : String(n));
const lines = (t) => [...new Set(t.split(/[\s,;]+/).map((x) => x.trim().toLowerCase()).filter(Boolean))];

export function mount(app) {
  const { cx } = app, pol = cx.pol, body = h("div", { class: "stack", style: { gap: "20px" } });
  let data = null, timer = null, dead = false;
  const intro = note("info", h("b", {}, "How web filtering works. "), "A machine asks for a website by name before it connects. For a machine under a profile, Yado One answers blocked names with a dead address, so the page never loads. ",
    "It checks names only: it cannot see inside encrypted pages, block one page of a site, or stop someone who uses a VPN, a proxy site or a web address that is just numbers. A browser's own “secure DNS” setting can also bypass it, so lock that setting in the machine if it matters.");

  async function load() {
    try { data = await api("/api/fw/filter"); } catch (e) { if (!dead) { clear(body); body.append(note("bad", e.message)); } return; }
    if (dead) return;
    paint();
    clearTimeout(timer);
    if (data.job.running) timer = setTimeout(load, 2000);
  }
  function paint() {
    const cat = Object.fromEntries(data.categories.map((c) => [c.id, c]));
    const prof = Object.fromEntries(data.profiles.map((p) => [p.id, p]));
    const row = (p) => {
      const s = prof[p.id], status = [];
      if (s.waiting.length) status.push(h("span", { class: "chip warn", title: s.waiting.join(", ") }, data.job.running ? "downloading lists…" : "waiting for lists"));
      else if (!s.machines) status.push(h("span", { class: "chip" }, "no machines yet"));
      else status.push(h("span", { class: `chip ${s.active ? "ok" : ""}` }, s.active ? `filtering ${s.machines} machine${s.machines === 1 ? "" : "s"}` : "off right now (schedule)"));
      if (s.too_big) status.push(h("span", { class: "chip bad" }, "too many names"));
      return h("tr", {}, h("td", {}, h("b", {}, p.name), p.note ? h("div", { class: "hint" }, p.note) : null),
        h("td", {}, p.who.map((w) => h("div", {}, whoText(cx, w)))),
        h("td", {}, p.cats.length ? [p.cats.map((c) => cat[c].label).join(", "), h("div", { class: "hint" }, `${countText(s.entries)} names · about ${s.mb} MB of memory`)] : h("span", { class: "hint" }, "no categories"),
          p.block.length ? h("div", { class: "hint" }, `${p.block.length} of your own blocked`) : null, p.allow.length ? h("div", { class: "hint" }, `${p.allow.length} allowed`) : null),
        h("td", {}, p.safe ? h("span", { class: "chip ok" }, "safe search") : null, " ", p.force ? h("span", { class: "chip" }, "forced") : null, p.schedule ? h("div", { class: "hint" }, `only ${(pol.schedules.find((x) => x.id === p.schedule) || {}).name || "on a schedule"}`) : null, h("div", {}, status)),
        h("td", { class: "end" }, h("button", { class: "btn sm", onclick: () => editor(p) }, "Edit"), " ", h("button", { class: "btn sm danger", onclick: () => remove(p) }, "Remove")));
    };
    const full = pol.web_profiles.length >= 4;
    const profiles = section("Profiles", "A profile says which categories of websites to block, and for whom. Each machine uses the most specific profile that fits it: its own, else its role's, its zone's, or the one for everyone.", full ? null : () => editor(null), "New profile",
      ["Profile", "Applies to", "Blocks", "Settings", ""], pol.web_profiles.length ? pol.web_profiles.map(row) : empty(5, "No profiles yet. Machines can open any website."));
    const j = data.job, anyMissing = data.categories.some((c) => !c.ready);
    const listRows = data.groups.flatMap(([gid, glabel]) => [h("tr", {}, h("td", { colspan: 4, class: "hint", style: { paddingTop: "14px" } }, h("b", {}, glabel))),
      ...data.categories.filter((c) => c.group === gid).map((c) => h("tr", {}, h("td", {}, h("b", {}, c.label), h("div", { class: "hint" }, c.about)), h("td", {}, c.ready ? countText(c.entries) : h("span", { class: "hint" }, "not downloaded")),
        h("td", {}, c.ready ? sizeText(c.bytes) : ""), h("td", { class: "hint" }, c.ready ? ago(c.at) : "")))]);
    const errs = Object.entries(j.errors || {});
    const lists = h("div", { class: "card", style: { padding: 0 } }, h("div", { class: "row", style: { padding: "18px 20px 6px" } }, h("div", { style: { flex: 1, minWidth: "240px" } }, h("h3", {}, "Website lists"),
        h("p", { class: "hint", style: { marginTop: "4px" } }, "The categories are made from the free, public-domain lists of The Block List Project. Yado One downloads the ones your profiles use, and refreshes them every week. Lists block exact names, as published.")),
      h("div", { class: "row", style: { gap: "8px" } }, h("button", { class: "btn", disabled: j.running, onclick: () => update("used") }, j.running ? `Downloading ${j.done + 1} of ${j.total}…` : "Update lists in use"),
        anyMissing ? h("button", { class: "btn ghost", disabled: j.running, onclick: () => update("all") }, "Download all") : null)),
      errs.length ? h("div", { style: { padding: "0 20px 8px" } }, note("bad", h("b", {}, "Some lists could not be downloaded. "), errs.map(([f, e]) => `${f}: ${e}`).join(" · "), " The old copy stays in use.")) : null,
      h("div", { style: { overflowX: "auto" } }, h("table", { class: "tbl" }, h("thead", {}, h("tr", {}, ["Category", "Names", "Size", "Updated"].map((t) => h("th", {}, t)))), h("tbody", {}, listRows))));
    const q = input({ "aria-label": "Website to check", placeholder: "www.example.com", autocapitalize: "none", spellcheck: "false" }), out = h("div", { style: { marginTop: "12px" } });
    const go = async () => {
      clear(out);
      try {
        const r = await api("/api/fw/filter/check", { domain: q.value.trim() });
        if (!pol.web_profiles.length) out.append(note("info", `${r.domain} would not be blocked: there are no profiles yet.`));
        r.profiles.forEach((p) => out.append(note(p.blocked ? "bad" : "ok", h("b", {}, `${p.name}: ${p.blocked ? "blocked" : "allowed"}. `), p.why)));
        const parent = r.found.filter((f) => !f.exact);
        if (parent.length) out.append(h("p", { class: "hint" }, `The ${parent.map((f) => f.label).join(", ")} list contains ${parent.flatMap((f) => f.names).join(", ")}, but not ${r.domain} itself, so that list does not block it.`));
        if (r.lists_ready < r.lists_total) out.append(h("p", { class: "hint" }, `Only ${r.lists_ready} of ${r.lists_total} lists are downloaded, so the answer covers those.`));
      } catch (e) { out.append(note("bad", e.message)); }
    };
    q.onkeydown = (e) => { if (e.key === "Enter") go(); };
    const checker = h("div", { class: "card" }, h("h3", {}, "Check a website"), h("p", { class: "hint", style: { margin: "6px 0 12px" } }, "Type a website to see whether each profile would block it, and why."),
      h("div", { class: "row" }, h("div", { style: { flex: 1, minWidth: "220px" } }, q), h("button", { class: "btn primary", onclick: go }, "Check")), out);
    clear(body).append(intro, profiles, lists, checker);
  }

  async function update(which) {
    if (await change("Download the web-filter lists.", (pw) => send("/api/fw/filter/update", pw, { which }))) { toast("Downloading…", "ok", 2500); setTimeout(load, 600); }
  }
  async function remove(p) {
    if (!(await confirmDialog({ title: `Remove the profile “${p.name}”?`, message: "Its machines can open any website again.", confirm: "Remove", danger: true }))) return;
    if (await change(`Remove the web-filter profile “${p.name}”.`, (pw) => send(`/api/fw/items/webprofile/${p.id}/delete`, pw))) { toast("Removed.", "ok"); app.reload(); }
  }
  function editor(p) {
    const name = input({ "aria-label": "Name", maxlength: 40, placeholder: "for example Student machines" }, p && p.name), noteI = input({ "aria-label": "Note", maxlength: 200 }, p && p.note);
    const chosen = new Set(p ? p.who : []), taken = new Set(pol.web_profiles.filter((x) => !p || x.id !== p.id).flatMap((x) => x.who));
    const whoBox = h("div", { class: "chips" }), pick = sel(whoItems(cx), "any", { "aria-label": "Add who" });
    const paintWho = () => { clear(whoBox).append(...[...chosen].map((w) => h("span", { class: "chip" }, whoText(cx, w), h("button", { class: "icon-btn sm", type: "button", "aria-label": `Remove ${whoText(cx, w)}`, onclick: () => { chosen.delete(w); paintWho(); } }, icon("x", 12)))), chosen.size ? "" : h("span", { class: "hint" }, "Nobody yet. Add someone below.")); };
    paintWho();
    const addWho = h("button", { class: "btn sm", type: "button", onclick: () => { if (taken.has(pick.value)) { toast(`${whoText(cx, pick.value)} already uses another profile. Edit that one instead.`, "error"); return; } chosen.add(pick.value); paintWho(); } }, icon("plus", 14), "Add");
    const cats = new Set(p ? p.cats : []), est = h("div", { class: "hint" });
    const byId = Object.fromEntries(data.categories.map((c) => [c.id, c]));
    const paintEst = () => { const n = [...cats].reduce((a, c) => a + byId[c].entries, 0), miss = [...cats].filter((c) => !byId[c].ready).length; est.textContent = cats.size ? `${cats.size} categories · ${countText(n)} names · about ${Math.round(n * 105 / 1e6)} MB of memory${miss ? ` · ${miss} still to download` : ""}` : "Nothing blocked by category."; est.style.color = n > data.max_entries ? "var(--bad, #c0392b)" : ""; };
    const groups = data.groups.map(([gid, gl]) => h("div", { class: "field" }, h("label", {}, gl), h("div", { class: "pick", style: { maxHeight: "none" } }, data.categories.filter((c) => c.group === gid).map((c) => {
      const i = h("input", { type: "checkbox", value: c.id }); i.checked = cats.has(c.id); i.onchange = () => { i.checked ? cats.add(c.id) : cats.delete(c.id); paintEst(); };
      return h("label", { class: "check" }, i, h("span", {}, c.label, h("span", { class: "hint", style: { display: "block" } }, c.about + (c.ready ? ` ${countText(c.entries)} names.` : " Not downloaded yet.")))); }))));
    paintEst();
    const allow = h("textarea", { class: "input", rows: 3, "aria-label": "Allowed websites", placeholder: "school.example.org", spellcheck: "false" }, (p ? p.allow : []).join("\n"));
    const block = h("textarea", { class: "input", rows: 3, "aria-label": "Blocked websites", placeholder: "games.example.com", spellcheck: "false" }, (p ? p.block : []).join("\n"));
    const safe = check("Turn on safe search", p ? p.safe : false, `Google, YouTube, Bing and DuckDuckGo show filtered results. It covers the main sites, not every country version (${Object.values(data.safe_names).reduce((a, b) => a + b, 0)} names).`);
    const force = check("Make machines use this filter", p ? p.force : true, "Redirects every name lookup from these machines to the filter, even if they use their own name server, and blocks encrypted DNS (port 853).");
    const sched = sel([["", "Always"], ...pol.schedules.map((s) => [s.id, s.name])], p ? p.schedule : "", { "aria-label": "Schedule" });
    const dlg = modal({ title: p ? `Edit ${p.name}` : "New profile", kind: "admin", wide: true, body: [field("Name", name), field("Applies to", h("div", { class: "stack", style: { gap: "10px" } }, whoBox, h("div", { class: "row", style: { flexWrap: "nowrap", gap: "8px" } }, h("div", { style: { flex: 1 } }, pick), addWho)), "The most specific one wins for each machine."),
      h("div", { class: "field" }, h("label", {}, "Block these categories"), ...groups, est), field("Always allow these websites", allow, "One per line. Includes everything under the name, and beats the categories."), field("Always block these websites", block, "One per line. Includes everything under the name."),
      h("div", { class: "stack", style: { gap: "10px", margin: "8px 0" } }, safe.el, force.el), field("When", sched, "Outside this schedule the profile does nothing."), field("Note (optional)", noteI)],
      actions: [{ label: "Cancel", kind: "ghost" }, { label: p ? "Save" : "Create profile", kind: "admin", icon: "key", close: false, onclick: async () => {
        const b = { name: name.value.trim(), who: [...chosen], cats: [...cats], allow: lines(allow.value), block: lines(block.value), safe: safe.i.checked, force: force.i.checked, schedule: sched.value, note: noteI.value };
        const ok = await change(p ? `Change the web-filter profile “${p.name}”.` : "Add a web-filter profile.", (pw) => p ? send(`/api/fw/items/webprofile/${p.id}`, pw, b, "PATCH") : send("/api/fw/items/webprofile", pw, b));
        if (ok) { dlg.close("ok"); toast("Saved.", "ok"); app.reload(); } } }] });
    setTimeout(() => name.focus(), 30);
  }

  body.append(h("p", { class: "hint" }, "Loading…"));
  load();
  return { el: body, destroy() { dead = true; clearTimeout(timer); } };
}
