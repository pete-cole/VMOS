// Yado One SmartSecurity: watches every machine for behaviour that does not belong (a clean Windows start, normal business software), cuts a suspect machine off, can quietly put a clean one in its place,
// and reads ten security sources so the guards stay ahead of what is coming (including AI-driven attacks). Everything here is on by default; each guard has a switch and a plain description.
import { h, icon, toast, clear, copyText, ago, modal } from "../dom.js";
import { api } from "../api.js";
import { popup } from "../smartalert.js";
import { change, send, note, sel, input, check, toggle, seg, field } from "./netkit.js";

const STATE = { quarantined: ["bad", "Cut off", "shield"], suspicious: ["warn", "Warning", "alert"], watch: ["", "Watching", "eye"], ok: ["ok", "All clear", "check"] };
const when = (t) => (t ? new Date(t * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "never");
const code = (text, label) => h("div", { class: "dir-code" }, h("button", { class: "btn sm", type: "button", onclick: () => copyText(text), "aria-label": `Copy ${label || "this"}` }, icon("copy", 14), "Copy"), h("pre", {}, text));
const plural = (n, one, many) => `${n} ${n === 1 ? one : many || one + "s"}`;

export function mount() {
  const root = h("div", { class: "stack ss" });
  let dead = false, timer = null, d = null;

  async function load() {
    try { d = await api("/api/smart"); } catch (e) { if (!dead) clear(root).append(h("div", { class: "card" }, h("p", { class: "muted" }, e.message))); return; }
    if (!dead) paint();
  }
  const after = async (r, msg) => { if (r) { if (msg) toast(msg, "ok"); await load(); } return r; };

  /* ---- the top: one sentence the whole site's state can be read from ---- */
  function banner() {
    const c = d.counts, bad = c.quarantined, warn = c.suspicious;
    const cls = bad ? "bad" : warn ? "warn" : "ok";
    const title = bad ? `${plural(bad, "machine is", "machines are")} cut off` : warn ? `${plural(warn, "machine has", "machines have")} a warning` : "All watched machines look normal";
    const sub = bad ? "They have no Internet and cannot reach anything else. Open the alert below to see why and what to do."
      : warn ? "Nothing is cut off. Look at what was seen and decide."
        : c.sensors ? `${plural(c.sensors, "machine")} reporting in. Boots, programs, connections and files are all being watched.` : "Install the small watcher on your machines (see Machines below) so they can report in. The firewall's own view is already being used.";
    return h("div", { class: `card ss-banner ${cls}` }, h("div", { class: "ss-big" }, icon(bad ? "shield" : warn ? "alert" : "check", 34)),
      h("div", { style: { flex: 1, minWidth: 0 } }, h("h2", {}, title), h("p", { class: "muted" }, sub),
        h("div", { class: "row", style: { gap: "8px", flexWrap: "wrap", marginTop: "10px" } },
          h("span", { class: "chip" }, icon("cube", 14), `${plural(c.watched, "machine")} watched`), h("span", { class: "chip" }, icon("pulse", 14), `${c.sensors} reporting`),
          d.heightened && d.heightened.on ? h("span", { class: "chip warn", title: d.heightened.why }, icon("bolt", 14), "Heightened watch") : null,
          d.calm ? h("span", { class: "chip ice" }, icon("clock", 14), "Maintenance window on") : null,
          d.counting === false ? h("span", { class: "chip warn", title: "The Behaviour Engine needs the server to count the data of each connection. It is switched on the next time the firewall is applied." }, icon("alert", 14), "Not counting data yet") : null,
          d.table === false ? h("span", { class: "chip warn", title: "The conntrack tool is missing on this server, so the firewall's view of the machines and the Behaviour Engine have nothing to read. Install it with: sudo apt install conntrack" }, icon("alert", 14), "Connection list not available") : null,
          d.names_ok === false ? h("span", { class: "chip warn", title: "A watcher says which name goes with which address. Yado One only believes a name when its own look-up of that name leads to the same place, and its own look-ups are not working (or are switched off), so every address is judged as an address for now. Expect a few more warnings about Windows's own programs." }, icon("alert", 14), "Names cannot be checked") : null,
          d.demo ? h("span", { class: "chip" }, "Example data") : null),
        d.enforced === false ? note("bad", h("b", {}, "The quarantine is NOT in force. "), "Yado One asked the firewall to cut the machines below off, and the firewall has not done it", d.enforce_error ? ` (${d.enforce_error})` : "", ". It is asked again every half minute. Until this notice is gone, treat those machines as still on the network: switch them off if in doubt.") : null,
        d.brake ? note("warn", h("b", {}, "Business Continuity Brake: "), d.brake.replace(" (Business Continuity Brake)", ""), ". Decide about the machines that are cut off (let them out, or teach what is normal) and the others are decided again.") : null));
  }

  /* ---- alerts ---- */
  function flagCard(f) {
    const isCrit = f.state === "critical";
    const sw = f.swap || {};
    const acts = [];
    if (f.isolated) {
      acts.push(h("button", { class: "btn", onclick: () => release(f) }, icon("unlock", 16), "Let it back on the network"));
      if (!sw.state || sw.state === "impossible") acts.push(h("button", { class: "btn primary admin", onclick: () => quietSwap(f) }, icon("box", 16), "Quiet Swap: give them a clean machine"));
    } else acts.push(h("button", { class: "btn admin", onclick: () => cutOff(f) }, icon("shield", 16), "Cut it off now"));
    acts.push(h("button", { class: "btn", onclick: () => normal(f) }, icon("check", 16), "This is normal for us"));
    acts.push(h("button", { class: "btn ghost", title: "Shows the warning box exactly as it pops up when this happens.", onclick: () => popup(f) }, icon("eye", 16), "Show the pop-up"));
    return h("div", { class: `card ss-flag ${isCrit ? "bad" : "warn"}` },
      h("div", { class: "row", style: { gap: "10px", alignItems: "flex-start" } }, icon(f.isolated ? "shield" : "alert", 24, isCrit ? "bad" : "warn"),
        h("div", { style: { flex: 1, minWidth: 0 } }, h("h3", {}, f.name, " ", h("span", { class: `chip ${isCrit ? "bad" : "warn"}` }, f.isolated ? "Cut off from the network" : isCrit ? "Serious" : "Warning")),
          h("div", { class: "hint" }, `First seen ${ago(f.at)}${f.again > 1 ? ` · it has come back ${f.again} times` : ""} · score ${f.score}/100${f.why ? ` · ${f.why}` : ""}`))),
      h("div", { class: "ss-cols" },
        h("div", {}, h("h4", {}, "Why it was flagged"), h("ul", { class: "ss-why" }, f.reasons.map((r) => h("li", {}, h("span", { class: `dot ${r.level === "high" || r.level === "critical" ? "bad" : "warn"}` }), h("div", {}, r.text, r.evidence ? h("div", { class: "mono hint" }, r.evidence) : null, r.tech ? h("span", { class: "hint" }, `  MITRE ${r.tech}`) : null)))),
          f.n > f.reasons.length ? h("div", { class: "hint" }, `…and ${plural(f.n - f.reasons.length, "more sign")} of the same kinds, not shown.`) : null),
        h("div", {}, h("h4", {}, "What to do"), h("ul", { class: "ss-do" }, f.recommended.map((x) => h("li", {}, x))))),
      f.herd && f.herd.hits && f.herd.hits.length ? note("warn", h("b", {}, "Herd Immunity: "), `the same signs were found on ${f.herd.hits.map((x) => x.name || x.vid).join(", ")}.`) : null,
      swapBlock(sw),
      h("div", { class: "row", style: { gap: "8px", flexWrap: "wrap", marginTop: "12px" } }, acts));
  }
  function swapBlock(sw) {
    if (!sw || !sw.state) return null;
    const cls = sw.state === "done" ? "ok" : sw.state === "impossible" || sw.state === "failed" ? "warn" : "";
    return h("div", { class: `ss-swap ${cls}` }, h("b", {}, sw.state === "done" ? "Quiet Swap done: the person has a clean machine and was told by e-mail." : sw.state === "running" ? "Quiet Swap is working…" : sw.state === "impossible" ? "Quiet Swap could not be done" : "Quiet Swap"),
      sw.why ? h("p", { class: "hint" }, sw.why) : null, (sw.steps || []).length ? h("ul", { class: "nw-checks-l" }, sw.steps.map((s) => h("li", { class: s.ok ? "ok" : "bad" }, icon(s.ok ? "check" : "alert", 14), s.text))) : null);
  }
  async function cutOff(f) {
    if (await change(`Cut ${f.name} off from the network now.`, (pw) => send(`/api/smart/flag/${f.id}/quarantine`, pw))) { toast(`${f.name} is cut off.`, "ok"); load(); }
  }
  async function release(f) {
    const learn = check("This was fine: do not flag it again for this machine", false, "Yado One learns the signs listed below as normal for this machine.");
    const m = modal({ title: `Let ${f.name} back on the network?`, wide: true, body: h("div", { class: "stack" }, h("p", { class: "muted" }, "Only do this once you are sure the machine is clean, or that what was seen is normal for your business. The same signs will warn again if they come back, but they will not cut this machine off again by themselves; anything new still does."), learn.el, teachList(f)),
      actions: [{ label: "Keep it cut off", kind: "ghost", value: "no" }, { label: "Let it back", kind: "primary", value: "yes" }] });
    if ((await m.done) !== "yes") return;
    if (await change(`Let ${f.name} back on the network.`, (pw) => send(`/api/smart/machine/${f.vid}/release`, pw, { learn: learn.i.checked }))) { toast(`${f.name} is back on the network.`, "ok"); load(); }
  }
  function teachList(f) {
    const t = f.teach || [], not = (f.reasons || []).filter((r) => !t.some((x) => x.sig === r.sig));
    return h("div", { class: "stack", style: { gap: "8px" } },
      t.length ? h("div", {}, h("b", {}, "What Yado One will no longer flag:"), h("ul", { class: "ss-do" }, t.map((x) => h("li", {}, x.text)))) : h("p", { class: "muted" }, "Nothing in this alert can be taught as normal."),
      not.length ? h("div", {}, h("b", {}, "What it will go on flagging, whatever you choose here:"), h("ul", { class: "ss-do" }, not.map((r) => h("li", {}, r.text))),
        h("p", { class: "hint" }, "Signs that only an attack makes, a watcher that went silent, and a day's total of data (for which the amount is remembered instead) are never switched off.")) : null);
  }
  async function normal(f) {
    const all = check("Same for every machine", false, "Use this for software your whole business runs.");
    const m = modal({ title: "This is normal for us", wide: true, body: h("div", { class: "stack" }, teachList(f), h("p", { class: "muted" }, "Where the alert is about data going to a new place, that place becomes one of this machine's own, and sending that much is no longer news for it. You can take any of this back later under “What is normal here”."), (f.teach || []).length ? all.el : null), actions: [{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Remember it", kind: "primary", value: "yes" }] });
    if ((await m.done) !== "yes") return;
    if (await change("Teach SmartSecurity that this is normal.", (pw) => send(`/api/smart/flag/${f.id}/dismiss`, pw, { learn: true, scope: all.i.checked ? "all" : "machine" }))) { toast("Remembered.", "ok"); load(); }
  }
  async function quietSwap(f) {
    let plan;
    try { plan = await api(`/api/smart/flag/${f.id}/swap`); } catch (e) { return toast(e.message, "error"); }
    if (!plan.possible) return modal({ title: "Quiet Swap is not possible here", body: h("p", { class: "muted" }, plan.why), actions: [{ label: "Close", kind: "primary" }] });
    const m = modal({ title: `Quiet Swap for ${f.name}`, body: h("div", { class: "stack" }, h("p", {}, plan.text), plan.point ? h("p", { class: "hint" }, `Restore point: ${when(plan.point.created)}`) : null,
      h("p", { class: "hint" }, "The person is told by e-mail only. The infected machine stays sealed for IT Security.")), actions: [{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Do the swap", kind: "primary", value: "yes" }] });
    if ((await m.done) !== "yes") return;
    if (await change(`Quiet Swap: put a clean machine in place of ${f.name}.`, (pw) => send(`/api/smart/flag/${f.id}/swap`, pw))) { toast("Started.", "ok"); load(); }
  }

  /* ---- machines ---- */
  function machines() {
    const rows = d.machines.map((m) => {
      const [cls, label] = STATE[m.status] || STATE.ok;
      const learn = m.learning ? ` · still learning what is normal${m.noted ? ` (${plural(m.noted, "habit")} noted)` : ""}` : "";
      return h("div", { class: "ss-m" }, h("div", { style: { flex: 1, minWidth: 0 } }, h("b", {}, m.name), h("div", { class: "hint" }, m.sensor ? `Watcher: ${m.os || "installed"} · last report ${ago(m.last)}${learn}` : `No watcher installed yet: the firewall's view of the whole machine is used${learn}`),
        m.held ? h("div", { class: "hint" }, `${plural(m.held, "thing")} it already did before will only ever warn, never cut it off`) : null,
        m.unchecked ? h("div", { class: "hint", title: "A name the watcher gives for an address only counts when Yado One's own look-up of that name leads to the same place. These did not, so those addresses were judged as addresses." }, `${plural(m.unchecked, "name")} its watcher gave could not be confirmed`) : null),
        m.silent ? h("span", { class: "chip warn", title: "The watcher has not reported for a while." }, "Watcher silent") : null,
        h("span", { class: `chip ${cls}` }, label),
        h("button", { class: "btn sm", title: "What this machine and its programs normally do with data", onclick: () => picture(m) }, icon("pulse", 14), "What is normal here"),
        h("button", { class: "btn sm", onclick: () => install(m) }, icon("download", 14), m.sensor ? "Reinstall" : "Install watcher"),
        h("button", { class: "btn sm", title: "Shows an example alert for this machine. Nothing is cut off and nothing is sent.", onclick: () => drill(m) }, icon("play", 14), "Test"));
    });
    return h("div", { class: "card" }, h("h3", {}, "Machines"), h("p", { class: "lead" }, "Every machine is watched through the firewall. A small watcher on the machine adds what only it can see: how it started, which programs run, and what they talk to."),
      d.door && !d.door.ready ? note("warn", "Machines cannot reach Yado One to report in yet. ", h("button", { class: "btn sm", onclick: openDoor }, "Let machines report in")) : null,
      h("div", { class: "stack", style: { gap: "8px" } }, rows.length ? rows : h("p", { class: "muted" }, "No machines yet.")));
  }
  async function picture(m) {
    let p;
    try { p = await api(`/api/smart/machine/${m.vid}/picture`); } catch (e) { return toast(e.message, "error"); }
    const rows = p.rows.map((r) => h("div", { class: "ss-pic" }, h("div", { style: { flex: 1, minWidth: 0 } }, h("b", {}, r.name), h("span", { class: "hint" }, ` · ${r.kind}`),
      h("div", { class: "hint" }, r.usual.length ? `Deals with: ${r.usual.join(", ")}` : (r.app ? "Goes everywhere by nature: where is not judged, only how much" : "No places learned yet")),
      h("div", { class: "hint" }, `The most at a time: ${r.most_out} sent, ${r.most_in} taken · seen on ${plural(r.days, "day")}`)),
      h("span", { class: `chip ${r.settled ? "ok" : ""}` }, r.settled ? "Settled" : "Still learning")));
    modal({ title: `What is normal for ${p.name}`, wide: true, body: h("div", { class: "stack" },
      h("p", { class: "muted" }, "The Behaviour Engine's picture of this machine: the places each program gets data from and sends data to, and the most each ever moved in five minutes. A program that asks for or sends far more than this, or deals with a place it never dealt with, is flagged."),
      p.counting === false ? note("warn", "This server is not counting the data of each connection yet, so there are no amounts. It is switched on the next time the firewall is applied (change any firewall setting, or restart the server).") : null,
      rows.length ? h("div", { class: "stack", style: { gap: "8px" } }, rows) : h("p", { class: "muted" }, "Nothing learned yet. The whole machine is learned from the firewall within minutes; its programs once the watcher is installed."),
      taughtBlock(p, m)),
      actions: [{ label: "Close", kind: "primary" }] });
  }
  function taughtBlock(p, m) {
    const one = (x, vid) => h("div", { class: "ss-pic" }, h("div", { style: { flex: 1, minWidth: 0 } }, x.text || x.rule, h("div", { class: "hint" }, `${vid ? "This machine" : "Every machine"} · taught ${ago(x.at)}`)),
      h("button", { class: "btn sm admin", title: "It will be flagged again the next time it is seen.", onclick: async (e) => {
        if (await change("Take back “this is normal for us”: flag it again.", (pw) => send("/api/smart/untaught", pw, { sig: x.sig, vid }))) { toast("Taken back. It is flagged again the next time it is seen.", "ok"); e.target.closest(".ss-pic").remove(); }
      } }, "Flag it again"));
    const mine = (p.taught || []).map((x) => one(x, m.vid)), all = (p.taught_all || []).map((x) => one(x, ""));
    if (!mine.length && !all.length && !p.held) return null;
    return h("div", { class: "stack", style: { gap: "8px" } }, h("h4", {}, "What you said is normal"),
      mine.length || all.length ? h("div", { class: "stack", style: { gap: "8px" } }, mine, all) : h("p", { class: "muted" }, "Nothing was taught by hand."),
      p.held ? h("p", { class: "hint" }, `${plural(p.held, "thing")} this machine already did during its learning time, or was let back out with, will warn again but never cut it off by themselves.`) : null);
  }
  async function openDoor() { if (await change("Let your machines report to SmartSecurity (a firewall rule from each zone to this server).", (pw) => send("/api/smart/door", pw))) { toast("Done.", "ok"); load(); } }
  async function drill(m) { if (await change(`Show an example alert for ${m.name}.`, (pw) => send(`/api/smart/machine/${m.vid}/drill`, pw))) { toast("An example alert was made. It is marked as a test.", "ok"); load(); } }
  async function install(m) {
    const kind = sel([["windows", "Windows"], ["linux", "Linux"]], "windows", { "aria-label": "Kind of machine" });
    const host = input({ placeholder: "Yado One server address on your network, for example 192.168.1.10", maxlength: 253, class: "input mono", "aria-label": "Server address" });
    const out = h("div", {});
    modal({ title: `Install the watcher on ${m.name}`, wide: true, body: h("div", { class: "stack" }, h("p", { class: "muted" }, "You make a one-time code here and run two lines on the machine. The watcher looks at which program owns which connection every 20 seconds and reports every five minutes. On Windows it also switches on two Windows records (PowerShell script blocks and program command lines) and puts two hidden decoy files in each person's Documents folder. Install it while the machine is healthy."), field("Kind", kind), field("Server address", host, "Leave empty to use the address Yado One found for itself."), out),
      actions: [{ label: "Close", kind: "ghost" }, { label: "Make the code", kind: "primary", icon: "key", close: false, onclick: async () => {
        const r = await change(`Make a SmartSecurity install code for ${m.name}.`, (pw) => send(`/api/smart/machine/${m.vid}/code`, pw, { kind: kind.value, host: host.value.trim() }));
        if (!r || r === true) return false;
        clear(out).append(h("div", { class: "stack" }, note("ok", h("b", {}, "Code: "), h("span", { class: "mono" }, r.code), ". It works once, for this machine only."), r.pinned ? null : note("warn", "This server has no certificate yet. Use this only on a network you trust."),
          h("ol", { class: "dir-steps" }, r.commands.steps.map((st) => h("li", {}, h("b", {}, st.title), h("p", {}, st.text), st.code ? code(st.code, st.title) : null)))));
        return false; } }] });
  }

  /* ---- the guards ---- */
  function guards() {
    const items = d.features.map((f) => {
      let ctl;
      if (f.choices) ctl = seg(f.choices.map((c) => [c, { off: "Off", ask: "Ask me", auto: "Automatic" }[c] || c]), f.value, async (v) => { const ok = await change(`Set ${f.name} to ${v}.`, (pw) => send("/api/smart/settings", pw, { features: { [f.id]: v } })); if (ok) { toast("Saved.", "ok"); load(); } else load(); }).el;
      else ctl = toggle(f.on, async (want) => { const ok = await change(`${want ? "Switch on" : "Switch off"} ${f.name}.`, (pw) => send("/api/smart/settings", pw, { features: { [f.id]: want } })); if (ok) { toast(want ? "On." : "Off.", "ok"); load(); } return !!ok; }, f.name);
      return h("div", { class: "ss-g" }, h("div", { class: "ss-gi" }, icon(f.icon, 22, f.on ? "ok" : "faint")), h("div", { style: { flex: 1, minWidth: 0 } }, h("b", {}, f.name), h("div", { class: "muted" }, f.what), h("div", { class: "hint" }, f.does),
        f.needs !== "host" ? h("div", { class: "hint" }, f.needs === "sensor" ? "Needs the watcher on the machine." : "Uses the firewall's view, and the watcher when it is there.") : null), ctl);
    });
    return h("div", { class: "card" }, h("h3", {}, "The guards"), h("p", { class: "lead" }, "All of them are on by default. Switch any off here; each says exactly what it does."), h("div", { class: "stack", style: { gap: "14px" } }, items));
  }

  /* ---- settings ---- */
  function settings() {
    const c = d.cfg;
    const sens = seg(Object.entries(d.levels).map(([k, v]) => [k, v.label]), d.sensitivity, async (v) => { if (await change(`Set how sensitive SmartSecurity is to ${v}.`, (pw) => send("/api/smart/settings", pw, { sensitivity: v }))) { toast("Saved.", "ok"); load(); } else load(); });
    const mail = input({ placeholder: "it-security@yourcompany.com", maxlength: 120, "aria-label": "IT Security e-mail" }, c.notify_email || "");
    const dom = input({ placeholder: "yourcompany.com", maxlength: 120, "aria-label": "People's e-mail domain" }, c.user_email_domain || "");
    const ai = h("textarea", { class: "input mono", rows: 3, placeholder: "One program per line, for example ollama.exe", "aria-label": "Approved AI programs" }, (c.ai_ok || []).join("\n"));
    const learn = input({ type: "number", min: 0, max: 336, "aria-label": "Learning hours" }, String(c.learn_hours));
    const warnMail = check("E-mail warnings too, not only cut-offs", c.notify_suspicious, "A warning is a machine that did something unusual but was not cut off.");
    const hours = sel([[1, "1 hour"], [4, "4 hours"], [8, "8 hours"], [24, "24 hours"]], 4, { "aria-label": "Maintenance hours", style: { width: "auto" } });
    return h("div", { class: "card" }, h("h3", {}, "Settings"),
      field("How sensitive", sens.el, d.levels[d.sensitivity] ? d.levels[d.sensitivity].text : ""),
      h("div", { class: "ss-two" }, field("Tell IT Security by e-mail", mail, "Needs mail set up on the Developers page."), field("People's e-mail domain (for Quiet Swap notices)", dom, "The person is told at name@domain.")),
      warnMail.el,
      h("div", { class: "ss-two" }, field("Learning period (hours)", learn, "For this long after a machine is first watched (and again after its watcher is installed) small oddities are learned as its normal, strong signs only warn, and signs only an attack makes still cut it off."), field("AI programs you approve", ai, "AI tools you use on purpose will not be flagged.")),
      h("div", { class: "row", style: { gap: "8px", flexWrap: "wrap", marginTop: "12px" } },
        h("button", { class: "btn primary admin", onclick: async () => { if (await change("Save SmartSecurity settings.", (pw) => send("/api/smart/settings", pw, { notify_email: mail.value.trim(), user_email_domain: dom.value.trim(), notify_suspicious: warnMail.i.checked, learn_hours: parseInt(learn.value, 10) || 0, ai_ok: ai.value.split("\n").map((x) => x.trim()).filter(Boolean) }))) { toast("Saved.", "ok"); load(); } } }, icon("check", 16), "Save settings"),
        h("span", { class: "sp" }), hours, h("button", { class: "btn", title: "While you install software, SmartSecurity only records and does not cut anything off (ransomware signs still act).", onclick: async () => { if (await change("Start a maintenance window.", (pw) => send("/api/smart/settings", pw, { maintenance_hours: +hours.value }))) { toast("Maintenance window on.", "ok"); load(); } } }, icon("clock", 16), "Start maintenance window")));
  }

  /* ---- Horizon Watch ---- */
  function horizon() {
    const b = d.brief || { themes: [], to_do: [] };
    const key = input({ placeholder: "abuse.ch Auth-Key (optional)", maxlength: 80, type: "password", "aria-label": "abuse.ch key" });
    const themes = (b.themes || []).map((t) => h("div", { class: "ss-th" }, h("div", { class: "row", style: { gap: "8px", alignItems: "center", flexWrap: "wrap" } }, h("b", {}, t.name), t.rising ? h("span", { class: "chip warn" }, icon("up", 13), "Rising") : null, h("span", { class: "hint" }, `${plural(t.count, "mention")} lately`)),
      h("p", { class: "muted" }, t.why), h("p", {}, t.advice),
      t.gap && t.gap.length ? note("warn", "Switched off but would help: ", t.guards.filter((g) => t.gap.includes(g.id)).map((g) => g.name).join(", ")) : null,
      h("ul", { class: "ss-heads" }, (t.heads || []).slice(0, 3).map((x) => h("li", {}, h("a", { href: x.link, target: "_blank", rel: "noopener noreferrer" }, x.title), h("span", { class: "hint" }, ` · ${x.source}`))))));
    const srcs = d.sources.map((s) => h("li", { class: s.ok ? "ok" : "bad" }, icon(s.ok ? "check" : "alert", 14), h("span", {}, h("a", { href: s.site, target: "_blank", rel: "noopener noreferrer" }, `${s.n}. ${s.name}`), h("span", { class: "hint" }, ` · ${s.ok ? `read ${ago(s.at)}` : s.at ? `could not be read: ${s.error}` : "not read yet"}`))));
    return h("div", { class: "card" }, h("div", { class: "row", style: { alignItems: "center", gap: "10px", flexWrap: "wrap" } }, h("h3", { style: { margin: 0 } }, "Horizon Brief"), h("span", { class: "sp" }),
      h("button", { class: "btn sm", onclick: async () => { await api("/api/smart/refresh", {}); toast("Reading the sources now. Reload in a minute.", "ok"); setTimeout(load, 8000); } }, icon("refresh", 14), "Read the sources now")),
      h("p", { class: "lead" }, "Yado One reads ten well-known security sources every few hours and turns what it finds into advice, including AI-driven attacks, deepfake fraud and attacks on AI tools. It counts what is rising and checks that your guards cover it. It does not use a language model to think: it reads and counts, and links you to the original."),
      (b.to_do || []).length ? note("warn", h("b", {}, "Do this: "), h("ul", {}, b.to_do.map((x) => h("li", {}, x)))) : null,
      h("div", { class: "stack", style: { gap: "14px" } }, themes.length ? themes : h("p", { class: "muted" }, "Nothing has been read yet.")),
      h("h4", { style: { marginTop: "16px" } }, "The ten sources"), h("ul", { class: "nw-checks-l" }, srcs),
      h("div", { class: "row", style: { gap: "8px", marginTop: "10px", flexWrap: "wrap" } }, key, h("button", { class: "btn sm", onclick: async () => { if (await change("Save the abuse.ch key.", (pw) => send("/api/smart/key", pw, { key: key.value.trim() }))) { toast("Saved.", "ok"); load(); } } }, d.key_set ? "Replace key" : "Save key")),
      h("p", { class: "hint" }, "abuse.ch's malware-host list needs a free key from abuse.ch. Without it, its botnet list is still read."));
  }

  function paint() {
    const open = d.flags;
    clear(root).append(banner(),
      ...open.map(flagCard), machines(), guards(), settings(), horizon(),
      d.history && d.history.length ? h("div", { class: "card" }, h("h3", {}, "Closed alerts"), h("ul", { class: "nw-checks-l" }, d.history.slice(0, 10).map((f) => h("li", {}, icon("check", 14), `${f.name} · ${when(f.at)} · ${f.why_closed || "closed"}`)))) : null);
  }
  const el = h("div", {}, h("div", { class: "page-head" }, h("h1", {}, "SmartSecurity"), h("p", { class: "muted" }, "Watches every machine for behaviour that does not belong, cuts a suspect off at once, and keeps people working.")), root);
  load(); timer = setInterval(() => { if (!document.hidden && !document.querySelector("dialog[open]")) load(); }, 15000);
  return { el, destroy() { dead = true; clearInterval(timer); } };
}
