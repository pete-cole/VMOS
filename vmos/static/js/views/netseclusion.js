// Firewall, "Seclusion": the computers outside Yado One that are watched by the check-in program, which of them are cut off and why, and the way back (Begin Remediation).
import { h, icon, toast, clear, copyText, ago, modal, editing } from "../dom.js";
import { api } from "../api.js";
import { change, send, note, sel, input, check } from "./netkit.js";

const KIND = { windows: "Windows", linux: "Linux", mac: "Mac" };
const STATUS = { secluded: ["bad", "Cut off"], warning: ["warn", "Needs attention"], waiting: ["", "Waiting to enrol"], healthy: ["ok", "Healthy"] };
const STEP = { "enable-av": "Switch the antivirus on", "update-av": "Update the antivirus", "scan-av": "Scan for viruses", "enable-fw": "Switch the firewall on", "install-updates": "Install the waiting updates", restart: "Restart" };
const code = (text, label) => h("div", { class: "dir-code" }, h("button", { class: "btn sm", type: "button", onclick: () => copyText(text), "aria-label": `Copy ${label || "this"}` }, icon("copy", 14), "Copy"), h("pre", {}, text));
const when = (t) => (t ? new Date(t * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "");
const left = (t) => { const s = Math.max(0, t - Date.now() / 1000), d = Math.floor(s / 86400); return d >= 1 ? `${d} day${d === 1 ? "" : "s"}` : s >= 3600 ? `${Math.round(s / 3600)} hours` : "less than an hour"; };

export function mount(app) {
  const root = h("div", { class: "stack nw" });
  let dead = false, timer = null, rulesOpen = false;

  function enrolDialog(pre) {
    const name = input({ placeholder: "Name, for example Front desk", maxlength: 40, "aria-label": "Computer name" }, pre ? pre.name : ""), ip = input({ placeholder: "192.168.1.50", maxlength: 15, class: "input mono", "aria-label": "Its address" }, pre ? pre.ip : "");
    const kind = sel(Object.entries(KIND), pre ? pre.kind : "windows", { "aria-label": "Kind of computer" });
    const host = input({ placeholder: "Yado One server address, for example 192.168.1.10", maxlength: 253, class: "input mono", "aria-label": "This server's address on your local network" });
    const out = h("div", {});
    modal({ title: "Enrol a computer", wide: true, body: h("div", { class: "stack" },
      h("p", { class: "muted" }, "A small program on the computer tells Yado One whether it is kept up to date and protected. You make a one-time code here, then type two lines on the computer."),
      h("div", { class: "nw-comp" }, name, ip, kind), h("div", { class: "field" }, h("label", {}, "Address of this Yado One server"), host, h("span", { class: "hint" }, "Leave empty to use the address Yado One found for itself on your local network.")), out),
      actions: [{ label: "Close", kind: "ghost" }, { label: "Make the code", kind: "primary", icon: "key", close: false, onclick: async () => {
        const r = await change(`Enrol ${name.value.trim() || "a computer"} in the health check.`, (pw) => send("/api/health/enrol", pw, { name: name.value.trim(), ip: ip.value.trim(), kind: kind.value, host: host.value.trim() }));
        if (!r || r === true) return false;
        app.stale && app.stale(); load();
        clear(out).append(h("div", { class: "stack" }, note("ok", h("b", {}, `Code for ${r.computer.name}: `), h("span", { class: "mono" }, r.code), `. It works once, for the computer at ${r.computer.ip}, and expires in 24 hours.`),
          r.pinned ? null : note("warn", "This server has no certificate yet, so the computer cannot check that it is talking to your server. Use this only on a network you trust."),
          h("ol", { class: "dir-steps" }, r.commands.steps.map((st) => h("li", {}, h("b", {}, st.title), h("p", {}, st.text), st.code ? code(st.code, st.title) : null)))));
        return false; } }] });
  }

  function deployDialog(on) {
    const out = h("div", {});
    modal({ title: "Deploy to many computers with Group Policy", wide: true, body: h("div", { class: "stack" },
      h("p", { class: "muted" }, "For computers already in place before Yado One, Group Policy can install the check-in program on all of them at start-up. It skips any computer that already has it, and needs no per-computer code."),
      h("p", { class: "muted" }, "If those computers are on Yado One\u2019s own Active Directory, Yado One can write the policy for you \u2014 no manual Group Policy editing. For a separate Active Directory, use the ready-made script below."),
      h("p", { class: "hint" }, "Either way this makes one deployment secret with the script built around it. Keep it safe. Doing it again replaces the secret, so a script you deployed earlier stops working."),
      on ? note("ok", "Domain enrolment is on. You can make a fresh script below, or turn it off.") : null, out),
      actions: [{ label: "Close", kind: "ghost" },
        on ? { label: "Turn it off", kind: "danger", close: false, onclick: async () => {
          if (!(await ask("Turn off domain enrolment?", h("p", {}, "Deployment scripts already in place stop working. Computers already set up keep checking in."), "Turn it off", "danger"))) return false;
          const r = await change("Turn off domain enrolment.", (pw) => send("/api/health/domain/clear", pw, {}));
          if (!r || r === true) return false;
          app.stale && app.stale(); load();
          clear(out).append(note("ok", "Domain enrolment is off."));
          return false; } } : null,
        { label: "Write it into my directory", kind: "primary", icon: "shield", close: false, onclick: async () => {
          const r = await change("Turn on domain enrolment and write the deploy policy into your Active Directory.", (pw) => send("/api/health/domain/deploy-gpo", pw, {}));
          if (!r || r === true) return false;
          app.stale && app.stale(); load();
          clear(out).append(note("ok", `Done \u2014 the policy \u201cYado One health check\u201d is ${r.created ? "created" : "updated"} and linked to every computer on your Yado One directory. Each one installs the check-in program at its next start-up; a computer that already has it is left alone, and no per-computer code is needed.`));
          return false; } },
        { label: "Make the script for another AD", kind: "ghost", icon: "key", close: false, onclick: async () => {
          const r = await change("Turn on domain enrolment and make a Group Policy deployment script.", (pw) => send("/api/health/domain/setup", pw, {}));
          if (!r || r === true) return false;
          app.stale && app.stale(); load();
          const KN = { windows: "Windows", linux: "Linux (all flavours)", mac: "Mac" };
          clear(out).append(h("div", { class: "stack" }, note("ok", "Domain enrolment is on. Use the Group Policy script, or the one-computer installers below."),
            h("h4", { style: { margin: "6px 0 0" } }, "By Group Policy (many computers)"),
            h("ol", { class: "dir-steps" }, r.steps.map((t) => h("li", {}, t))),
            h("div", { class: "field" }, h("label", {}, `Start-up script (${r.filename})`), code(r.script, "the deployment script")),
            h("h4", { style: { margin: "10px 0 0" } }, "On one computer, by hand"),
            h("p", { class: "hint" }, "Run as administrator. It installs or repairs, skips a computer that already has it, and needs no per-computer code. The same file works on every computer."),
            ...(r.installers || []).map((it) => h("div", { class: "field" },
              h("label", {}, `${KN[it.kind] || it.kind} \u2014 save as ${it.filename}, then run:  ${it.run}`),
              code(it.script, `${it.kind} installer`)))));
          return false; } }].filter(Boolean) });
  }

  /** A small question with a body; resolves true on the main button. */
  async function ask(title, body, label, kind = "primary") {
    const m = modal({ title, body, actions: [{ label: "Cancel", kind: "ghost", value: "no" }, { label, kind, value: "yes" }] });
    return (await m.done) === "yes";
  }

  function steps(c) {
    const r = c.remediation;
    if (!r) return null;
    const ic = { ok: "check", failed: "alert", queued: "clock", running: "clock" };
    return h("div", { class: "nw-rem" }, h("b", {}, r.state === "failed" ? "Remediation: something could not be done" : r.state === "done" ? "Remediation: done" : "Remediation: waiting for the computer to pick it up"),
      h("ul", { class: "nw-checks-l" }, r.steps.map((s) => h("li", { class: s.state === "ok" ? "ok" : s.state === "failed" ? "bad" : "" }, icon(ic[s.state] || "clock", 15), `${STEP[s.do] || s.do}${s.msg ? ` — ${s.msg}` : ""}`))));
  }

  function card(c) {
    const [cls, label] = STATUS[c.status];
    const why = c.secluded ? c.secluded.why || [] : [];
    const fix = [...new Set((c.findings || []).map((f) => f.fix).filter(Boolean))];
    const restart = check("Restart the computer too, if it needs it", false, "It is restarted without asking the person using it.");
    const bits = [];
    if (c.status === "waiting") bits.push(h("button", { class: "btn", onclick: () => enrolDialog(c) }, icon("key", 16), c.code_pending ? "Make a new code" : "Make a code"));
    if (c.status === "secluded" || c.status === "warning") bits.push(h("button", { class: "btn primary admin", onclick: async () => {
      const ok = await change(`Begin remediation of ${c.name}: ask it to fix what is wrong.`, (pw) => send(`/api/health/${c.id}/remediate`, pw, { restart: restart.i.checked })); if (ok) { toast("Asked. The computer does it the next time it checks in (about two minutes).", "ok"); load(); } } }, icon("shield", 16), "Begin Remediation"));
    if (c.status === "secluded") bits.push(h("button", { class: "btn", onclick: async () => {
      const hours = sel([[1, "1 hour"], [24, "1 day"], [72, "3 days"], [168, "7 days"]], 24, { "aria-label": "For how long" });
      if (!(await ask(`Let ${c.name} back in`, h("div", { class: "stack" }, h("p", { class: "muted" }, "It is let back in for this long, even though it is not fixed. After that, the check applies again."), hours), "Let it back in"))) return;
      const m = +hours.value;
      if (await change(`Let ${c.name} back in for ${m} hour${m === 1 ? "" : "s"}.`, (pw) => send(`/api/health/${c.id}/release`, pw, { hours: m }))) { toast("Let back in.", "ok"); load(); } } }, "Let back in…"));
    if (c.status === "healthy" || c.status === "warning") bits.push(h("button", { class: "btn", onclick: async () => {
      const why = input({ maxlength: 160, placeholder: "Why? It is shown on this page", "aria-label": "Why it is cut off" });
      if (!(await ask(`Cut ${c.name} off`, h("div", { class: "stack" }, h("p", { class: "muted" }, "It cannot reach anything in Yado One until you let it back in."), why), "Cut it off", "danger"))) return;
      if (await change(`Cut ${c.name} off from Yado One.`, (pw) => send(`/api/health/${c.id}/seclude`, pw, { why: why.value.trim() }))) { toast("Cut off.", "ok"); load(); } } }, "Cut off…"));
    bits.push(h("button", { class: "btn danger", onclick: async () => { if (await change(`Stop watching ${c.name}. It is no longer enrolled.`, (pw) => send(`/api/health/${c.id}/remove`, pw))) { toast("Removed.", "ok"); app.stale && app.stale(); load(); } } }, icon("trash", 16), "Remove"));
    return h("div", { class: `card nw-comp-card ${c.status}` },
      h("div", { class: "row", style: { flexWrap: "nowrap", alignItems: "flex-start" } }, h("span", { class: "nw-ic" }, icon(c.kind === "linux" ? "terminal" : "monitor", 22)),
        h("div", { style: { flex: 1, minWidth: 0 } }, h("h3", {}, c.name), h("div", { class: "hint" }, `${KIND[c.kind] || c.kind} · ${c.ip}${c.os ? ` · ${c.os}` : ""}`),
          h("div", { class: "hint" }, c.seen ? `Last checked in ${ago(c.seen)}` : "Has not checked in yet")),
        h("span", { class: `chip ${cls}` }, label)),
      why.length ? h("div", { class: "nw-why" }, h("b", {}, "Why it is cut off"), h("ul", {}, why.map((w) => h("li", {}, w))), c.secluded.at ? h("span", { class: "hint" }, `Since ${when(c.secluded.at)}${c.secluded.by === "admin" ? " (by an administrator)" : ""}`) : null) : null,
      !why.length && c.status === "warning" ? h("div", { class: "nw-why warn" }, h("b", {}, c.due ? `Needs fixing within ${left(c.due)}, or it is cut off` : "Needs attention"), h("ul", {}, (c.findings || []).map((f) => h("li", {}, f.text)))) : null,
      fix.length ? h("div", { class: "nw-fix" }, h("b", {}, "What will fix it"), h("ul", {}, fix.map((f) => h("li", {}, f)))) : null,
      c.exempt_until ? note("warn", `Let back in by an administrator until ${when(c.exempt_until)}.`) : null, steps(c),
      c.status === "waiting" ? h("p", { class: "hint" }, c.code_pending ? "A one-time code was made. The computer is not enrolled until it is used there." : "No code is waiting. Make one to enrol it.") : null,
      c.status === "secluded" || c.status === "warning" ? h("div", {}, restart.el) : null, h("div", { class: "row", style: { marginTop: "10px" } }, bits),
      (c.log || []).length ? h("details", { class: "nw-log" }, h("summary", {}, "What happened"), h("ul", {}, c.log.map((e) => h("li", {}, h("span", { class: "hint" }, when(e.at)), ` ${e.t}`)))) : null);
  }

  function settings(d) {
    const p = d.policy;
    const auto = check("Cut off computers by itself", p.auto, "When off, problems are only shown here and nothing is cut off until you do it."), fixit = check("Fix a cut-off computer by itself", p.auto_fix, "Asks it to install updates and switch protection on as soon as it is cut off. Off, you press Begin Remediation. It never restarts a computer.");
    const av = check("The computer must have an antivirus that is on and up to date", p.require_av), fw = check("The computer's own firewall must be on", p.require_fw);
    const grace = input({ type: "number", min: 1, max: 60, class: "input", "aria-label": "Days to fix a lesser problem" }, p.grace_days), silent = input({ type: "number", min: 1, max: 60, class: "input", "aria-label": "Days without a check-in" }, p.silent_days);
    const det = h("details", { class: "card" }, h("summary", {}, h("b", {}, "Rules for cutting off")),
      h("p", { class: "hint", style: { margin: "8px 0" } }, "A weakness that is being used in attacks right now, or a virus, cuts a computer off at once. Lesser problems get the days below to be fixed."),
      h("div", { class: "stack" }, auto.el, fixit.el, av.el, fw.el, h("div", { class: "field" }, h("label", {}, "Days to fix a lesser problem"), grace), h("div", { class: "field" }, h("label", {}, "Days without a check-in before it is shown as silent"), silent, h("span", { class: "hint" }, "A silent computer is shown here but never cut off, because a laptop on holiday is not a danger.")),
        h("div", { class: "row" }, h("button", { class: "btn primary admin", onclick: async () => {
          const body = { auto: auto.i.checked, auto_fix: fixit.i.checked, require_av: av.i.checked, require_fw: fw.i.checked, grace_days: +grace.value, silent_days: +silent.value };
          if (await change("Change the rules for cutting off computers.", (pw) => send("/api/health/settings", pw, body))) { toast("Saved.", "ok"); load(); } } }, "Save"))));
    det.open = rulesOpen; det.addEventListener("toggle", () => { rulesOpen = det.open; });                // it stays open while the page refreshes
    return det;
  }

  async function load() {
    let d;
    try { d = await api("/api/health"); } catch (e) { if (!dead) clear(root).append(note("bad", e.message)); return; }
    if (dead) return;
    const n = d.counts, total = d.computers.length;
    clear(root).append(
      h("div", { class: "card" }, h("div", { class: "row", style: { flexWrap: "nowrap", alignItems: "flex-start" } }, icon("shield", 22, "faint"), h("div", { style: { flex: 1 } }, h("h2", {}, "Seclusion"),
        h("p", { class: "muted", style: { margin: "4px 0 0" } }, total ? `${n.healthy} healthy · ${n.warning} need attention · ${n.secluded} cut off${n.waiting ? ` · ${n.waiting} waiting to enrol` : ""}.` : "Computers outside Yado One that are not kept up to date and protected can be cut off by themselves, and let back in when they are fixed. Nothing is watched yet.")),
        h("div", { class: "row", style: { gap: "8px", flexWrap: "nowrap" } },
          h("button", { class: "btn", onclick: () => deployDialog(!!(d.domain && d.domain.set)) }, icon("shield", 16), "Deploy to many…"),
          h("button", { class: "btn primary", onclick: () => enrolDialog() }, icon("plus", 16), "Enrol a computer")))),
      total ? h("div", { class: "stack" }, d.computers.map(card)) : h("div", { class: "card" }, h("p", { class: "muted" }, "No computers are enrolled. Enrol one to see how it works: it takes about a minute."),
        h("p", { class: "hint" }, "Computers inside Yado One (virtual machines) are checked on the Security page. This tab is for real computers on your local network.")),
      settings(d),
      h("div", { class: "card" }, h("h3", {}, "How it works"), h("ul", { class: "nw-lines" }, [
        "A small program on each computer checks in about every hour (every two minutes while it is cut off). It reports what is installed, which updates are waiting, and whether the antivirus and firewall are on.",
        "Yado One compares that with the lists of weaknesses being used in attacks that the Security page already keeps. A computer with one of them not fixed, or with a virus, is cut off at once.",
        "A cut-off computer cannot reach anything in Yado One, including the directory. It can still open this server's web page and report, so that it can be let back in as soon as it is fixed.",
        "The cut-off is by the computer's address on your network. If you give computers fixed addresses (a reservation on your router), it cannot be dodged by changing the address.",
        "Begin Remediation asks the program to do only fixed things: install updates, switch the antivirus or firewall on, update or scan, and, only if you tick it, restart."].map((t) => h("li", {}, t)))));
  }
  load();
  timer = setInterval(() => { if (!dead && !document.hidden && !document.querySelector("dialog[open]") && !editing(root)) load(); }, 15000);      // never under a field being typed in
  return { el: root, destroy() { dead = true; clearInterval(timer); } };
}
