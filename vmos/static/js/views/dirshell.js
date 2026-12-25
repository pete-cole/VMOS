// Directory Services: the Terminal tab. A Bash window and a PowerShell window for the directory. What is typed is turned into the samba-tool command that Samba AD
// understands (vmos/dirshell.py), shown on the line above the answer, and run on the directory server. A drop-down holds ready-made maintenance and
// clean-up commands: choosing one explains it, and Send runs it in the window that is open.
import { h, icon, clear, toast, modal, askAdmin } from "../dom.js";
import { api } from "../api.js";

const PROMPT = { bash: "root@dc1:~#", powershell: "PS C:\\>" };
const NAME = { bash: "Bash", powershell: "PowerShell" };

export function mountShell(host) {
  let dead = false, data = null, mode = "bash", busy = false, sel = null;
  const screens = { bash: [], powershell: [] }, history = { bash: [], powershell: [] }, hpos = { bash: 0, powershell: 0 };
  const root = h("div", { class: "stack", style: { gap: "14px" } });
  host.append(root);

  const out = h("div", { class: "sh-out", role: "log", "aria-live": "polite", tabindex: "0" });
  const input = h("input", { class: "sh-in", type: "text", autocomplete: "off", autocapitalize: "off", autocorrect: "off", spellcheck: "false", "aria-label": "Type a command",
    onkeydown: (e) => {
      if (e.key === "Enter") { e.preventDefault(); const v = input.value; input.value = ""; run(v); }
      else if (e.key === "ArrowUp") { e.preventDefault(); recall(-1); }
      else if (e.key === "ArrowDown") { e.preventDefault(); recall(1); }
    } });
  const promptEl = h("span", { class: "sh-prompt" });
  const term = h("div", { class: "sh-term bash", onclick: (e) => { if (!window.getSelection().toString()) input.focus(); } }, out, h("div", { class: "sh-line" }, promptEl, input));
  const tabBtns = {};
  const tabs = h("div", { class: "sh-tabs", role: "tablist", "aria-label": "Terminal type" }, ["bash", "powershell"].map((m) =>
    (tabBtns[m] = h("button", { type: "button", class: `sh-tab ${m}`, role: "tab", onclick: () => setMode(m) }, icon("terminal", 15), NAME[m]))));
  const pick = h("select", { class: "input", "aria-label": "Maintenance and clean-up commands", onchange: () => choose(pick.value) });
  const about = h("div", { class: "sh-about muted" });
  const send = h("button", { class: "btn sm", type: "button", disabled: true, onclick: () => sendPicked() }, icon("play", 15), "Send");

  function recall(d) {
    const hs = history[mode]; if (!hs.length) return;
    hpos[mode] = Math.max(0, Math.min(hs.length, hpos[mode] + d));
    input.value = hs[hpos[mode]] || "";
    setTimeout(() => input.setSelectionRange(input.value.length, input.value.length), 0);
  }
  function say(m, text, cls = "") { screens[m].push({ text, cls }); if (m === mode) paint(true); }
  function paint(stick) {
    const near = out.scrollHeight - out.scrollTop - out.clientHeight < 40;
    clear(out).append(...screens[mode].map((l) => h("div", { class: `sh-row ${l.cls}` }, l.text)));
    if (stick || near) out.scrollTop = out.scrollHeight;
  }
  function setMode(m) {
    mode = m; term.className = `sh-term ${m}`;
    for (const k in tabBtns) { tabBtns[k].classList.toggle("on", k === m); tabBtns[k].setAttribute("aria-selected", String(k === m)); }
    promptEl.textContent = PROMPT[m]; paint(true); drawAbout(); input.focus({ preventScroll: true });
  }
  function banner(m) {
    say(m, m === "bash" ? "Bash for the directory server. Type  help  for what works here." : "PowerShell for the directory. Active Directory commands are translated for Samba AD. Type  help  to see them.", "dim");
  }
  function drawAbout() {
    const c = sel;
    clear(about);
    if (!c) { about.append("Choose a command above to see what it does."); send.disabled = true; send.className = "btn sm"; return; }
    about.append(h("p", {}, c.about), h("p", { class: "sh-cmd" }, h("code", {}, c[mode])),
      h("span", { class: `chip ${c.changes ? "warn" : "ok"}` }, c.changes ? "Changes the directory: it asks for your admin password" : "Only looks: changes nothing"));
    send.disabled = false; send.className = "btn sm primary";
  }
  function choose(id) { sel = (data.catalog || []).find((c) => c.id === id) || null; drawAbout(); }
  function sendPicked() { if (sel && !busy) { run(sel[mode]); } }

  async function domainPassword() {
    return new Promise((res) => {
      const pw = h("input", { class: "input", type: "password", autocomplete: "off", "aria-label": "Domain Administrator password", onkeydown: (e) => { if (e.key === "Enter") { e.preventDefault(); go(); } } });
      let val = null;
      const go = () => { if (pw.value) { val = pw.value; m.close("ok"); } };
      const m = modal({ title: "Domain Administrator password", body: [h("p", { class: "muted", style: { marginBottom: "12px" } }, "Samba's DNS tools always check the domain Administrator's password, even to look. It is used for this one command and is not kept."), pw],
        actions: [{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Run", kind: "primary", close: false, onclick: go }] });
      m.done.then(() => { pw.value = ""; res(val); });
      setTimeout(() => pw.focus(), 50);
    });
  }

  async function run(line, extra = {}) {
    line = (line || "").trim(); if (!line || busy) return;
    const m = mode;
    if (!extra.retry) {
      say(m, `${PROMPT[m]} ${line}`, "cmd");
      const hs = history[m]; if (hs[hs.length - 1] !== line) hs.push(line); hpos[m] = hs.length;
      const lc = line.toLowerCase();
      if (lc === "clear" || lc === "cls" || lc === "clear-host") { screens[m].length = 0; paint(true); return; }
      if (lc === "help" || lc === "?" || lc === "get-help") { for (const t of (data.help[m] || [])) say(m, t, "dim"); return; }
    }
    busy = true; input.disabled = true; send.disabled = true;
    try {
      const r = await api("/api/directory/shell/run", { mode: m, line, ...extra });
      if (r.need === "admin") {
        say(m, "This command changes the directory, so it needs your admin password.", "dim");
        const pw = await askAdmin(`Run on the directory server: ${r.shown[0]}`);
        busy = false; if (pw) return run(line, { ...extra, admin_password: pw, retry: true });
        say(m, "Cancelled.", "dim"); return;
      }
      if (r.need === "domain") {
        const pw = await domainPassword();
        busy = false; if (pw) return run(line, { ...extra, domain_password: pw, retry: true });
        say(m, "Cancelled.", "dim"); return;
      }
      for (const n of r.notes || []) say(m, n, "dim");
      for (const s of r.steps || []) {
        say(m, `→ ${s.shown}`, "shown");
        if (s.output && s.output.trim()) say(m, s.output.replace(/\s+$/, ""), s.exit ? "err" : "");
        if (s.exit) say(m, `The command ended with an error (code ${s.exit}).`, "err");
        else if (!(s.output && s.output.trim())) say(m, "Done. (No output.)", "dim");
      }
      if (r.demo) say(m, "Preview: this answer is made up. Nothing real was run.", "dim");
    } catch (e) {
      say(m, e.message || "That did not work.", "err");
    } finally {
      busy = false; input.disabled = false; drawAbout(); input.focus({ preventScroll: true }); paint(true);
    }
  }

  async function start() {
    try { data = await api("/api/directory/shell"); } catch (e) { clear(root).append(h("div", { class: "dir-note bad", role: "alert" }, e.message)); return; }
    if (dead) return;
    const groups = [];
    for (const c of data.catalog) { let g = groups.find((x) => x.name === c.group); if (!g) groups.push(g = { name: c.group, items: [] }); g.items.push(c); }
    pick.append(h("option", { value: "" }, "Choose a maintenance or clean-up command…"), groups.map((g) => h("optgroup", { label: g.name }, g.items.map((c) => h("option", { value: c.id }, c.title + (c.changes ? "  (changes things)" : "")))))); 
    clear(root).append(
      h("div", { class: "card stack", style: { gap: "12px" } },
        h("h2", {}, "Terminal"),
        h("p", { class: "muted" }, "Type Bash or PowerShell commands for your directory. PowerShell Active Directory commands are turned into the samba-tool commands that Samba AD understands, and the command it ran is shown above each answer."),
        data.needs_update ? h("div", { class: "dir-note warn", role: "note" }, icon("alert", 18), h("div", {}, "The directory server needs a newer system disc once before the terminal can run commands. On the Directory page press “Build a newer system disc”, then “Switch to the newer system”.")) : null,
        h("div", { class: "sh-pick" }, h("label", {}, "Best-practice maintenance and clean-up"), h("div", { class: "row", style: { gap: "8px", flexWrap: "nowrap" } }, pick, send), about)),
      h("div", { class: "sh-box" }, tabs, term));
    banner("bash"); banner("powershell");
    setMode("bash");
  }
  start();
  return { destroy() { dead = true; } };
}
