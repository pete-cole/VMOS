// Directory Services: the Terminal tab. Two real terminal windows for the directory, Bash (white on black) and PowerShell (white on PowerShell blue), drawn with
// xterm.js like the terminal on the Developers page. What is typed is turned into the samba-tool command that Samba AD understands (vmos/dirshell.py), the command
// that really ran is printed above its answer, and it is run on the directory server. Ctrl+V (or Shift+Insert, or the phone's Paste) pastes at the slow,
// one-key-at-a-time pace used for pasting into a machine's screen (vmos/static/js/clip.js): a pasted line is typed in and, when it ends with a new line, run;
// Esc or Ctrl+C stops what is left of a paste. A drop-down of maintenance and clean-up commands types the chosen command into the open window and runs it.
// The look is set here (theme and inline styles), not in app.css, so a browser holding an older style sheet still shows the right colours.
import { h, icon, clear, modal, askAdmin } from "../dom.js";
import { api } from "../api.js";

const NAME = { bash: "Bash", powershell: "PowerShell" };
const PROMPT = { bash: "Bash:/$ ", powershell: "ps:/> " };
const LOOK = {
  bash: { background: "#000000", foreground: "#ffffff", cursor: "#ffffff", cursorAccent: "#000000", selectionBackground: "#4b5563" },
  powershell: { background: "#012456", foreground: "#ffffff", cursor: "#ffffff", cursorAccent: "#012456", selectionBackground: "#3a6ea5" },
};
const PASTE_DELAY = 14;                                    // milliseconds between pasted keys: the slow pace
const FONT = 'ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace';

let xtermReady = null;
function loadXterm() {
  if (window.Terminal && window.FitAddon) return Promise.resolve();
  if (xtermReady) return xtermReady;
  const add = (src) => new Promise((ok, no) => { const s = document.createElement("script"); s.src = src; s.onload = ok; s.onerror = () => no(new Error("The terminal's display files could not be loaded.")); document.head.append(s); });
  document.head.append(h("link", { rel: "stylesheet", href: "/static/vendor/xterm/xterm.css" }));
  xtermReady = add("/static/vendor/xterm/xterm.js").then(() => add("/static/vendor/xterm/addon-fit.js")).catch((e) => { xtermReady = null; throw e; });
  return xtermReady;
}

const C = { dim: "\x1b[2m", bold: "\x1b[1m", red: "\x1b[91m", cyan: "\x1b[96m", off: "\x1b[0m" };

export function mountShell(host) {
  let dead = false, data = null, mode = "bash", sel = null;
  const root = h("div", { class: "stack", style: { gap: "14px" } });
  host.append(root);
  const T = {};                                            // per window: { x, fit, el, buf, pos, hist, hpos, busy, queue, timer }

  const pick = h("select", { class: "input", "aria-label": "Maintenance and clean-up commands", onchange: () => choose(pick.value) });
  const about = h("div", { class: "muted", style: { display: "grid", gap: "6px", minHeight: "20px" } });
  const send = h("button", { class: "btn sm", type: "button", disabled: true, onclick: () => sendPicked() }, icon("play", 15), "Send");
  const tabBtns = {}, wrap = h("div", { style: { border: "1px solid var(--line)", borderRadius: "14px", overflow: "hidden", background: "#000" } });
  const tabsEl = h("div", { role: "tablist", "aria-label": "Terminal type", style: { display: "flex", gap: "2px", padding: "6px 8px 0", background: "#15171c", overflowX: "auto" } },
    ["bash", "powershell"].map((m) => (tabBtns[m] = h("button", { type: "button", role: "tab", onclick: () => setMode(m),
      style: { display: "inline-flex", alignItems: "center", gap: "7px", padding: "9px 18px", border: "0", borderRadius: "9px 9px 0 0", font: "inherit", fontWeight: "600", cursor: "pointer", whiteSpace: "nowrap",
        background: m === "bash" ? "#000000" : "#012456", color: "#ffffff" } }, icon("terminal", 15), NAME[m]))));
  const panes = h("div", {});
  wrap.append(tabsEl, panes);

  // ---- one terminal window ------------------------------------------------------------------------------------------------------
  function make(m) {
    const el = h("div", { style: { height: "min(62vh, 480px)", minHeight: "300px", padding: "8px 10px", background: LOOK[m].background, display: m === mode ? "block" : "none" }, "aria-label": `${NAME[m]} terminal` });
    panes.append(el);
    const x = new window.Terminal({ fontFamily: FONT, fontSize: 14, cursorBlink: true, scrollback: 5000, convertEol: true, theme: LOOK[m], allowProposedApi: true });
    const fit = new window.FitAddon.FitAddon();
    x.loadAddon(fit);
    x.open(el);
    const t = T[m] = { x, fit, el, buf: "", pos: 0, hist: [], hpos: 0, busy: false, queue: [], timer: 0 };
    x.onData((d) => input(m, d));
    const ro = new ResizeObserver(() => { if (el.offsetParent) { try { fit.fit(); } catch { /* hidden */ } } });
    ro.observe(el); t.ro = ro;
    x.write(C.dim + (m === "bash" ? "Bash for the directory server. Type  help  for what works here. Ctrl+V pastes." : "PowerShell for the directory. Active Directory commands are translated for Samba AD. Type  help  to see them. Ctrl+V pastes.") + C.off + "\r\n");
    prompt(m);
    return t;
  }
  const line = (m) => { const t = T[m]; t.x.write("\r\x1b[K" + C.bold + PROMPT[m] + C.off + t.buf); if (t.pos < t.buf.length) t.x.write(`\x1b[${t.buf.length - t.pos}D`); };
  const prompt = (m) => { const t = T[m]; t.buf = ""; t.pos = 0; t.hpos = t.hist.length; t.x.write("\r" + C.bold + PROMPT[m] + C.off); };
  const out = (m, s, cls = "") => T[m].x.write((cls || "") + String(s).replace(/\r?\n/g, "\r\n") + (cls ? C.off : "") + "\r\n");

  // ---- keys and paste -----------------------------------------------------------------------------------------------------------
  function input(m, d) {
    const t = T[m];
    if (t.busy) { if (d === "\x03") { t.queue.length = 0; out(m, "^C (the command is still running on the server; its answer will still appear)", C.dim); } return; }
    if (d === "\x03" || d === "\x1b") {                    // Ctrl+C or Esc: stop what is left of a paste, and (Ctrl+C) abandon the line
      const had = t.queue.length; t.queue.length = 0; clearTimeout(t.timer); t.timer = 0;
      if (d === "\x03") { t.x.write("^C\r\n"); prompt(m); } else if (had) { out(m, "", ""); out(m, "Paste stopped.", C.dim); line(m); }
      return;
    }
    const chars = [...d];
    const esc = d.startsWith("\x1b") || (chars.length === 1 && chars[0] < " ") || d === "\x7f";
    if (esc) return key(m, d);
    for (const c of chars) t.queue.push(c);                // typed or pasted text: typed one key at a time, slowly when it is more than one key
    pump(m, chars.length > 1 ? PASTE_DELAY : 0);
  }
  function pump(m, delay) {
    const t = T[m];
    if (t.timer || t.busy) return;
    const step = () => {
      t.timer = 0;
      if (!t.queue.length || t.busy) return;
      const c = t.queue.shift();
      if (c === "\r" || c === "\n") { if (t.queue[0] === "\n" && c === "\r") t.queue.shift(); submit(m); }
      else if (c >= " " && c !== "\x7f") { t.buf = t.buf.slice(0, t.pos) + c + t.buf.slice(t.pos); t.pos++; if (t.pos === t.buf.length) t.x.write(c); else line(m); }
      if (t.queue.length && !t.busy) t.timer = setTimeout(step, delay);
    };
    if (delay) t.timer = setTimeout(step, 0); else { while (t.queue.length && !t.busy) step(); }
    if (!delay && t.queue.length && !t.busy) t.timer = setTimeout(step, 0);
  }
  function key(m, d) {
    const t = T[m];
    if (d === "\r") return submit(m);
    if (d === "\x7f" || d === "\b") { if (t.pos > 0) { t.buf = t.buf.slice(0, t.pos - 1) + t.buf.slice(t.pos); t.pos--; line(m); } return; }
    if (d === "\x1b[3~") { t.buf = t.buf.slice(0, t.pos) + t.buf.slice(t.pos + 1); return line(m); }
    if (d === "\x1b[D") { if (t.pos > 0) { t.pos--; t.x.write("\x1b[D"); } return; }
    if (d === "\x1b[C") { if (t.pos < t.buf.length) { t.pos++; t.x.write("\x1b[C"); } return; }
    if (d === "\x1b[H" || d === "\x1b[1~" || d === "\x01" || d === "\x1bOH") { t.pos = 0; return line(m); }
    if (d === "\x1b[F" || d === "\x1b[4~" || d === "\x05" || d === "\x1bOF") { t.pos = t.buf.length; return line(m); }
    if (d === "\x15") { t.buf = t.buf.slice(t.pos); t.pos = 0; return line(m); }
    if (d === "\x0c") { t.x.clear(); t.x.write("\x1b[2J\x1b[H"); return line(m); }
    if (d === "\x1b[A" || d === "\x1b[B") {
      if (!t.hist.length) return;
      t.hpos = Math.max(0, Math.min(t.hist.length, t.hpos + (d === "\x1b[A" ? -1 : 1)));
      t.buf = t.hist[t.hpos] || ""; t.pos = t.buf.length; return line(m);
    }
  }

  // ---- running a line -----------------------------------------------------------------------------------------------------------
  async function submit(m, text) {
    const t = T[m];
    const cmd = (text != null ? text : t.buf).trim();
    t.x.write("\r\n");
    t.buf = ""; t.pos = 0;
    if (!cmd) return prompt(m);
    if (t.hist[t.hist.length - 1] !== cmd) t.hist.push(cmd);
    t.hpos = t.hist.length;
    const lc = cmd.toLowerCase();
    if (lc === "clear" || lc === "cls" || lc === "clear-host") { t.x.clear(); t.x.write("\x1b[2J\x1b[H"); return prompt(m); }
    if (lc === "help" || lc === "?" || lc === "get-help") { for (const l of (data.help[m] || [])) out(m, l, C.dim); return prompt(m); }
    t.busy = true; drawAbout();
    try { await runOnServer(m, cmd, {}); }
    catch (e) { out(m, e.message || "That did not work.", C.red); }
    t.busy = false; drawAbout();
    if (!dead) { prompt(m); if (t.queue.length) pump(m, PASTE_DELAY); }
  }
  async function runOnServer(m, cmd, extra) {
    const r = await api("/api/directory/shell/run", { mode: m, line: cmd, ...extra });
    if (r.need === "admin") {
      out(m, "This command changes the directory, so it needs your admin password.", C.dim);
      const pw = await askAdmin(`Run on the directory server: ${r.shown[0]}`);
      if (!pw) return out(m, "Cancelled.", C.dim);
      return runOnServer(m, cmd, { ...extra, admin_password: pw });
    }
    if (r.need === "domain") {
      const pw = await domainPassword();
      if (!pw) return out(m, "Cancelled.", C.dim);
      return runOnServer(m, cmd, { ...extra, domain_password: pw });
    }
    for (const n of r.notes || []) out(m, n, C.dim);
    for (const s of r.steps || []) {
      out(m, `→ ${s.shown}`, C.cyan);
      if (s.output && s.output.trim()) out(m, s.output.replace(/\s+$/, ""), s.exit ? C.red : "");
      if (s.exit) out(m, `The command ended with an error (code ${s.exit}).`, C.red);
      else if (!(s.output && s.output.trim())) out(m, "Done. (No output.)", C.dim);
    }
    if (r.demo) out(m, "Preview: this answer is made up. Nothing real was run.", C.dim);
  }
  function domainPassword() {
    return new Promise((res) => {
      const pw = h("input", { class: "input", type: "password", autocomplete: "off", "aria-label": "Domain Administrator password", onkeydown: (e) => { if (e.key === "Enter") { e.preventDefault(); go(); } } });
      let val = null;
      const go = () => { if (pw.value) { val = pw.value; mm.close("ok"); } };
      const mm = modal({ title: "Domain Administrator password", body: [h("p", { class: "muted", style: { marginBottom: "12px" } }, "Samba's DNS tools always check the domain Administrator's password, even to look. It is used for this one command and is not kept."), pw],
        actions: [{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Run", kind: "primary", close: false, onclick: go }] });
      mm.done.then(() => { pw.value = ""; res(val); });
      setTimeout(() => pw.focus(), 50);
    });
  }

  // ---- the drop-down ------------------------------------------------------------------------------------------------------------
  function drawAbout() {
    clear(about);
    const busy = !!(T[mode] && T[mode].busy);
    if (!sel) { about.append("Choose a command above to see what it does."); send.disabled = true; send.className = "btn sm"; return; }
    about.append(h("p", { style: { margin: 0 } }, sel.about), h("p", { style: { margin: 0 } }, h("code", { style: { fontFamily: "var(--mono)", fontSize: "13px", wordBreak: "break-all" } }, sel[mode])),
      h("span", { class: `chip ${sel.changes ? "warn" : "ok"}`, style: { justifySelf: "start", width: "fit-content" } }, sel.changes ? "Changes the directory: it asks for your admin password" : "Only looks: changes nothing"));
    send.disabled = busy; send.className = busy ? "btn sm" : "btn sm primary";
  }
  function choose(id) { sel = (data.catalog || []).find((c) => c.id === id) || null; drawAbout(); }
  function sendPicked() {
    const t = T[mode];
    if (!sel || !t || t.busy) return;
    t.queue.length = 0; clearTimeout(t.timer); t.timer = 0;
    t.buf = sel[mode]; t.pos = t.buf.length; line(mode);   // typed into the window as if by hand, then run
    t.x.focus(); submit(mode);
  }
  function setMode(m) {
    mode = m;
    for (const k in tabBtns) {
      const on = k === m;
      tabBtns[k].setAttribute("aria-selected", String(on));
      tabBtns[k].style.opacity = on ? "1" : "0.55";
      tabBtns[k].style.boxShadow = on ? "inset 0 -3px 0 #ffffff" : "none";
      if (T[k]) T[k].el.style.display = on ? "block" : "none";
    }
    if (T[m]) { setTimeout(() => { try { T[m].fit.fit(); } catch { /* not laid out */ } T[m].x.focus(); }, 0); }
    drawAbout();
  }

  async function start() {
    try { await loadXterm(); data = await api("/api/directory/shell"); } catch (e) { clear(root).append(h("div", { class: "dir-note bad", role: "alert" }, e.message)); return; }
    if (dead) return;
    const groups = [];
    for (const c of data.catalog) { let g = groups.find((x) => x.name === c.group); if (!g) groups.push(g = { name: c.group, items: [] }); g.items.push(c); }
    pick.append(h("option", { value: "" }, "Choose a maintenance or clean-up command…"), groups.map((g) => h("optgroup", { label: g.name }, g.items.map((c) => h("option", { value: c.id }, c.title + (c.changes ? "  (changes things)" : ""))))));
    clear(root).append(
      h("div", { class: "card stack", style: { gap: "12px" } },
        h("h2", {}, "Terminal"),
        h("p", { class: "muted" }, "Two terminal windows for your directory. Type Bash or PowerShell commands, or paste them with Ctrl+V. PowerShell Active Directory commands are turned into the samba-tool commands that Samba AD understands, and the command it ran is shown above each answer."),
        data.needs_update ? h("div", { class: "dir-note warn", role: "note" }, icon("alert", 18), h("div", {}, "The directory server needs a newer system disc once before the terminal can run commands. On the Directory page press “Build a newer system disc”, then “Switch to the newer system”.")) : null,
        h("div", { style: { display: "grid", gap: "8px" } }, h("label", { style: { fontWeight: "600" } }, "Best-practice maintenance and clean-up"),
          h("div", { class: "row", style: { gap: "8px", flexWrap: "nowrap" } }, h("span", { style: { flex: 1, minWidth: 0, display: "flex" } }, pick), send), about)),
      wrap);
    pick.style.flex = "1"; pick.style.minWidth = "0";
    make("bash"); make("powershell");
    setMode("bash");
  }
  start();
  return { destroy() { dead = true; for (const m in T) { clearTimeout(T[m].timer); if (T[m].ro) T[m].ro.disconnect(); try { T[m].x.dispose(); } catch { /* gone */ } } } };
}
