// Jobs: best-practice maintenance, each one switched on or off on its own, run on a schedule or right now, with its last result kept on the page.
import { h, icon, clear, modal, toast, askAdmin, copyText, ago } from "../dom.js";
import { api } from "../api.js";
import { S } from "../store.js";

const WEEKDAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];

export function mount() {
  let jobs = [], sshKey = null, poll = null;
  const list = h("div", {});
  const el = h("div", {},
    h("div", { class: "pagehead" }, h("h1", {}, "Jobs"),
      h("p", { class: "muted" }, "Best-practice maintenance you can turn on or off, run right now, or watch happen. A step-by-step job builder for anything else is coming next.")),
    list);

  async function load() {
    let r;
    try { r = await api("/api/jobs"); } catch (e) { toast(e.message, "error"); return; }
    jobs = r.jobs; sshKey = r.ssh_key;
    paint();
    const running = jobs.some((j) => j.running);
    if (running && !poll) poll = setInterval(load, 3000);
    if (!running && poll) { clearInterval(poll); poll = null; }
  }

  function paint() {
    clear(list);
    for (const j of jobs) list.append(card(j));
  }

  async function setEnabled(jid, on) {
    const pw = await askAdmin(on ? "Turn this job on?" : "Turn this job off?");
    if (pw == null) return;
    try { await api(`/api/jobs/${jid}/enabled`, { admin_password: pw, enabled: on }); toast(on ? "Turned on." : "Turned off.", "ok"); }
    catch (e) { toast(e.message, "error"); }
    load();
  }

  async function runNow(jid) {
    const pw = await askAdmin("Run this job now?");
    if (pw == null) return;
    try { await api(`/api/jobs/${jid}/run`, { admin_password: pw }); toast("Started.", "ok"); }
    catch (e) { toast(e.message, "error"); }
    load();
  }

  function outputDialog(j) {
    modal({ title: `${j.name} — last result`, wide: true, closable: true, body: [
      h("p", { class: "muted" }, j.last_summary || "(no summary)"),
      // .input's own CSS fixes height at 44px (right for a one-line field, wrong here) -- height: "auto" below overrides that so this box
      // actually grows with its content, up to maxHeight, instead of the plain 44px slit text had to be scrolled inside sideways.
      h("pre", { class: "input", style: { whiteSpace: "pre-wrap", height: "auto", maxHeight: "50vh", overflow: "auto", fontFamily: "monospace", fontSize: "13px" } }, j.last_output || "(no output kept)"),
    ], actions: [{ label: "Close", kind: "ghost" }] });
  }

  function editDialog(j) {
    const freq = h("select", { class: "input" },
      h("option", { value: "off" }, "Off"), h("option", { value: "daily" }, "Daily"),
      h("option", { value: "weekly" }, "Weekly"), h("option", { value: "monthly" }, "Monthly"));
    freq.value = j.schedule.freq;
    const time = h("input", { class: "input", type: "time", value: j.schedule.time || "03:00" });
    const weekday = h("select", { class: "input" }, WEEKDAYS.map((w, i) => h("option", { value: String(i) }, w)));
    weekday.value = String(j.schedule.weekday ?? 6);
    const day = h("input", { class: "input", type: "number", min: 1, max: 28, value: j.schedule.day || 1 });
    // The pen test job's e-mail address now lives in its own "Set up"/Connection dialog instead, so it has no field here -- and this
    // dialog must not send "notify" at all for it, or saving just the schedule would silently blank out what was set there.
    const notify = j.kind === "ssh-vm" ? null : h("input", { class: "input", type: "email", placeholder: "you@example.com", value: j.notify || "" });
    const extra = h("div", {});
    const sync = () => {
      clear(extra);
      if (freq.value === "weekly") extra.append(h("div", { class: "field" }, h("label", {}, "Day of the week"), weekday));
      if (freq.value === "monthly") extra.append(h("div", { class: "field" }, h("label", {}, "Day of the month (1–28)"), day, h("span", { class: "hint" }, "A day that stays valid in every month.")));
    };
    freq.onchange = sync; sync();
    modal({ title: `Edit: ${j.name}`, kind: "admin", body: [
      h("div", { class: "field" }, h("label", {}, "How often"), freq), extra,
      h("div", { class: "field" }, h("label", {}, "Time of day"), time, h("span", { class: "hint" }, "This server's own clock.")),
      notify ? h("div", { class: "field" }, h("label", {}, "E-mail the result to (optional)"), notify) : null,
    ], actions: [{ label: "Cancel", kind: "ghost" }, { label: "Save", kind: "admin", icon: "check", close: false, onclick: async () => {
      const pw = await askAdmin("Save this job's schedule?");
      if (pw == null) return false;
      const schedule = { freq: freq.value, time: time.value };
      if (freq.value === "weekly") schedule.weekday = +weekday.value;
      if (freq.value === "monthly") schedule.day = +day.value;
      const body = { admin_password: pw, schedule };
      if (notify) body.notify = notify.value.trim();
      try { await api(`/api/jobs/${j.id}/schedule`, body); toast("Saved.", "ok"); load(); }
      catch (e) { toast(e.message, "error"); return false; }
    } }] });
  }

  function setupDialog(j) {
    const vm = h("select", { class: "input" }, h("option", { value: "" }, "Choose a machine…"),
      S.vms.filter((v) => !v.private).map((v) => h("option", { value: v.id }, v.name)));
    vm.value = (j.vm_gone ? "" : j.vm_id) || j.suggested_vm_id || "";       // the old Kali is gone: offer the suggested replacement, not the missing id
    const user = h("input", { class: "input", value: j.ssh_user || "kali", placeholder: "kali" });
    const port = h("input", { class: "input", type: "number", min: 1, max: 65535, value: j.ssh_port || 22 });
    // This job's own e-mail field: it lives here now, not in the generic "Edit schedule" dialog, so changing it never disturbs the
    // connection's checked/enabled state unless the machine, login or port actually changed too (see set_pentest_setup).
    const notify = h("input", { class: "input", type: "email", placeholder: "you@example.com", value: j.notify || "" });
    const keyBox = h("div", {});
    const paintKey = () => {
      clear(keyBox);
      if (sshKey) {
        keyBox.append(
          h("div", { class: "field" }, h("label", {}, "Public key"),
            h("textarea", { class: "input", readOnly: true, rows: 2, style: { fontFamily: "monospace", fontSize: "12px" } }, sshKey.public),
            h("span", { class: "hint" }, `Fingerprint ${sshKey.fingerprint}`)),
          h("div", { class: "field" }, h("label", {}, "Run this once on Kali, signed in as the login below, to let it in"),
            h("div", { class: "row", style: { gap: "8px" } },
              h("code", { style: { flex: 1, padding: "8px", overflowX: "auto", fontSize: "12px" } }, sshKey.command),
              h("button", { class: "btn sm", type: "button", onclick: () => copyText(sshKey.command) }, icon("copy", 14), "Copy"))));
      } else {
        keyBox.append(h("p", { class: "muted" }, "No connection key yet."));
      }
    };
    paintKey();
    const checked = h("div", {});
    const paintChecked = (c) => {
      clear(checked);
      if (c) checked.append(h("p", { class: "hint" }, c.ok ? `Connected, last checked ${ago(c.at)}.` : `Could not connect (checked ${ago(c.at)}): ${c.message}`));
    };
    paintChecked(j.checked);
    modal({ title: "Set up the Outside-In Pen Test", kind: "admin", wide: true, body: [
      h("p", { class: "muted" }, "Kali needs a connection key of its own, added to its login once, before this job can run."),
      keyBox,
      h("button", { class: "btn sm", type: "button", onclick: async () => {
        const pw = await askAdmin("Make a new connection key? A key already added to Kali's login will stop working until the new one is added too.");
        if (pw == null) return;
        try { sshKey = await api("/api/jobs/pentest/key", { admin_password: pw }); paintKey(); toast("Made a new key.", "ok"); }
        catch (e) { toast(e.message, "error"); }
      } }, icon("key", 15), sshKey ? "Make a new key" : "Make the connection key"),
      h("div", { class: "field", style: { marginTop: "14px" } }, h("label", {}, "Which machine is Kali"), vm),
      h("div", { class: "g2" },
        h("div", { class: "field" }, h("label", {}, "Login name on Kali"), user, h("span", { class: "hint" }, "Not root.")),
        h("div", { class: "field" }, h("label", {}, "SSH port"), port)),
      h("div", { class: "field" }, h("label", {}, "E-mail the result to (optional)"), notify),
      checked,
    ], actions: [{ label: "Close", kind: "ghost" },
      { label: "Save", kind: "", icon: "check", close: false, onclick: async () => {
        const pw = await askAdmin("Save this machine and login?");
        if (pw == null) return false;
        try { await api("/api/jobs/pentest/setup", { admin_password: pw, vm_id: vm.value, user: user.value.trim(), port: +port.value, notify: notify.value.trim() }); toast("Saved.", "ok"); load(); }
        catch (e) { toast(e.message, "error"); return false; }
      } },
      { label: "Check connection", kind: "admin", icon: "refresh", close: false, onclick: async () => {
        const pw = await askAdmin("Boot Kali and check the connection now? Kali goes back to sleep afterwards if this wakes it. This can take a minute or two.");
        if (pw == null) return false;
        try {
          await api("/api/jobs/pentest/setup", { admin_password: pw, vm_id: vm.value, user: user.value.trim(), port: +port.value, notify: notify.value.trim() });
          toast("Checking the connection…", "info");
          const r = await api("/api/jobs/pentest/check", { admin_password: pw });
          paintChecked(r.checked); toast("Connected.", "ok"); load();
          return false;
        } catch (e) { toast(e.message, "error"); return false; }
      } }] });
  }

  function card(j) {
    const toggle = h("input", { type: "checkbox", checked: j.enabled, disabled: j.kind === "ssh-vm" && !j.ready && !j.enabled,
      onchange: (e) => { const on = e.target.checked; e.target.checked = !on; setEnabled(j.id, on); } });
    const statusText = j.running ? "Running now…" : j.last_run ? `${j.last_status === "error" ? "Failed" : "Ran"} ${ago(j.last_run)}` : "Never run yet";
    return h("div", { class: "card", style: { marginBottom: "14px" } },
      h("div", { class: "row" }, icon(j.kind === "ssh-vm" ? "shield" : "clock", 22),
        h("b", { style: { flex: 1 } }, j.name),
        h("label", { class: "row", style: { gap: "8px", fontSize: "13px" }, title: j.enabled ? "Turn off" : "Turn on" }, toggle, j.enabled ? "On" : "Off")),
      h("p", { class: "muted", style: { margin: "6px 0 8px" } }, j.about),
      h("p", { class: "hint" }, j.schedule_text, " · ", statusText, j.notify ? ` · e-mails ${j.notify}` : ""),
      j.running && j.tail && j.tail.length ? h("pre", { style: {
        margin: "6px 0 0", padding: "7px 10px", background: "rgba(255,255,255,0.04)", border: "1px solid var(--line)", borderRadius: "8px",
        fontFamily: "monospace", fontSize: "11.5px", lineHeight: "1.5", color: "var(--muted)", whiteSpace: "pre-wrap", wordBreak: "break-all",
      } }, j.tail.join("\n")) : null,
      j.vm_gone ? h("button", { class: "chip bad", style: { whiteSpace: "normal", borderRadius: "14px", padding: "8px 10px", marginTop: "8px", textAlign: "left", cursor: "pointer" }, onclick: () => setupDialog(j) },
        icon("alert", 15), "The Kali machine this job used no longer exists. Choose a new Kali machine \u2014 it is left out of SmartSecurity automatically.") : null,
      j.kind === "ssh-vm" && !j.ready && !j.vm_gone ? h("p", { class: "chip warn", style: { whiteSpace: "normal", borderRadius: "14px", padding: "8px 10px", marginTop: "8px" } },
        icon("alert", 15), "Needs the one-time connection set up below before it can run.") : null,
      h("div", { class: "row", style: { gap: "8px", marginTop: "12px", flexWrap: "wrap" } },
        h("button", { class: "btn sm", disabled: j.running || (j.kind === "ssh-vm" && !j.ready), onclick: () => runNow(j.id) }, icon("play", 15), "Run now"),
        h("button", { class: "btn sm", onclick: () => editDialog(j) }, icon("sliders", 15), "Edit schedule"),
        j.last_run ? h("button", { class: "btn sm", onclick: () => outputDialog(j) }, icon("terminal", 15), "View last result") : null,
        j.kind === "ssh-vm" ? h("button", { class: "btn sm", onclick: () => setupDialog(j) }, icon("key", 15), j.ready ? "Connection" : "Set up") : null));
  }

  load();
  return { el, update: load };
}
