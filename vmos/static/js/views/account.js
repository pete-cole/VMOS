import { h, icon, toast, modal, clear, fmtBytes, ago, copyText, confirmDialog } from "../dom.js";
import { api } from "../api.js";
import { S, refreshExtra } from "../store.js";
import { withAdmin, pwField } from "../actions.js";
import { go } from "../nav.js";

// A small step-by-step wizard inside a modal (the same pattern VM Backups & Disaster Recovery uses for its own guided setup/restore).
// steps: [{heading, text?, build(): Node, validate()?: "" | message, finishLabel?, finishIcon?, onFinish()?: Promise<bool>}].
function stepWizard(title, steps) {
  let idx = 0, err = "";
  const m = modal({ title, wide: true, closable: true, body: [], actions: [] });
  function paint() {
    const stp = steps[idx];
    clear(m.body).append(
      steps.length > 1 ? h("div", { class: "muted", style: { fontSize: "13px", marginBottom: "2px" } }, `Step ${idx + 1} of ${steps.length}`) : null,
      h("h3", { style: { margin: "0 0 4px" } }, stp.heading),
      stp.text ? h("p", { class: "muted", style: { margin: "0 0 14px" } }, stp.text) : null,
      stp.build(),
      err ? h("p", { class: "hint", style: { color: "var(--bad)", marginTop: "10px" } }, err) : null);
    const last = idx === steps.length - 1;
    m.setActions([
      { label: "Cancel", kind: "ghost", value: "no" },
      ...(idx > 0 ? [{ label: "Back", kind: "ghost", close: false, onclick: () => { idx--; err = ""; paint(); return false; } }] : []),
      { label: last ? (stp.finishLabel || "Finish") : "Next", kind: "primary", icon: last ? (stp.finishIcon || "check") : "right", close: false,
        onclick: async () => {
          const problem = stp.validate ? stp.validate() : "";
          if (problem) { err = problem; paint(); return false; }
          err = "";
          if (last) { const ok = await stp.onFinish(); if (!ok) { paint(); return false; } m.close("ok"); return false; }
          idx++; paint(); return false;
        } },
    ]);
  }
  paint();
  return m;
}

function describe(e) {
  const vm = (id) => (S.vms.find((v) => v.id === id) || {}).name || "a machine";
  const A = { "file.commit": "saving an edit", "vm.delete": "deleting a machine", transfer: "sending a file between machines", "gateway.window": "opening a network window", "snapshot.protect": "locking a restore point", "snapshot.unprotect": "unlocking a restore point", "snapshot.override": "discarding a locked restore point", "audit.read": "reading this log",
    "backuparchive.destination": "setting the Archive Backups destination", "backuparchive.run": "archiving backups now", "backuparchive.delete": "deleting a backup archive", "backuparchive.restore.browse": "looking for backups to restore", "backuparchive.restore.stage": "downloading a backup archive" };
  switch (e.event) {
    case "vault.init": return ["shield", "Vault created", ""]; case "vault.unlock": return ["unlock", `Vault unlocked${e.via === "phone" ? " with the phone" : ""}${e.key_s == null ? "" : ` (checking the password ${e.key_s} s, opening ${e.open_s} s${e.step ? `, slowest part: ${e.step}` : ""})`}`, ""]; case "slow.request": return ["info", `A page took ${e.secs} seconds to start answering: ${e.path}`, ""];
    case "vm.create": return ["plus", `Machine “${e.name}” created`, ""]; case "vm.import": return ["download", "A disk image was imported", ""];
    case "vm.open": return ["play", `${vm(e.vm)} ${e.resumed ? "resumed" : "started"}`, ""]; case "vm.suspend": return ["pause", `${vm(e.vm)} frozen`, ""]; case "vm.stop": return ["power", `${vm(e.vm)} powered off`, ""];
    case "vm.update": return ["sliders", `${vm(e.vm)} settings changed`, ""];
    case "admin.ok": return ["key", `Admin approved ${A[e.action] || e.action}`, "admin"]; case "admin.denied": return ["alert", `Wrong admin password while ${A[e.action] || e.action}`, "bad"];
    case "snapshot.take": return ["rewind", `Restore point made for ${vm(e.vm)}`, ""]; case "snapshot.restore": return ["rewind", `${vm(e.vm)} rolled back`, ""]; case "snapshot.rotation_blocked": return ["alert", "A locked restore point blocked automatic rotation", "warn"];
    case "transfer.done": return ["share", `File “${e.name}” sent from ${vm(e.src)} to ${vm(e.dst)}`, ""]; case "gateway.window": return ["wifi", `Network window opened to ${e.dst}:${e.port}`, ""];
    case "backup.done": return ["drive", "Backup completed", ""]; case "backup.skipped": return ["alert", `A weekly backup was not made: ${e.why || "not enough room"}`, "warn"];
    case "backup.tidied": return ["drive", e.removed ? `Backups older than ${e.keep_days || 14} days merged into the next one (${e.removed} removed, ${fmtBytes(e.freed || 0)} freed)` : `Old backups were not merged: ${e.skipped}`, e.removed ? "" : "warn"]; case "backup.tidy_failed": return ["alert", `Tidying old backups stopped: ${e.err || "an error"}`, "warn"]; case "image.upload": return ["upload", `Image “${e.name}” added to the library`, ""]; case "image.delete": return ["trash", `Image “${e.name}” removed`, ""];
    case "backuparchive.done": return ["box", `Backups archived to ${e.name || "storage"}${e.sets ? ` (${e.sets} set${e.sets === 1 ? "" : "s"})` : ""}`, ""]; case "backuparchive.skipped": return ["alert", `Archiving backups was not done: ${e.why || "nothing to archive"}`, "warn"]; case "backuparchive.failed": return ["alert", `Archiving backups failed: ${e.err || "an error"}`, "warn"];
    case "backuparchive.deleted": return ["trash", `Backup archive “${e.name}” deleted`, ""]; case "backuparchive.restore.staged": return ["download", `A backup archive was downloaded and opened (${e.sets} set${e.sets === 1 ? "" : "s"} inside)`, ""]; case "backuparchive.restored": return ["rewind", "This server was restored from a backup, and is restarting", "admin"];
    case "maint.apply": return ["file", `Written into ${vm(e.vm)} while it was switched off: ${e.status} (${e.detail || ""})`, e.status === "applied" ? "" : "warn"];
    case "credentials.volume_changed": return ["key", "Volume password changed", "admin"]; case "credentials.admin_changed": return ["key", "Admin password changed", "admin"];
    default: return ["info", e.event, ""];
  }
}
/** The passwords and backups tab (which = "account") and the activity log tab (which = "log"). */
export function mount(which = "account") {
  const log = h("div"), backups = h("div"), archiveBody = h("div");
  async function showLog() {
    try { await withAdmin("Reading the activity log needs your admin password.", async (pw) => {
      const r = await api("/api/audit", { admin_password: pw });
      clear(log).append(h("div", { class: `chip ${r.chain_ok ? "ok" : "bad"}`, style: { marginBottom: "10px" } }, icon(r.chain_ok ? "shield" : "alert", 15), r.chain_ok ? "Log is intact: no entry has been altered" : `Tampering detected at entry ${r.bad_line}`),
        h("div", { class: "tl" }, r.events.slice().reverse().map((e) => { const [ic, t, k] = describe(e); return h("div", { class: "ev" }, h("span", { class: "t" }, ago(e.ts)), h("span", { style: { color: k === "bad" ? "var(--bad)" : k === "admin" ? "var(--admin)" : k === "warn" ? "var(--warn)" : "var(--faint)" } }, icon(ic, 18)), h("span", {}, t)); })));
    }); } catch { /* shown */ }
  }
  async function loadBackups() {
    const r = (await api("/api/backups")).backups;
    clear(backups).append(r.length ? h("div", { class: "stack", style: { gap: "8px" } }, r.map((b) => h("div", { class: "libitem" }, icon("drive", 18), h("div", { style: { flex: 1 } }, h("b", { class: "mono" }, b.name), h("div", { class: "hint" }, `${ago(b.mtime)} · ${fmtBytes(b.size)}`, b.complete === false ? " · unfinished: what it saved is merged into the next backup" : ""))))) : h("p", { class: "hint" }, "No backups yet."),
      r.length ? h("div", { class: "row", style: { marginTop: "10px" } },
        h("button", { class: "btn sm", onclick: () => restoreWizard() }, icon("rewind", 15), "Restore from a backup"),
        h("button", { class: "btn sm ghost", onclick: () => howRestore(r) }, "Advanced: use a terminal instead")) : null);
  }
  function howRestore(r) {
    const asc = r.slice().reverse();                                           // oldest first; the last set used must be a finished one (it carries the index and the restore points)
    let last = -1; asc.forEach((b, i) => { if (b.complete !== false) last = i; });
    if (last < 0) { toast("There is no finished backup yet.", "error"); return; }
    const sets = asc.slice(0, last + 1).map((b) => `/var/lib/vmos/backups/${b.name}`).join(" ");
    const cmd = `sudo systemctl stop vmos\nsudo -u vmos /opt/vmos/venv/bin/python -m vmos restore-backup ${sets} --into /var/lib/vmos/vault-restored\nsudo mv /var/lib/vmos/vault /var/lib/vmos/vault-old && sudo mv /var/lib/vmos/vault-restored /var/lib/vmos/vault\nsudo systemctl start vmos`;
    modal({ title: "Restore from a backup (terminal, advanced)", wide: true, body: [h("p", { class: "muted", style: { marginBottom: "10px" } }, "Restoring replaces the whole vault, so this does it from a terminal on the server rather than the browser. The commands below use your real backup names, oldest first. The old vault is kept as vault-old until you delete it."), h("div", { class: "codebox" }, cmd, h("button", { class: "btn sm ghost", onclick: () => copyText(cmd) }, icon("copy", 15))), h("p", { class: "hint", style: { marginTop: "10px" } }, "You will be asked for your volume password. Backups are a chain: keep every set from the first one."), h("p", { class: "hint" }, "The guided restore above does this for you, from the browser, for a single backup or a backup archive — use this only if that does not fit your situation.")], actions: [{ label: "Close", kind: "primary" }] });
  }

  // ---- Archive Backups: a guided restore wizard, over a plain modal (chooseSource) for picking + downloading the source, then a stepWizard
  // for opening it with its volume password, confirming, and applying + watching the restart. ----------------------------------------------
  function chooseSource(candidates, adminPw) {
    return new Promise((resolve) => {
      let items = candidates, busy = false;
      const m = modal({ title: "Choose what to restore", wide: true, closable: true, body: [], actions: [] });
      function paintList() {
        clear(m.body).append(
          h("p", { class: "muted", style: { marginBottom: "10px" } }, "A backup kept on this server opens right away. A backup archive is downloaded and decrypted first."),
          h("div", { class: "stack", style: { gap: "6px" } }, items.map((c) => h("div", { class: "libitem", style: { cursor: "pointer" }, onclick: () => pick(c) },
            icon(c.kind === "staged" || c.kind === "remote" ? "download" : "drive", 18),
            h("div", { style: { flex: 1 } }, h("b", { class: "mono" }, c.name), h("div", { class: "hint" }, `${ago(c.time)}${c.kind === "remote" ? " · a backup archive" : c.kind === "local" ? " · kept on this server" : ""}`)),
            icon("right", 16)))));
        m.setActions([{ label: "Cancel", kind: "ghost", onclick: () => { resolve(null); return true; } }]);
      }
      async function pick(c) {
        if (busy) return;
        if (c.kind !== "remote") { resolve(c); m.close("ok"); return; }
        busy = true;
        clear(m.body).append(h("div", { class: "row", style: { gap: "10px", alignItems: "center" } }, h("span", { class: "spin" }), `Downloading and decrypting “${c.name}”…`));
        m.setActions([]);
        try {
          const staged = await api("/api/backuparchive/restore/stage", { admin_password: adminPw, name: c.name });
          if (staged.sets.length === 1) { resolve({ kind: "staged", stage: staged.stage, name: staged.sets[0].name }); m.close("ok"); return; }
          items = staged.sets.map((s) => ({ name: s.name, time: s.time, kind: "staged", stage: staged.stage }));
          busy = false; paintList();
        } catch (e) { toast(e.message, "error"); busy = false; paintList(); }
      }
      if (items.length === 1) { pick(items[0]); return; }
      paintList();
    });
  }
  function watchRestoreRestart(job) {
    const m = modal({ title: "Restoring and restarting", closable: false, body: [], actions: [] });
    let tries = 0;
    const paint = (msg, spin = true) => clear(m.body).append(h("div", { class: "row", style: { gap: "10px", alignItems: "center" } }, spin ? h("span", { class: "spin" }) : icon("check", 20), h("div", {}, msg)));
    paint("Replacing this server's configuration and restarting Yado One…");
    async function tick() {
      tries++;
      let s;
      try { s = await fetch("/api/dev/deploy-status", { cache: "no-store", credentials: "same-origin" }).then((r) => r.json()); }
      catch { paint("The site is restarting…"); setTimeout(tick, 1200); return; }
      if (s && s.job === job && s.state !== "running") {
        if (s.state === "done") { paint("Done. Reloading…", false); setTimeout(() => location.reload(), 1200); }
        else {
          clear(m.body).append(h("p", {}, `The restart did not finish cleanly: ${s.message || "check the server."}`), h("p", { class: "hint" }, "Your configuration has already been replaced; only the restart step had a problem. Reloading signs you in again."));
          m.setActions([{ label: "Reload now", kind: "primary", onclick: () => location.reload() }]);
        }
        return;
      }
      if (tries > 150) { clear(m.body).append(h("p", {}, "This is taking a long time to come back.")); m.setActions([{ label: "Reload now", kind: "primary", onclick: () => location.reload() }]); return; }
      setTimeout(tick, 1200);
    }
    setTimeout(tick, 1000);
  }
  async function restoreWizard(preselected) {
    let adminPw, candidates;
    try {
      await withAdmin("Restoring replaces who exists, their roles and every setting on this server.", async (pw) => {
        adminPw = pw;
        if (!preselected) {
          const sources = await api("/api/backuparchive/restore/sources", { admin_password: pw });
          candidates = [...sources.local.map((s) => ({ ...s, kind: "local" })), ...sources.remote.map((a) => ({ ...a, kind: "remote" }))].sort((a, b) => b.time - a.time);
        }
      });
    } catch { return; }
    candidates = preselected ? [preselected] : candidates;
    if (!candidates.length) { toast("There is nothing to restore from yet: no finished backup and no backup archive.", "info"); return; }
    const source = await chooseSource(candidates, adminPw);
    if (!source) return;
    let check = null, approved = false, pwInput = null;
    stepWizard("Restore from a backup", [
      {
        heading: "Open the backup",
        text: `Opens “${source.name}” and shows what is inside. Nothing on this server changes yet.`,
        build() {
          pwInput = h("input", { class: "input", type: "password", autocomplete: "off", "aria-label": "Volume password" });
          return h("div", { class: "field" }, h("label", {}, "Volume password of the server this backup was made on"), pwInput);
        },
        validate: () => (pwInput.value ? "" : "Enter the volume password."),
        finishLabel: "Open", finishIcon: "right",
        async onFinish() {
          try { check = await api("/api/backuparchive/restore/check", { kind: source.kind, name: source.name, stage: source.stage || "", volume_password: pwInput.value }); return true; }
          catch (e) { toast(e.message, "error"); return false; }
        },
      },
      {
        heading: "Confirm the restore",
        text: "This replaces who exists, their roles, machine registrations and every setting on this server with what is in this backup, then restarts Yado One. Machine disks themselves are never touched by this.",
        build() {
          const made = check.summary.made ? new Date(check.summary.made * 1000).toLocaleString() : "an unknown time";
          return h("div", { class: "stack", style: { gap: "10px" } },
            h("div", { class: "libitem" }, icon("box", 18), h("div", {}, h("b", {}, `Made ${made}`), h("div", { class: "hint" }, `${check.summary.people} ${check.summary.people === 1 ? "person" : "people"} · ${check.summary.phones} paired phone${check.summary.phones === 1 ? "" : "s"} · ${check.summary.machines.length} machine${check.summary.machines.length === 1 ? "" : "s"} registered`))),
            check.summary.machines.length ? h("details", {}, h("summary", { class: "hint" }, "Machines in this backup"), h("ul", { class: "hint" }, check.summary.machines.map((mm) => h("li", {}, mm.name)))) : null,
            h("p", { class: "hint" }, "A machine listed here keeps its own disk only if it also has its own VM Backup & Disaster Recovery restore point — this kind of backup never copies machine disks."),
            h("label", { class: "row", style: { alignItems: "flex-start", gap: "8px" } }, h("input", { type: "checkbox", onchange: (e) => { approved = e.target.checked; } }), h("span", {}, "Yes, replace this server's configuration with this backup.")));
        },
        validate: () => (approved ? "" : "Tick the box to confirm."),
        finishLabel: "Restore and restart", finishIcon: "rewind",
        async onFinish() {
          try { const r = await api("/api/backuparchive/restore/apply", { token: check.token, approved: true }); watchRestoreRestart(r.job); return true; }
          catch (e) { toast(e.message, "error"); return false; }
        },
      },
    ]);
  }
  function changeVolume() {
    const np = pwField("nvp", "New volume password"), adm = h("input", { class: "input", type: "password", autocomplete: "off", id: "avp", "aria-label": "Admin password" });
    const m = modal({ title: "Change volume password", kind: "admin", body: [np.el, h("div", { class: "field" }, h("label", { for: "avp" }, "Admin password (to approve)"), adm)], actions: [{ label: "Cancel", kind: "ghost" }, { label: "Change password", kind: "admin", close: false, onclick: async () => { try { await api("/api/credentials/volume", { new_password: np.inp.value, admin_password: adm.value }); toast("Volume password changed. Use the new one next time you unlock.", "ok"); m.close(); } catch (e) { toast(e.message, "error"); } } }] });
  }
  function changeAdmin() {
    const cur = h("input", { class: "input", type: "password", autocomplete: "off", id: "cap", "aria-label": "Current admin password" }), np = pwField("nap", "New admin password");
    const m = modal({ title: "Change admin password", kind: "admin", body: [h("div", { class: "field" }, h("label", { for: "cap" }, "Current admin password"), cur), np.el], actions: [{ label: "Cancel", kind: "ghost" }, { label: "Change password", kind: "admin", close: false, onclick: async () => { try { await api("/api/credentials/admin", { new_password: np.inp.value, admin_password: cur.value }); toast("Admin password changed.", "ok"); m.close(); } catch (e) { toast(e.message, "error"); } } }] });
  }

  // ---- Archive Backups: moves finished backups off this server's own drive, to free the space; VM disks are never part of this (VM Backup &
  // Disaster Recovery already covers those, on its own schedule, to its own destinations). ------------------------------------------------
  async function manageArchives() {
    let pw, list;
    try { await withAdmin("Reading the list of backup archives.", async (p) => { pw = p; list = (await api("/api/backuparchive/list", { admin_password: p })).archives; }); } catch { return; }
    const m = modal({ title: "Backup archives", wide: true, body: [], actions: [{ label: "Close", kind: "primary" }] });
    function paint() {
      clear(m.body).append(list.length ? h("div", { class: "stack", style: { gap: "8px" } }, list.map((a) => h("div", { class: "libitem" }, icon("box", 18),
        h("div", { style: { flex: 1 } }, h("b", { class: "mono" }, a.name), h("div", { class: "hint" }, `${ago(a.mtime)} · ${fmtBytes(a.size)}`)),
        h("button", { class: "btn sm ghost", onclick: () => doRestore(a) }, icon("rewind", 15), "Restore from this"),
        h("button", { class: "btn sm ghost", onclick: () => doDelete(a) }, icon("trash", 15), "Delete")))) : h("p", { class: "hint" }, "No backup archives yet."));
    }
    async function doDelete(a) {
      if (!(await confirmDialog({ title: `Delete “${a.name}”?`, message: "This cannot be undone. The backups it holds will no longer be restorable from this archive.", confirm: "Delete", danger: true }))) return;
      try { await api("/api/backuparchive/delete", { name: a.name, admin_password: pw }); list = list.filter((x) => x.name !== a.name); paint(); toast("Archive deleted.", "ok"); await loadArchive(); } catch (e) { toast(e.message, "error"); }
    }
    async function doRestore(a) { m.close(); await restoreWizard({ name: a.name, time: a.mtime, kind: "remote" }); }
    paint();
  }
  async function archiveNow() {
    try { await withAdmin("Archiving now copies every finished backup to storage and frees the space it used here.", async (pw) => { await api("/api/backuparchive/run", { admin_password: pw }); }); } catch { return; }
    toast("Archiving started…", "info");
    for (let i = 0; i < 300; i++) {
      await new Promise((res) => setTimeout(res, 1000));
      const st = await api("/api/backuparchive/status");
      if (!st.job.running) { if (st.job.error) toast(`Archiving failed: ${st.job.error}`, "error"); else if (st.job.name) toast(`Archived to “${st.job.name}”.`, "ok"); break; }
    }
    await loadArchive();
  }
  async function loadArchive() {
    const [status, dests] = await Promise.all([api("/api/backuparchive/status"), api("/api/backuparchive/destinations")]);
    const sel = h("select", { class: "input", "aria-label": "Where to store backup archives",
      onchange: async () => {
        const id = sel.value;
        try { await withAdmin("Changing where backup archives are stored.", async (pw) => { await api("/api/backuparchive/destination", { id, admin_password: pw }); toast("Destination set.", "ok"); }); }
        catch { /* shown */ }
        await loadArchive();
      } },
      h("option", { value: "", selected: !status.destination }, "Choose a destination…"),
      dests.destinations.map((d) => h("option", { value: d.id, selected: d.id === status.destination, disabled: !d.eligible, title: d.eligible ? "" : d.why_not || "" }, d.name + (d.eligible ? "" : ` (${d.why_not || "not usable"})`))));
    clear(archiveBody).append(
      status.uncovered.length ? h("div", { class: "chip warn", style: { display: "block", padding: "10px 12px", marginBottom: "10px" } },
        h("div", { class: "row", style: { gap: "8px" } }, icon("alert", 16), h("b", {}, "Not backed up anywhere else")),
        h("div", { class: "hint", style: { marginTop: "4px" } }, `Archive Backups never copies machine disks. ${status.uncovered.length === 1 ? "This machine has" : "These machines have"} no VM Backup & Disaster Recovery destination, so losing its own disk would lose it for good: `, status.uncovered.join(", "), ".")) : null,
      status.cleanup_due ? h("div", { class: "chip", style: { display: "block", padding: "10px 12px", marginBottom: "10px" } },
        h("div", { class: "row", style: { gap: "8px" } }, icon("info", 16), h("b", {}, "Time to review old backup archives")),
        h("div", { class: "row", style: { marginTop: "6px" } }, h("button", { class: "btn sm", onclick: manageArchives }, "Review now"),
          h("button", { class: "btn sm ghost", onclick: async () => { try { await api("/api/backuparchive/cleanup-ack", {}); await loadArchive(); } catch (e) { toast(e.message, "error"); } } }, "Remind me in 3 months"))) : null,
      h("div", { class: "field" }, h("label", {}, "Storage destination"), sel),
      h("p", { class: "hint", style: { marginTop: "6px" } }, status.destination ? `${status.due ? "Due now. " : ""}Last archived: ${status.last ? ago(status.last) : "never"}.` : "Choose a destination to turn this on."),
      h("div", { class: "row", style: { marginTop: "10px" } },
        h("button", { class: "btn sm primary", disabled: !status.destination || status.job.running, onclick: archiveNow }, icon("box", 15), status.job.running ? "Archiving…" : "Archive now"),
        h("button", { class: "btn sm ghost", onclick: manageArchives }, icon("list", 15), "Manage archives")));
  }
  const accountEl = h("div", { class: "stack", style: { gap: "20px" } },
    h("div", { class: "row" }, h("button", { class: "btn", onclick: async () => { try { await api("/api/lock", {}); location.reload(); } catch (e) { toast(e.message, "error"); } } }, icon("lock", 17), "Lock vault now")),
    h("div", { class: "grid g2" },
      h("div", { class: "card" }, h("h3", {}, "Your two passwords"), h("p", { class: "lead" }, "The volume password unlocks your data. The admin password approves anything that changes policy. They must be different."),
        h("div", { class: "row" }, h("button", { class: "btn admin", onclick: changeVolume }, icon("key", 16), "Change volume password"), h("button", { class: "btn admin", onclick: changeAdmin }, icon("key", 16), "Change admin password"))),
      h("div", { class: "card" }, h("div", { class: "row", style: { marginBottom: "6px" } }, h("h3", { style: { flex: 1 } }, "Backups"), h("button", { class: "btn sm primary", onclick: async (e) => { const b = e.currentTarget; b.disabled = true; try { const r = await api("/api/backup", {}); toast(`Backed up ${r.sectors.toLocaleString()} changed blocks.` + ((r.skipped || []).length ? ` Left out because they are private to their owners: ${r.skipped.join(", ")}.` : ""), (r.skipped || []).length ? "info" : "ok", (r.skipped || []).length ? 9000 : 4200); await loadBackups(); refreshExtra(); } catch (er) { toast(er.message, "error"); } b.disabled = false; } }, icon("drive", 16), "Back up now")),
        h("p", { class: "lead" }, "Only what changed since the last backup is copied, encrypted. Yado One also does this once a week by itself, and keeps the last two weeks: older backups are merged into the oldest one it keeps, so every backup in the list can still be restored."), backups)),
    h("div", { class: "card" }, h("h3", { style: { marginBottom: "6px" } }, "Archive Backups"),
      h("p", { class: "lead" }, "Moves finished backups to storage of your choice (including the cloud), named and encrypted, so they stop using space here. This runs once a month by itself. Machine disks are never part of it — Virtual Machine Backup & Disaster Recovery covers those separately."),
      archiveBody));
  const logEl = h("div", { class: "card" }, h("div", { class: "row", style: { marginBottom: "8px" } }, h("h3", { style: { flex: 1 } }, "Activity log"), h("button", { class: "btn admin sm", onclick: showLog }, icon("key", 15), "Show activity")),
      h("p", { class: "lead" }, "Every unlock, machine start, approval and refusal is recorded in a chain that shows if anyone altered it."), log);
  loadBackups();
  loadArchive();
  return { el: which === "log" ? logEl : accountEl };
}
