import { h, icon, toast, modal, clear, fmtBytes, ago, copyText } from "../dom.js";
import { api } from "../api.js";
import { S, refreshExtra } from "../store.js";
import { withAdmin, pwField } from "../actions.js";
import { go } from "../nav.js";

function describe(e) {
  const vm = (id) => (S.vms.find((v) => v.id === id) || {}).name || "a machine";
  const A = { "file.commit": "saving an edit", "vm.delete": "deleting a machine", transfer: "sending a file between machines", "gateway.window": "opening a network window", "snapshot.protect": "locking a restore point", "snapshot.unprotect": "unlocking a restore point", "snapshot.override": "discarding a locked restore point", "audit.read": "reading this log" };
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
    case "maint.apply": return ["file", `Written into ${vm(e.vm)} while it was switched off: ${e.status} (${e.detail || ""})`, e.status === "applied" ? "" : "warn"];
    case "credentials.volume_changed": return ["key", "Volume password changed", "admin"]; case "credentials.admin_changed": return ["key", "Admin password changed", "admin"];
    default: return ["info", e.event, ""];
  }
}
/** The passwords and backups tab (which = "account") and the activity log tab (which = "log"). */
export function mount(which = "account") {
  const log = h("div"), backups = h("div");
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
      r.length ? h("button", { class: "btn sm ghost", style: { marginTop: "10px" }, onclick: () => howRestore(r) }, icon("help", 15), "How do I restore from a backup?") : null);
  }
  function howRestore(r) {
    const asc = r.slice().reverse();                                           // oldest first; the last set used must be a finished one (it carries the index and the restore points)
    let last = -1; asc.forEach((b, i) => { if (b.complete !== false) last = i; });
    if (last < 0) { toast("There is no finished backup yet.", "error"); return; }
    const sets = asc.slice(0, last + 1).map((b) => `/var/lib/vmos/backups/${b.name}`).join(" ");
    const cmd = `sudo systemctl stop vmos\nsudo -u vmos /opt/vmos/venv/bin/python -m vmos restore-backup ${sets} --into /var/lib/vmos/vault-restored\nsudo mv /var/lib/vmos/vault /var/lib/vmos/vault-old && sudo mv /var/lib/vmos/vault-restored /var/lib/vmos/vault\nsudo systemctl start vmos`;
    modal({ title: "Restore from a backup", wide: true, body: [h("p", { class: "muted", style: { marginBottom: "10px" } }, "Restoring replaces the whole vault, so it is done from a terminal on the server rather than the browser. The commands below use your real backup names, oldest first. The old vault is kept as vault-old until you delete it."), h("div", { class: "codebox" }, cmd, h("button", { class: "btn sm ghost", onclick: () => copyText(cmd) }, icon("copy", 15))), h("p", { class: "hint", style: { marginTop: "10px" } }, "You will be asked for your volume password. Backups are a chain: keep every set from the first one.")], actions: [{ label: "Close", kind: "primary" }] });
  }
  function changeVolume() {
    const np = pwField("nvp", "New volume password"), adm = h("input", { class: "input", type: "password", autocomplete: "off", id: "avp", "aria-label": "Admin password" });
    const m = modal({ title: "Change volume password", kind: "admin", body: [np.el, h("div", { class: "field" }, h("label", { for: "avp" }, "Admin password (to approve)"), adm)], actions: [{ label: "Cancel", kind: "ghost" }, { label: "Change password", kind: "admin", close: false, onclick: async () => { try { await api("/api/credentials/volume", { new_password: np.inp.value, admin_password: adm.value }); toast("Volume password changed. Use the new one next time you unlock.", "ok"); m.close(); } catch (e) { toast(e.message, "error"); } } }] });
  }
  function changeAdmin() {
    const cur = h("input", { class: "input", type: "password", autocomplete: "off", id: "cap", "aria-label": "Current admin password" }), np = pwField("nap", "New admin password");
    const m = modal({ title: "Change admin password", kind: "admin", body: [h("div", { class: "field" }, h("label", { for: "cap" }, "Current admin password"), cur), np.el], actions: [{ label: "Cancel", kind: "ghost" }, { label: "Change password", kind: "admin", close: false, onclick: async () => { try { await api("/api/credentials/admin", { new_password: np.inp.value, admin_password: cur.value }); toast("Admin password changed.", "ok"); m.close(); } catch (e) { toast(e.message, "error"); } } }] });
  }
  const accountEl = h("div", { class: "stack", style: { gap: "20px" } },
    h("div", { class: "row" }, h("button", { class: "btn", onclick: async () => { try { await api("/api/lock", {}); location.reload(); } catch (e) { toast(e.message, "error"); } } }, icon("lock", 17), "Lock vault now")),
    h("div", { class: "grid g2" },
      h("div", { class: "card" }, h("h3", {}, "Your two passwords"), h("p", { class: "lead" }, "The volume password unlocks your data. The admin password approves anything that changes policy. They must be different."),
        h("div", { class: "row" }, h("button", { class: "btn admin", onclick: changeVolume }, icon("key", 16), "Change volume password"), h("button", { class: "btn admin", onclick: changeAdmin }, icon("key", 16), "Change admin password"))),
      h("div", { class: "card" }, h("div", { class: "row", style: { marginBottom: "6px" } }, h("h3", { style: { flex: 1 } }, "Backups"), h("button", { class: "btn sm primary", onclick: async (e) => { const b = e.currentTarget; b.disabled = true; try { const r = await api("/api/backup", {}); toast(`Backed up ${r.sectors.toLocaleString()} changed blocks.` + ((r.skipped || []).length ? ` Left out because they are private to their owners: ${r.skipped.join(", ")}.` : ""), (r.skipped || []).length ? "info" : "ok", (r.skipped || []).length ? 9000 : 4200); await loadBackups(); refreshExtra(); } catch (er) { toast(er.message, "error"); } b.disabled = false; } }, icon("drive", 16), "Back up now")),
        h("p", { class: "lead" }, "Only what changed since the last backup is copied, encrypted. Yado One also does this once a week by itself, and keeps the last two weeks: older backups are merged into the oldest one it keeps, so every backup in the list can still be restored."), backups)));
  const logEl = h("div", { class: "card" }, h("div", { class: "row", style: { marginBottom: "8px" } }, h("h3", { style: { flex: 1 } }, "Activity log"), h("button", { class: "btn admin sm", onclick: showLog }, icon("key", 15), "Show activity")),
      h("p", { class: "lead" }, "Every unlock, machine start, approval and refusal is recorded in a chain that shows if anyone altered it."), log);
  loadBackups();
  return { el: which === "log" ? logEl : accountEl };
}
