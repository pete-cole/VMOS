import { h, icon, toast, modal, clear, fmtBytes, ago } from "../dom.js";
import { api } from "../api.js";
import { S } from "../store.js";
import { withAdmin, pwField } from "../actions.js";
import { go } from "../nav.js";

function describe(e) {
  const vm = (id) => (S.vms.find((v) => v.id === id) || {}).name || "a machine";
  const A = { "file.commit": "saving an edit", "vm.delete": "deleting a machine", transfer: "sending a file between machines", "gateway.window": "opening a network window", "snapshot.protect": "locking a restore point", "snapshot.unprotect": "unlocking a restore point", "snapshot.override": "discarding a locked restore point", "audit.read": "reading this log",
    "backuparchive.destination": "setting the Archive System Backups destination", "backuparchive.run": "archiving backups now", "backuparchive.cancel": "cancelling an archive run", "backuparchive.delete": "deleting a backup archive", "backuparchive.restore.browse": "looking for backups to restore", "backuparchive.restore.stage": "downloading a backup archive" };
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
    case "backuparchive.cancelled": return ["alert", "Archiving backups was cancelled; the partial archive at the destination was removed", ""];
    case "backuparchive.deleted": return ["trash", `Backup archive “${e.name}” deleted`, ""]; case "backuparchive.restore.staged": return ["download", `A backup archive was downloaded and opened (${e.sets} set${e.sets === 1 ? "" : "s"} inside)`, ""]; case "backuparchive.restored": return ["rewind", "This server was restored from a backup, and is restarting", "admin"];
    case "maint.apply": return ["file", `Written into ${vm(e.vm)} while it was switched off: ${e.status} (${e.detail || ""})`, e.status === "applied" ? "" : "warn"];
    case "credentials.volume_changed": return ["key", "Volume password changed", "admin"]; case "credentials.admin_changed": return ["key", "Admin password changed", "admin"];
    default: return ["info", e.event, ""];
  }
}
/** The passwords and backups tab (which = "account") and the activity log tab (which = "log"). */
export function mount(which = "account") {
  const log = h("div");
  async function showLog() {
    try { await withAdmin("Reading the activity log needs your admin password.", async (pw) => {
      const r = await api("/api/audit", { admin_password: pw });
      clear(log).append(h("div", { class: `chip ${r.chain_ok ? "ok" : "bad"}`, style: { marginBottom: "10px" } }, icon(r.chain_ok ? "shield" : "alert", 15), r.chain_ok ? "Log is intact: no entry has been altered" : `Tampering detected at entry ${r.bad_line}`),
        h("div", { class: "tl" }, r.events.slice().reverse().map((e) => { const [ic, t, k] = describe(e); return h("div", { class: "ev" }, h("span", { class: "t" }, ago(e.ts)), h("span", { style: { color: k === "bad" ? "var(--bad)" : k === "admin" ? "var(--admin)" : k === "warn" ? "var(--warn)" : "var(--faint)" } }, icon(ic, 18)), h("span", {}, t)); })));
    }); } catch { /* shown */ }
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
    h("div", { class: "card" }, h("h3", {}, "Your two passwords"), h("p", { class: "lead" }, "The volume password unlocks your data. The admin password approves anything that changes policy. They must be different."),
      h("div", { class: "row" }, h("button", { class: "btn admin", onclick: changeVolume }, icon("key", 16), "Change volume password"), h("button", { class: "btn admin", onclick: changeAdmin }, icon("key", 16), "Change admin password"))),
    h("p", { class: "hint" }, "Backing up and restoring this server's own configuration -- and archiving old backups to storage -- moved to the Backup and Disaster Recovery page."));
  const logEl = h("div", { class: "card" }, h("div", { class: "row", style: { marginBottom: "8px" } }, h("h3", { style: { flex: 1 } }, "Activity log"), h("button", { class: "btn admin sm", onclick: showLog }, icon("key", 15), "Show activity")),
      h("p", { class: "lead" }, "Every unlock, machine start, approval and refusal is recorded in a chain that shows if anyone altered it."), log);
  return { el: which === "log" ? logEl : accountEl };
}
