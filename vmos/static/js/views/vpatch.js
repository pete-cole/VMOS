// The things that change machines or accept a risk: the patch plan, the proof afterwards, restarting, checking every machine, setting a weakness aside. All of them need the admin password.
import { h, icon, toast, modal, askAdmin, clear, adminHook } from "../dom.js";
import { api, WINDOW_PW } from "../api.js";
import { check, note, seg } from "./netkit.js";
import { phonePanel } from "../phoneapprove.js";
import { plural, names, whoHas, fixLine, kbNote, kbRows, kbWhy, loadKbInfo, decideKb, link } from "./vkit.js";

/** The admin password field. While an admin window is open nothing is asked: the page fills the field in itself (api() sends that stand-in as an empty password, which the server accepts only while the window is open). */
const pwInput = () => {
  const i = h("input", { class: "input", type: "password", autocomplete: "off", "aria-label": "Admin password", placeholder: "Admin password" });
  if (adminHook.open()) i.value = WINDOW_PW;
  return i;
};
const pwBox = (inp) => inp.value === WINDOW_PW
  ? h("div", { class: "hint", style: { display: "flex", gap: "6px", alignItems: "center" } }, icon("key", 13), "Your admin window is open, so the password is not asked. This change is still written to the activity log.")
  : h("div", { class: "field" }, h("label", {}, "Admin password, to approve this"), inp, h("span", { class: "hint" }, "This is the second password you chose, not the one that unlocks your vault. Every change is written to the activity log."));
const windowGone = (pw, er) => (pw.value === WINDOW_PW && !adminHook.open() ? "The admin window has closed. Close this box and open it again to type the password." : er.message);

/** Shows what patching would do, then does it. vids: limit to these machines (null: every machine that has something to install). cves: limit to these weaknesses. */
export async function patchDialog(app, { vids = null, cves = null, title = "Patch" } = {}) {
  let plan, info;
  try { [plan, info] = await Promise.all([api("/api/vuln/plan", { vids, cves }), loadKbInfo()]); } catch (e) { toast(e.message, "error"); return; }
  const work = plan.machines.filter((r) => r.plan && !r.plan.empty && r.how);
  const rest = plan.machines.filter((r) => !work.includes(r));
  const blocked = rest.filter((r) => r.plan && !r.plan.empty && !r.how && r.how_note);
  if (!work.length) {
    modal({ title, body: [h("p", { class: "muted", style: { marginBottom: "12px" } }, "There is nothing Yado One can install automatically right now."),
      h("div", { class: "stack", style: { gap: "8px" } }, rest.map((r) => h("div", { class: "libitem" }, icon("info", 18, "faint"), h("div", { style: { flex: 1 } }, h("b", {}, r.name), h("div", { class: "hint" }, r.skip || "Nothing to patch.")))))], actions: [{ label: "Close", kind: "ghost" }] });
    return;
  }
  const st = app.d.settings;
  const rp = check("Make a restore point first", st.restore_point, "If anything goes wrong you can rewind the machine from Restore points.");
  const rs = check("Restart afterwards when an update needs it", st.restart_after, "Kernel and Windows updates only protect the machine once it has restarted. Each machine is read again after its restart.");
  const pw = pwInput();
  const row = (r) => {
    const p = r.plan, ups = [...p.debs, ...p.kbs.map((k) => `KB${k}`)], held = p.held_kbs || [];
    return h("div", { class: "prow" }, h("div", { class: "row", style: { flexWrap: "nowrap", gap: "10px" } }, icon("cube", 18, "faint"), h("b", { style: { flex: 1 } }, r.name),
      r.how === "disk" ? h("span", { class: `chip ${r.awake ? "lit" : ""}` }, r.awake ? "Awake: shut down, updated, started again" : r.state === "suspended" ? "Frozen: switched off to be updated" : "Switched off: updated from its disk")
        : r.how === "job" ? h("span", { class: `chip ${r.awake ? "lit" : ""}` }, r.awake ? "Awake: shut down, Windows updates itself, switched off" : r.state === "suspended" ? "Frozen: switched off, then Windows updates itself" : "Switched off: Windows updates itself when started")
        : null),
    r.how_note ? h("div", { class: "hint" }, r.how_note) : null,
    h("div", { class: "hint" }, `${plural(p.cves.length, "weakness", "weaknesses")} fixed by ${plural(ups.length, "update")}: `, h("span", { class: "mono" }, ups.slice(0, 8).join(", ") + (ups.length > 8 ? ` and ${ups.length - 8} more` : ""))),
    held.length ? h("div", { class: "hint" }, icon("alert", 13), ` Left out, because you rejected ${names(held.map((k) => `KB${k}`))}. It would have fixed ${plural(p.held_cves.length, "weakness", "weaknesses")}.`) : null,
    p.manual_n || p.nofix_n ? h("div", { class: "hint faint" }, [p.manual_n ? `${plural(p.manual_n, "fix")} must be installed by hand` : "", p.nofix_n ? `${plural(p.nofix_n, "weakness", "weaknesses")} ha${p.nofix_n === 1 ? "s" : "ve"} no fix yet` : ""].filter(Boolean).join(" · ")) : null);
  };
  const jobs = work.filter((r) => r.how === "job"), disk = work.filter((r) => r.how === "disk" && (r.awake || r.state === "suspended"));
  const dry = jobs.length ? check("Practice run first (installs nothing)", false, "Yado One starts the Windows machine, asks Windows Update what it would install, and switches it off again. Nothing is installed or changed, so you can see that this works on your machine before the real update. Only the Windows machines are included.") : null;
  /* the updates in this plan that the sites list as having a problem: one choice for each, kept (and honoured by the install) until it is changed under Sources & alerts */
  const flagged = [...new Set(work.flatMap((r) => [...r.plan.kbs, ...(r.plan.held_kbs || [])]))].filter((kb) => kbWhy(info, kb).length).sort().map((kb) => {
    const why = kbWhy(info, kb), mine = work.filter((r) => r.plan.kbs.includes(kb) || (r.plan.held_kbs || []).includes(kb)).map((r) => r.name);
    const pick = seg([["reject", "Reject"], ["install", "Install anyway"]], info.rejected.some((x) => x.kb === kb) || why.some((e) => e.state === "open") ? "reject" : "install");
    return { kb, why, mine, pick };
  });
  const flaggedBox = flagged.length ? h("div", { class: "stack", style: { gap: "10px", margin: "14px 0" } },
    note("warn", h("b", {}, `${plural(flagged.length, "update")} in this list ${flagged.length === 1 ? "is" : "are"} documented as having problems. `), "Choose for each one. A rejected update is left out of the install on every machine, and stays rejected until you approve it again under Sources & alerts. Windows still installs the other updates it offers. A practice run shows exactly what it would install. Yado One cannot read ", link("https://patchmanagement.org/", "patchmanagement.org"), ", so add what you find there under Sources & alerts."),
    ...flagged.map((f) => h("div", { class: "prow" }, h("div", { class: "hint" }, `For ${names(f.mine)}`), ...f.why.slice(0, 3).map((e) => kbNote(e)), f.why.length > 3 ? h("div", { class: "hint" }, `and ${f.why.length - 3} more listed problems: see Sources & alerts`) : null,
      h("div", { class: "row", style: { gap: "10px", marginTop: "8px" } }, h("b", {}, `KB${f.kb}:`), f.pick.el)))) : null;
  const phoneSlot = h("div", {});
  const body = [h("p", { class: "muted", style: { marginBottom: "12px" } }, `${plural(plan.packages, "update")} will be installed on ${plural(work.length, "machine")}. Yado One reads every machine again afterwards to prove the weaknesses are gone.`),
    h("div", { class: "stack", style: { gap: "8px", marginBottom: "14px" } }, work.map(row)),
    disk.length ? note("info", h("b", {}, `${plural(disk.length, "machine")} will be shut down first. `), "Nothing is installed inside your machines: the update runs on the machine's disk from outside, so the machine has to be off. A machine that is open is asked to shut down the way its power button does, updated, and started again; whatever is open in it is closed, so save your work first.") : null,
    jobs.length ? note("info", h("b", {}, `${plural(jobs.length, "Windows machine")} will update itself. `), "Windows installs its own updates, so Yado One puts a one-time job on the machine's disk while it is switched off, starts it, and Windows runs the job once: it installs what Windows Update offers, restarts if it has to, and switches the machine off. Nothing stays installed in the machine afterwards. It usually takes 30 to 90 minutes, nobody can use the machine meanwhile, and it cannot be cancelled once Windows has started. A machine that is open is shut down first and started again afterwards; whatever is open in it is closed, so save your work first.") : null,
    flaggedBox,
    blocked.length ? note("warn", h("b", {}, "Left out. "), blocked.map((r) => `${r.name}: ${r.how_note}`).join(" ")) : null,
    h("div", { class: "stack", style: { gap: "10px", margin: "14px 0" } }, rp.el, rs.el, dry ? dry.el : null), rest.length ? h("p", { class: "hint", style: { marginBottom: "12px" } }, `Left out: ${names(rest.map((r) => `${r.name} (${(r.how_note && !r.how ? "cannot be patched from here, see above" : (r.skip || "nothing to do")).replace(/\.$/, "").toLowerCase()})`))}.`) : null, pwBox(pw), phoneSlot];
  const m = modal({ title: `${title}: ${plural(work.length, "machine")}`, kind: "admin", wide: true, body, actions: [{ label: "Cancel", kind: "ghost" },
    { label: work.length === 1 ? `Patch ${work[0].name}` : `Patch ${work.length} machines`, kind: "admin", icon: "key", close: false, onclick: async (e) => {
      if (!pw.value) { toast("Enter your admin password to approve.", "error"); pw.focus(); return false; }
      const b = e.currentTarget; b.disabled = true;
      const practice = !!(dry && dry.i.checked);
      const kb_choices = flagged.map((f) => ({ kb: f.kb, reject: f.pick.value === "reject" }));
      try { await api("/api/vuln/patch", { admin_password: pw.value, vids: (practice ? jobs : work).map((r) => r.vid), cves, restart: rs.i.checked, restore_point: rp.i.checked, dry_run: practice, ...(kb_choices.length ? { kb_choices } : {}) }); pw.value = ""; m.close("ok"); app.watch(); toast(practice ? "The practice run has started. You can follow it here." : "Patching has started. You can follow it here.", "ok"); }
      catch (er) { b.disabled = false; toast(windowGone(pw, er), "error"); }
    } }] });
  if (adminHook.phoneOk() && !flagged.length) {                 // approve this patch with a fingerprint on a paired phone (not available when some updates still need a decision)
    const show = h("p", { class: "hint", role: "status", style: { marginTop: "8px" } });
    const box = h("div", { class: "phoneunlock" });
    const btn = h("button", { class: "btn block", type: "button" }, icon("phone", 18), "Approve this patch on my phone");
    const idle = () => { box.replaceChildren(btn); btn.disabled = false; };
    btn.addEventListener("click", () => {
      btn.disabled = true; show.textContent = "";
      const practice = !!(dry && dry.i.checked);
      box.replaceChildren(phonePanel({
        start: () => api("/api/approve/patch", { vids: (practice ? jobs : work).map((r) => r.vid), cves, restart: rs.i.checked, restore_point: rp.i.checked, dry_run: practice }),
        poll: (t) => api(`/api/approve/patch/${t}`),
        onEnd: (r) => { if (r.ok) { m.close("ok"); app.watch(); toast(practice ? "The practice run has started. You can follow it here." : "Patching has started. You can follow it here.", "ok"); } else { idle(); show.textContent = `${r.why} You can still type the admin password above.`; } },
      }));
    });
    idle();
    phoneSlot.append(h("div", { class: "orline" }, h("span", {}, "or")), box, show);
  }
  setTimeout(() => pw.focus(), 50);
}

const STATUS = { fixed: ["ok", "check", "Fixed and confirmed"], restart: ["warn", "refresh", "Installed. Restart needed"], partial: ["warn", "alert", "Updated, still below the fix"], still: ["bad", "alert", "Still vulnerable"] };
const statusChip = (s) => { const [k, ic, t] = STATUS[s] || ["", "info", s]; return h("span", { class: `chip ${k}` }, icon(ic, 13), t); };

/** The proof: what each patched machine looked like when it was read again. */
export function resultsDialog(app, rec) {
  const res = (rec && rec.result) || rec;
  const ms = (res && res.machines) || [];
  const how = (r) => r.how === "disk" ? ". It was updated from outside while switched off, then its disk was read again" + (r.restarted ? ", and it was started again." : ".")
    : r.how === "job" ? ". Windows installed its own updates inside the machine and switched it off; its disk was then read to prove the fix" + (r.restarted ? ", and it was started again." : ".")
      : r.restarted ? ". The machine was restarted and read again." : ".";
  const card = (r) => h("div", { class: "card", style: { padding: "16px" } }, h("div", { class: "row", style: { flexWrap: "nowrap" } }, icon(r.ok && !r.restart_needed ? "check" : r.ok ? "refresh" : "alert", 20, r.ok && !r.restart_needed ? "ok" : r.ok ? "" : "bad"),
    h("div", { style: { flex: 1, minWidth: 0 } }, h("b", {}, r.name), h("div", { class: "hint" }, r.error ? r.error : r.dry ? r.note : r.results && r.results.length ? `${plural(r.tally.fixed || 0, "weakness", "weaknesses")} confirmed fixed${r.tally.restart ? `, ${r.tally.restart} waiting for a restart` : ""}${how(r)}${r.note ? " " + r.note : ""}` : r.note || "Nothing was left to install.")),
    r.restart_needed ? h("button", { class: "btn sm admin", onclick: () => restartDialog(app, { vid: r.vid, name: r.name }) }, icon("key", 14), "Restart now") : null),
  r.results && r.results.length ? h("div", { class: "proof" }, r.results.map((x) => h("div", { class: "pr" }, h("span", { class: "mono cve" }, x.cve), h("span", { class: "pn" }, x.name, h("span", { class: "hint mono" }, ` ${x.before || "?"} → ${x.after || x.before || "?"}`)), statusChip(x.status), x.why ? h("div", { class: "hint why" }, x.why) : null))) : null,
  leftOutBox(r),
  r.dry && r.offered && r.offered.length ? kbBox(r.offered.map((x) => x.kb)) : null,
  !r.dry && r.installed && r.installed.length ? kbBox(r.installed.map((x) => x.v), true) : null,
  r.dry && r.offered && r.offered.length ? h("div", { class: "proof" }, r.offered.map((x) => h("div", { class: "pr" }, h("span", { class: "mono cve" }, x.kb ? `KB${x.kb}` : "Update"), h("span", { class: "pn" }, x.title, x.size ? h("span", { class: "hint mono" }, ` ${Math.round(x.size / 1048576)} MB`) : null), x.reboot ? h("span", { class: "chip warn" }, "Restarts the machine") : null))) : null,
  !r.dry && r.failed && r.failed.length ? h("div", { class: "proof" }, r.failed.map((x) => h("div", { class: "pr" }, h("span", { class: "mono cve" }, x.kb ? `KB${x.kb}` : "Update"), h("span", { class: "pn" }, x.title), h("span", { class: "chip bad" }, "Windows could not install it")))) : null,
  r.timing ? h("div", { class: "hint", style: { marginTop: "8px" } }, icon("info", 13), " " + r.timing) : null,
  r.restore_point ? h("div", { class: "hint", style: { marginTop: "8px" } }, icon("rewind", 13), " A restore point was made first. Roll back from Restore points if you need to.") : null,
  r.manual && r.manual.length ? h("div", { class: "hint", style: { marginTop: "8px" } }, `Left for you: ${plural(r.manual.length, "fix")} that need${r.manual.length === 1 ? "s" : ""} installing by hand.`) : null);
  const practice = !!(res && res.practice);
  const m = modal({ title: practice ? "Practice run finished" : "Patching finished", wide: true, body: [h("p", { class: "muted", style: { marginBottom: "12px" } }, practice ? "Nothing was installed or changed. This is what Windows said it would install." : "Every machine was read again after patching. Only what that second reading confirms is shown as fixed."), h("div", { class: "stack", style: { gap: "12px" } }, ms.map(card))], actions: [{ label: "Close", kind: "primary" }] });
  return m;
}

/** Under a machine's result: the updates in it that are listed as having a problem (filled in when the list arrives; nothing is shown if there are none). In a practice run each one can be
 * rejected on the spot, so the real update leaves it out; once it is installed it is too late for that. */
function kbBox(kbs, installed = false) {
  const box = h("div", { class: "stack", style: { gap: "8px", marginTop: "10px" } });
  loadKbInfo().then((info) => box.append(...kbRows(info.issues, kbs, { installed })));
  return box;
}

/** The updates that were left out because the administrator rejected them: why, what they would have fixed, and a way to approve one again. */
function leftOutBox(r) {
  const l = r.left_out || [];
  if (!l.length) return null;
  return h("div", { class: "stack", style: { gap: "8px", marginTop: "10px" } },
    h("div", { class: "hint" }, icon("alert", 13), ` Left out, as you asked: ${plural(l.length, "update")} you rejected ${r.dry ? "would not be installed" : l.length === 1 ? "was not installed" : "were not installed"}.`),
    ...l.slice(0, 8).map((x) => h("div", { class: "prow" },
      h("div", { class: "row", style: { flexWrap: "nowrap", gap: "10px" } }, h("span", { class: "chip warn" }, "Rejected by you"), h("b", { class: "mono" }, `KB${x.kb}`), h("span", { class: "hint", style: { flex: 1 } }, x.title || ""),
        h("button", { class: "btn sm admin", onclick: async (ev) => { const b = ev.currentTarget; b.disabled = true; if (await decideKb(x.kb, false)) b.replaceWith(h("span", { class: "hint" }, "Approved again. It is installed the next time you patch.")); else b.disabled = false; } }, icon("key", 13), "Approve again")),
      x.cves && x.cves.length ? h("div", { class: "hint" }, `It would have fixed ${names(x.cves.slice(0, 4))}${x.cves.length > 4 ? ` and ${x.cves.length - 4} more` : ""}. ${x.cves.length === 1 ? "That weakness is" : "Those weaknesses are"} still open.`) : null,
      ...(x.reasons || []).slice(0, 2).map((e) => kbNote(e)))));
}

export async function restartDialog(app, { vid, name }) {
  const pw = await askAdmin(`Restart “${name}”. It is shut down the way its power button does and started again if it was open. A machine that is off or frozen is simply left off (it starts fresh next time). Whatever is open in a machine that is restarted is closed.`);
  if (pw == null) return;
  try { await api("/api/vuln/restart", { admin_password: pw, vid }); app.watch(); toast(`Restarting ${name}…`, "ok"); } catch (e) { toast(e.message, "error"); }
}

/** Set a weakness aside on one machine (or everywhere) for a while, with a reason. */
export function ignoreDialog(app, g, m) {
  const days = h("select", { class: "input", "aria-label": "For how long" }, [["30", "30 days"], ["90", "90 days"], ["365", "A year"], ["0", "Until I change my mind"]].map(([v, t]) => h("option", { value: v }, t)));
  const reason = h("input", { class: "input", maxlength: 200, placeholder: "For example: not reachable from outside", "aria-label": "Why" });
  const where = h("select", { class: "input", "aria-label": "Where" }, m ? [h("option", { value: m.vid }, `Only on ${m.name}`), h("option", { value: "" }, "On every machine")] : [h("option", { value: "" }, "On every machine")]);
  const pw = pwInput();
  const dlg = modal({ title: `Set ${g.cve} aside`, kind: "admin", body: [h("p", { class: "muted", style: { marginBottom: "12px" } }, "Use this when you have decided the risk is acceptable, for example because the machine cannot be reached from outside. The weakness stays on record and comes back by itself when the time is up. It is not counted or patched meanwhile."),
    h("div", { class: "field" }, h("label", {}, "Where"), where), h("div", { class: "field" }, h("label", {}, "For how long"), days), h("div", { class: "field" }, h("label", {}, "Reason (kept in the record)"), reason), pwBox(pw)],
  actions: [{ label: "Cancel", kind: "ghost" }, { label: "Set aside", kind: "admin", icon: "key", close: false, onclick: async () => {
    if (!pw.value) { toast("Enter your admin password to approve.", "error"); return false; }
    try { await api("/api/vuln/ignore", { cve: g.cve, vid: where.value, days: +days.value, reason: reason.value, admin_password: pw.value }); pw.value = ""; dlg.close("ok"); toast("Set aside.", "ok"); app.reload(); } catch (e) { toast(windowGone(pw, e), "error"); }
  } }] });
}
export async function unignore(app, g, m) {
  const pw = await askAdmin(`Stop setting ${g.cve} aside${m ? ` on ${m.name}` : ""}.`);
  if (pw == null) return;
  try { await api("/api/vuln/unignore", { cve: g.cve, vid: m ? m.vid : "", admin_password: pw }); toast("It counts again.", "ok"); app.reload(); } catch (e) { toast(e.message, "error"); }
}
export { whoHas, fixLine, clear };
