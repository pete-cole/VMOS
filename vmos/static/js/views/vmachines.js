// The Machines tab: how well each machine has been looked at, what is wrong with it, and the buttons to read, patch and restart it.
import { h, icon, toast, modal, clear, copyText, ago } from "../dom.js";
import { api } from "../api.js";
import { sevChip, coverChip, plural, when, safeUrl, kbNote, kbIssuesFor, loadKbIssues } from "./vkit.js";
import { patchDialog, restartDialog } from "./vpatch.js";
import { input } from "./netkit.js";
import { openTab } from "./network.js";

async function scanNow(app, m) {
  try {                                                                                                                        // read from its disk: no password and nothing is started
    const r = await api("/api/vuln/scan", { vid: m.vid });
    if (r.joined) toast(`“${m.name}” will be read together with the others.`);
    else if (r.queued) toast(`“${m.name}” will be read as soon as the current reading has finished.`);
    app.watch();
  } catch (e) { toast(e.message, "error"); }
}

async function software(m) {
  let d, listed;
  try { [d, listed] = await Promise.all([api(`/api/vuln/machine/${m.vid}`), loadKbIssues()]); } catch (e) { toast(e.message, "error"); return; }
  const waiting = kbIssuesFor(listed, (d.pending || []).map((u) => u.kb)), have = kbIssuesFor(listed, d.hotfixes);
  const q = input({ type: "search", placeholder: "Search installed software", "aria-label": "Search installed software" }), tb = h("tbody"), cnt = h("p", { class: "hint" });
  const items = d.items.filter((i) => !i.i);
  const paint = () => {
    const f = q.value.trim().toLowerCase(), rows = items.filter((i) => !f || i.n.toLowerCase().includes(f)).slice(0, 400);
    clear(tb).append(rows.map((i) => h("tr", {}, h("td", {}, i.n), h("td", { class: "mono" }, i.v))));
    cnt.textContent = `${rows.length === items.length ? items.length : `${rows.length} of ${items.length}`} programs and packages${d.dropped ? ` (${d.dropped} entries could not be read)` : ""}.`;
  };
  q.oninput = paint; paint();
  const os = d.os;
  modal({ title: `Installed on ${d.name}`, wide: true, body: [h("p", { class: "muted", style: { marginBottom: "6px" } }, `${os.name || os.family}${os.kernel ? ` · kernel ${os.kernel}` : ""} · read ${ago(d.scanned)}`),
    d.pending && d.pending.length ? h("div", { class: "note warn", style: { margin: "8px 0" } }, icon("alert", 18), h("div", {}, h("b", {}, `${plural(d.pending.length, "update")} waiting in Windows Update: `), d.pending.slice(0, 6).map((u) => `KB${u.kb}`).join(", "))) : null,
    waiting.length || have.length ? h("div", { class: "stack", style: { gap: "8px", margin: "8px 0" } }, waiting.slice(0, 4).map((e) => kbNote(e)), have.slice(0, 4).map((e) => kbNote(e, { installed: true }))) : null,
    h("div", { class: "field", style: { marginTop: "10px" } }, q), cnt, h("div", { style: { maxHeight: "46vh", overflow: "auto", border: "1px solid var(--line)", borderRadius: "12px" } }, h("table", { class: "tbl" }, h("thead", {}, h("tr", {}, h("th", {}, "Name"), h("th", {}, "Version"))), tb))],
    actions: [{ label: "Close", kind: "primary" }] });
}

async function hostCommands() {
  let c;
  try { c = await api("/api/vuln/host"); } catch (e) { toast(e.message, "error"); return; }
  const text = c.commands.join("\n");
  modal({ title: "Updating this server", wide: true, body: [h("p", { class: "muted", style: { marginBottom: "10px" } }, "Yado One does not patch the computer it runs on, because changing the system underneath a running control program is a job to do deliberately. Run these in a terminal on the server."),
    c.commands.length ? h("div", { class: "codebox" }, h("pre", { class: "mono", style: { margin: 0, whiteSpace: "pre-wrap" } }, text)) : h("p", { class: "hint" }, "There is nothing to install right now."),
    c.packages ? h("p", { class: "hint", style: { marginTop: "10px" } }, "This brings every package up to date, not only the ones named in a weakness: a kernel, for one, is replaced by a newer package rather than upgraded, so naming it would never work.") : null,
    c.restart ? h("div", { class: "note warn", style: { marginTop: "10px" } }, icon("refresh", 18), h("div", {}, h("b", {}, "A restart is needed. "), "A newer kernel is already installed, or an update asked for a restart. Until the server has restarted, it still runs the old one and the weaknesses stay on the list.")) : null,
    c.other ? h("p", { class: "hint", style: { marginTop: "10px" } }, `${plural(c.other, "other weakness", "other weaknesses")} ha${c.other === 1 ? "s" : "ve"} no fix published yet (or only for Ubuntu Pro). They will be listed as fixable, and you will be told, as soon as one is published.`) : null,
    c.tidy ? h("div", { style: { marginTop: "14px" } }, h("div", { class: "lbl" }, "Optional clean-up"),
      h("p", { class: "hint", style: { margin: "4px 0 8px" } }, `${plural(c.unused, "package", "packages")} of an older kernel ${c.unused === 1 ? "is" : "are"} still installed but not in use. They are never counted as weaknesses and no update can change them. To take them off the server (apt shows what it will remove and asks first):`),
      h("div", { class: "codebox" }, h("pre", { class: "mono", style: { margin: 0, whiteSpace: "pre-wrap" } }, c.tidy)),
      h("div", { style: { marginTop: "8px" } }, h("button", { class: "btn sm", id: "vh-copy-tidy", onclick: () => copyText(c.tidy) }, icon("copy", 15), "Copy the clean-up"))) : null,
    h("p", { class: "hint", style: { marginTop: "10px" } }, "Afterwards choose “Check now” on this card. Yado One reads the server again and tells you what is left.")],
  actions: [{ label: "Close", kind: "ghost" }, c.commands.length ? { label: "Copy the commands", kind: "primary", close: false, onclick: () => copyText(text) } : null].filter(Boolean) });
}

async function hostUpdate(app, m) {
  const pw = input({ type: "password", placeholder: "Admin password", autocomplete: "current-password" });
  const out = h("div");
  let busy = false;
  modal({ title: "Apply security updates to this server", wide: true, body: [
    h("p", { class: "muted", style: { marginBottom: "10px" } }, "This applies only the standard security updates to the computer Yado One runs on \u2014 the packages that have a published apt fix. It does not move the kernel and does not do a full upgrade, so the chance of disrupting the running system is kept low."),
    h("div", { class: "note warn", style: { margin: "10px 0" } }, icon("alert", 18), h("div", {}, h("b", {}, "It runs on the live server. "), "A service that depends on an updated library may restart. A new kernel, if any, still needs a reboot you do deliberately.")),
    h("p", { class: "hint", style: { marginBottom: "10px" } }, "Progress shows like a normal update, on the Developers page. When it finishes, choose \u201cCheck now\u201d here to see what cleared."),
    h("div", { class: "field" }, h("div", { class: "lbl" }, "Admin password"), pw), out],
    actions: [{ label: "Cancel", kind: "ghost" }, { label: "Apply security updates", kind: "primary", close: false, onclick: async () => {
      if (busy) return;
      busy = true;
      try {
        const r = await api("/api/vuln/host/security-update", { admin_password: pw.value });
        clear(out).append(h("div", { class: "note ok", style: { marginTop: "10px" } }, icon("check", 18), h("div", {}, h("b", {}, "Started. "), `Applying security updates for ${r.packages} package${r.packages === 1 ? "" : "s"}. Watch the Developers page; then choose \u201cCheck now\u201d here.`)));
      } catch (e) { busy = false; clear(out).append(h("div", { class: "note bad", style: { marginTop: "10px" } }, icon("alert", 18), e.message)); }
    } }] });
}

export function mount(app) {
  const d = app.d;
  const fixable = (vid) => d.cves.some((g) => g.machines.some((m) => m.vid === vid && m.auto && m.state === "open"));
  const sevs = (m) => ["critical", "high", "medium", "low"].filter((s) => m.sev[s]).map((s) => h("span", { class: "sevn" }, sevChip(s), h("b", {}, String(m.sev[s]))));
  // What a normal update actually clears vs what has no standard fix (Ubuntu Pro / ESM, or not yet published). Answers "I patched and the number did not move".
  const fixSplit = (m) => {
    const std = m.fixable_now || 0, none = Math.max(0, (m.open || 0) - std);
    const proNote = m.family === "linux" ? " (Ubuntu Pro / ESM, or no fix published yet)" : " (no fix published yet)";
    if (!std) return `None of these have a fix in the standard repositories yet${proNote} \u2014 a normal update will not change the count.`;
    const where = m.host ? "the standard updates (your apt commands)" : "a standard update";
    return `${std} ${std === 1 ? "has" : "have"} a fix in ${where} and clear${std === 1 ? "s" : ""} on the next update; the other ${none} ${none === 1 ? "has" : "have"} no standard fix yet${proNote}.`;
  };
  const card = (m) => {
    const ready = !m.private && (m.scanned > 0);
    return h("div", { class: `card mcard ${m.exploited ? "hot" : ""}`, "data-vid": m.vid },
      h("div", { class: "row", style: { flexWrap: "nowrap", alignItems: "flex-start" } }, icon(m.host ? "cpu" : "cube", 22, "faint"), h("div", { style: { flex: 1, minWidth: 0 } }, h("h3", {}, m.name),
        h("div", { class: "hint" }, m.host ? "The computer Yado One runs on" : m.outside ? `Computer outside Yado One${m.os ? ` · ${m.os}` : ""}` : m.os || (m.private ? "" : "Not read yet"), m.label ? ` · ${m.label}` : "", m.template ? " · template" : "")), m.outside ? h("span", { class: "chip" }, icon("shield", 13), "Outside Yado One") : m.state === "active" && !m.host ? h("span", { class: "chip lit" }, "Awake") : null),
      h("div", { class: "chips", style: { margin: "12px 0" } }, coverChip(m), m.reboot ? h("span", { class: "chip warn" }, icon("refresh", 13), "Restart needed") : null, m.pending ? h("span", { class: "chip warn" }, `${plural(m.pending, "update")} waiting in Windows`) : null),
      ready ? h("div", { class: "row", style: { gap: "10px", marginBottom: m.open ? "6px" : "10px" } }, m.open ? [...sevs(m), m.exploited ? h("span", { class: "chip bad" }, icon("alert", 13), `${m.exploited} being exploited${m.exploited_fixable ? ` \u00b7 ${m.exploited_fixable} with a standard fix` : ""}`) : null] : h("span", { class: "chip ok" }, icon("check", 13), "No known weaknesses"), h("span", { class: "hint" }, `${m.items} programs checked`)) : null,
      ready && m.open ? h("p", { class: "hint", style: { margin: "0 0 10px" } }, fixSplit(m)) : null,
      m.why && m.cover !== "ok" ? h("p", { class: "hint", style: { marginBottom: "10px" } }, m.why) : null,
      h("div", { class: "row", style: { gap: "8px" } },
        !m.private && !m.outside ? h("button", { class: "btn sm", onclick: () => scanNow(app, m) }, icon("search", 14), m.scanned ? "Check now" : "Read it now") : null,
        !m.host && !m.private && !m.outside && fixable(m.vid) ? h("button", { class: "btn sm primary", onclick: () => patchDialog(app, { vids: [m.vid], title: `Patch ${m.name}` }) }, icon("bolt", 14), "Patch this machine") : null,
        m.host && m.open ? h("button", { class: "btn sm primary", onclick: hostCommands }, icon("terminal", 14), "Show update commands") : null,
        !m.host && !m.private && !m.outside && m.reboot ? h("button", { class: "btn sm admin", onclick: () => restartDialog(app, m) }, icon("key", 14), "Restart") : null,
        m.outside ? h("button", { class: "btn sm primary", onclick: () => { openTab("seclusion"); location.hash = "#/share"; } }, icon("shield", 14), "Seclusion and Begin Remediation") : null,
        ready ? h("button", { class: "btn sm ghost", onclick: () => software(m) }, icon("list", 14), "Software") : null));
  };
  // The host card is framed around what is ACTIONABLE, not the raw CVE count: on a standard Ubuntu the scanner always counts
  // thousands of CVEs with no standard fix (universe, low-priority, or ESM-only), which is normal and not a sign of trouble.
  const hostCard = (m) => {
    const ready = m.scanned > 0;
    const std = m.fixable_std || 0, kernelFix = m.fixable_kernel || 0;         // std: non-kernel apt fixes (the one-click button); kernelFix: fixable only by a kernel update (needs a reboot)
    const none = Math.max(0, (m.open || 0) - (m.fixable_now || 0));
    const explFix = m.exploited_fixable || 0, explNoFix = Math.max(0, (m.exploited || 0) - explFix);
    // The box is GREEN when there is nothing to apply with a standard update (std + kernel + reboot all clear) -- the same "clean"
    // signal the other machines get. Anything exploited with no standard fix is still flagged by its own amber chip and the note
    // below, but it does not turn the whole card red: a normal update cannot act on it, so Ubuntu Pro is the path (explained in the card).
    const nothingToApply = std === 0 && kernelFix === 0 && !m.reboot;
    const boxClass = !ready ? "" : nothingToApply ? "ok" : "lit";
    const sevText = ["critical", "high", "medium", "low"].filter((s) => m.sev[s]).map((s) => `${m.sev[s]} ${s}`).join(", ");
    const leadChip = std ? h("span", { class: "chip lit" }, icon("bolt", 13), `${std} security ${std === 1 ? "update" : "updates"} to apply`)
      : kernelFix ? h("span", { class: "chip warn" }, icon("refresh", 13), "Kernel update available")
        : h("span", { class: "chip ok" }, icon("check", 13), "No updates to apply");
    return h("div", { class: `card mcard ${boxClass}`, "data-vid": m.vid },
      h("div", { class: "row", style: { flexWrap: "nowrap", alignItems: "flex-start" } }, icon("cpu", 22, "faint"),
        h("div", { style: { flex: 1, minWidth: 0 } }, h("h3", {}, m.name), h("div", { class: "hint" }, "The computer Yado One runs on"))),
      h("div", { class: "chips", style: { margin: "12px 0" } }, coverChip(m), m.reboot ? h("span", { class: "chip warn" }, icon("refresh", 13), "Restart needed") : null),
      !ready ? (m.why ? h("p", { class: "hint" }, m.why) : null) : h("div", {},
        h("div", { class: "row", style: { gap: "10px", marginBottom: "6px" } }, leadChip,
          explFix ? h("span", { class: "chip bad" }, icon("alert", 13), `${explFix} exploited \u00b7 fixable now`) : null,
          explNoFix ? h("span", { class: "chip warn" }, icon("alert", 13), `${explNoFix} exploited \u00b7 no standard fix`) : null,
          h("span", { class: "hint" }, `${m.items} programs checked`)),
        h("p", { class: "hint", style: { margin: "0 0 10px" } },
          `Yado One counts every CVE ever filed against the versions installed here. ${m.open} are open; ${none} of those have no standard fix on Ubuntu `,
          h("b", {}, "\u2014 which is normal even on a fully-updated system"),
          " (community \u201cuniverse\u201d packages, CVEs Ubuntu rates low for this release, or fixes only in Ubuntu Pro / ESM). It is not a sign anything is wrong. ",
          std ? `What you can apply with one click is the ${std} with a non-kernel security update \u2014 use the button below.`
            : kernelFix ? "The fixes available here are all in the kernel \u2014 see below." : "There is nothing to apply with a standard update right now.",
          sevText ? ` Known CVEs in all: ${sevText}.` : ""),
        kernelFix ? h("p", { class: "hint", style: { margin: "0 0 10px" } }, h("b", {}, `A kernel update clears ${kernelFix} ${kernelFix === 1 ? "weakness" : "weaknesses"}. `), "It replaces the kernel rather than upgrading a package, so the one-click button leaves it alone: apply it from \u201cShow commands\u201d and restart when you can. Until then the server keeps running the old kernel and these stay on the list.") : null,
        explNoFix ? h("p", { class: "hint", style: { margin: "0 0 10px" } }, h("b", {}, "On the exploited ones without a standard fix: "), "these need Ubuntu Pro (free for up to 5 machines) for an ESM fix, or no fix is published yet \u2014 a normal update cannot clear them.") : null),
      h("div", { class: "row", style: { gap: "8px" } },
        h("button", { class: "btn sm", onclick: () => scanNow(app, m) }, icon("search", 14), m.scanned ? "Check now" : "Read it now"),
        ready && std ? h("button", { class: "btn sm primary admin", onclick: () => hostUpdate(app, m) }, icon("bolt", 14), "Apply security updates") : null,
        ready && m.open ? h("button", { class: "btn sm ghost", onclick: hostCommands }, icon("terminal", 14), "Show commands") : null,
        ready ? h("button", { class: "btn sm ghost", onclick: () => software(m) }, icon("list", 14), "Software") : null));
  };
  const real = d.machines.filter((m) => !m.host), host = d.machines.find((m) => m.host);
  return { el: h("div", { class: "stack" },
    h("p", { class: "hint" }, "Yado One keeps a list of what is installed on each machine, read straight from its disk (nothing is installed inside the machine). The list is compared with new public vulnerabilities every day, even for machines that are switched off. Refresh the list from time to time by checking the machine."),
    real.length ? h("div", { class: "grid mgrid" }, real.map(card)) : h("div", { class: "card empty" }, icon("cube", 30, "faint"), h("b", {}, "No machines yet"), h("p", { class: "hint" }, "Create a machine first. Yado One reads what it contains straight from its disk.")),
    host ? h("div", { class: "grid mgrid" }, hostCard(host)) : null) };
}
export { when, safeUrl };
