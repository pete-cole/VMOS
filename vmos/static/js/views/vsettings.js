// The Sources and alerts tab: where the information comes from and how fresh it is, when the daily check runs, and how the administrator is told.
import { h, icon, toast, askAdmin, clear, ago } from "../dom.js";
import { api } from "../api.js";
import { input, sel, field, note } from "./netkit.js";
import { link, when, kbNote, kbRow } from "./vkit.js";

function sw(on, label) {
  const b = h("button", { class: "sw", type: "button", role: "switch", "aria-checked": String(!!on), "aria-label": label, onclick: () => b.setAttribute("aria-checked", String(b.getAttribute("aria-checked") !== "true")) });
  return { el: b, get on() { return b.getAttribute("aria-checked") === "true"; } };
}
const line = (title, hint, control) => h("div", { class: "setrow" }, h("div", { style: { flex: 1, minWidth: 0 } }, h("b", {}, title), hint ? h("div", { class: "hint" }, hint) : null), control);
const hours = Array.from({ length: 24 }, (_, i) => [String(i), `${String(i).padStart(2, "0")}:00`]);

export function mount(app) {
  const d = app.d, s = d.settings, e = s.email || {}, hk = s.hook || {};
  const daily = sw(s.daily, "Check every day"), hour = sel(hours, String(s.hour), { "aria-label": "Time of the daily check" });
  const restore = sw(s.restore_point, "Restore point before patching"), restart = sw(s.restart_after, "Restart after patching when needed");
  const launcher = sel([["auto", "Automatic (try one, then the other)"], ["gpo", "Start-up script (no registry change)"], ["service", "One-time service entry"]], s.winjob_launcher || "auto", { "aria-label": "How Windows is told to run its update job" });
  const min = sel([["low", "Everything, even low"], ["medium", "Medium and above"], ["high", "High and critical only"], ["critical", "Critical only"]], s.min_notify, { "aria-label": "Smallest severity to be told about" });
  const mailOn = sw(e.on, "Send e-mail"), host = input({ placeholder: "smtp.example.com", "aria-label": "Mail server" }, e.host), port = input({ type: "number", min: 1, max: 65535, "aria-label": "Port" }, e.port || 587);
  const secu = sel([["starttls", "STARTTLS (port 587)"], ["ssl", "SSL (port 465)"], ["none", "None (only on a trusted network)"]], e.security || "starttls", { "aria-label": "Connection security" });
  const user = input({ autocomplete: "off", "aria-label": "Mail user name" }, e.user), pass = input({ type: "password", autocomplete: "new-password", placeholder: e.password_set ? "Saved. Leave empty to keep it." : "", "aria-label": "Mail password" }, "");
  const from = input({ placeholder: "vmos@example.com", "aria-label": "From address" }, e.from), to = input({ placeholder: "you@example.com, colleague@example.com", "aria-label": "Send to" }, (e.to || []).join(", "));
  const hookOn = sw(hk.on, "Call a web hook"), hookUrl = input({ placeholder: "https://hooks.example.com/…", "aria-label": "Web hook address" }, hk.url);
  const nvd = input({ type: "password", autocomplete: "off", placeholder: s.nvd_key_set ? "A key is saved. Paste a new one to replace it." : "Optional", "aria-label": "NVD API key" }, "");
  let aliases = (s.aliases || []).map((a) => ({ ...a }));
  const alist = h("div", { class: "stack", style: { gap: "8px" } });
  const paintAliases = () => clear(alist).append(aliases.length ? aliases.map((a, i) => h("div", { class: "alias" },
    input({ placeholder: "Part of the name on the machine", value: a.match, "aria-label": "Name on the machine", oninput: (ev) => (a.match = ev.target.value) }, a.match), input({ placeholder: "Vendor", "aria-label": "Vendor", oninput: (ev) => (a.vendor = ev.target.value) }, a.vendor),
    input({ placeholder: "Product", "aria-label": "Product", oninput: (ev) => (a.product = ev.target.value) }, a.product), h("button", { class: "icon-btn sm", "aria-label": "Remove", onclick: () => { aliases.splice(i, 1); paintAliases(); } }, icon("x", 15)))) : [h("p", { class: "hint" }, "No names added.")]);
  paintAliases();

  const collect = () => {
    const mail = { on: mailOn.on, host: host.value.trim(), port: +port.value || 587, security: secu.value, user: user.value, from: from.value.trim(), to: to.value.split(/[\s,;]+/).filter(Boolean) };
    if (pass.value) mail.password = pass.value;
    const out = { daily: daily.on, hour: +hour.value, restore_point: restore.on, restart_after: restart.on, winjob_launcher: launcher.value, min_notify: min.value, email: mail, hook: { on: hookOn.on, url: hookUrl.value.trim() }, aliases: aliases.filter((a) => a.match || a.vendor || a.product) };
    if (nvd.value.trim()) out.nvd_key = nvd.value.trim();
    return out;
  };
  async function save(then) {
    const pw = await askAdmin("Change the settings of the vulnerability check."); if (pw == null) return;
    try { await api("/api/vuln/settings", { admin_password: pw, settings: collect() }); pass.value = nvd.value = ""; toast("Saved.", "ok"); if (then) await then(pw); await app.reload(); } catch (er) { toast(er.message, "error"); }
  }
  const test = (channel) => save(async (pw) => { const r = await api("/api/vuln/notify-test", { admin_password: pw, channel }); toast(r.message, r.ok ? "ok" : "error"); });

  /* Windows updates that the three sites list as having problems: what was read, and what the administrator adds by hand (patchmanagement.org has no feed) */
  const kbList = h("div", { class: "stack", style: { gap: "8px", marginTop: "12px" } }, h("p", { class: "hint" }, "Reading the lists…"));
  const kbIn = input({ placeholder: "KB5134635", "aria-label": "KB number", maxlength: 12 }), kbWhat = input({ placeholder: "What goes wrong, in a few words", "aria-label": "What goes wrong", maxlength: 300 });
  const kbSite = sel([["patchmanagement.org", "patchmanagement.org"], ["AskWoody", "AskWoody"], ["Microsoft Windows release health", "Microsoft Windows release health"]], "patchmanagement.org", { "aria-label": "Where it is listed" });
  const kbUrl = input({ placeholder: "https://… (the post that reports it, optional)", "aria-label": "Link to the report", maxlength: 400 });
  async function kbLoad() {
    let r;
    try { r = await api("/api/vuln/kbissues"); } catch (er) { clear(kbList).append(h("p", { class: "hint bad" }, er.message)); return; }
    const rej = r.rejected || [];
    clear(kbList).append(...(rej.length ? [h("h4", { style: { margin: "4px 0" } }, "Rejected by you"), h("p", { class: "hint" }, "Windows updates that Yado One runs leave these out, on every machine, until you approve them again."),
      ...rej.map((x) => h("div", { class: "stack", style: { gap: "6px" } }, h("div", { class: "row", style: { gap: "8px" } }, h("b", { class: "mono" }, `KB${x.kb}`), h("span", { class: "hint" }, `rejected ${when(x.at)}`), x.listed ? null : h("span", { class: "hint" }, "· no site lists it any more; it stays rejected until you approve it")),
        ...x.reasons.slice(0, 2).map((e) => kbNote(e)), h("div", { class: "row", style: { justifyContent: "flex-end" } }, h("button", { class: "btn sm admin", onclick: () => kbApprove(x) }, icon("key", 13), "Approve again")))),
      h("h4", { style: { margin: "14px 0 4px" } }, "Everything the sites list")] : []),
      ...(r.issues.length ? r.issues.slice(0, 40).map((x, i) => kbRow(x, { decide: r.issues.findIndex((y) => y.kb === x.kb) === i, same: r.issues.filter((y) => y.kb === x.kb), extra: x.key === "manual" ? h("button", { class: "btn sm admin", onclick: () => kbRemove(x) }, icon("key", 13), "Remove from list") : null })) : [h("p", { class: "hint" }, "No updates are listed as having problems right now.")]),
      ...(r.issues.length > 40 ? [h("p", { class: "hint" }, `and ${r.issues.length - 40} more`)] : []));
  }
  async function kbAdd() {
    const pw = await askAdmin("Add an update to the list of problem updates."); if (pw == null) return;
    try { await api("/api/vuln/kbissues/add", { admin_password: pw, kb: kbIn.value, problem: kbWhat.value, site: kbSite.value, url: kbUrl.value.trim() }); kbIn.value = kbWhat.value = kbUrl.value = ""; toast("Added.", "ok"); await kbLoad(); } catch (er) { toast(er.message, "error"); }
  }
  async function kbApprove(x) {
    const pw = await askAdmin(`Approve KB${x.kb} again. Windows updates that Yado One runs may install it.`); if (pw == null) return;
    try { await api("/api/vuln/kbissues/decide", { admin_password: pw, choices: [{ kb: x.kb, reject: false }] }); toast("It may be installed again.", "ok"); await kbLoad(); } catch (er) { toast(er.message, "error"); }
  }
  async function kbRemove(x) {
    const pw = await askAdmin(`Take KB${x.kb} off the list of problem updates.`); if (pw == null) return;
    try { await api("/api/vuln/kbissues/remove", { admin_password: pw, kb: x.kb, site: x.site }); toast("Removed.", "ok"); await kbLoad(); } catch (er) { toast(er.message, "error"); }
  }
  kbLoad();
  const feeds = d.feeds.map((f) => h("div", { class: "libitem feed" }, icon(f.ok === false ? "alert" : f.ok ? "check" : "clock", 20, f.ok === false ? "bad" : f.ok ? "ok" : "faint"), h("div", { style: { flex: 1, minWidth: 0 } },
    h("div", { class: "row", style: { gap: "8px" } }, h("b", {}, f.label), f.relevant ? null : h("span", { class: "chip" }, "Not needed yet")), h("div", { class: "hint" }, f.covers), h("div", { class: `hint ${f.ok === false ? "bad" : ""}` }, f.ok === false ? `Last attempt failed: ${f.error}${f.last_ok ? ` (last worked ${ago(f.last_ok)})` : ""}` : f.last_ok ? `Read ${ago(f.last_ok)}${f.n ? ` · ${f.n} ${f.n === 1 ? "entry" : "entries"}` : ""}${f.warn ? ` · ${f.warn}` : ""}` : "Not read yet"),
    h("div", { class: "hint faint" }, link(f.url, "About this source")))));

  return { el: h("div", { class: "stack", style: { gap: "18px" } },
    h("div", { class: "card" }, h("h3", {}, "Where the information comes from"), h("p", { class: "lead" }, "Several independent public sources are read, because none of them knows everything. Only the names and versions of software ever leave Yado One (to ask “is this version known to be vulnerable?”). Nothing about your files or users."),
      h("div", { class: "stack", style: { gap: "8px" } }, feeds), d.summary.data_age_h != null ? h("p", { class: "hint", style: { marginTop: "10px" } }, `The oldest of the sources in use was read ${d.summary.data_age_h < 1 ? "less than an hour" : `${Math.round(d.summary.data_age_h)} hours`} ago.`) : null),
    h("div", { class: "card" }, h("h3", {}, "When it checks"), h("div", { class: "stack", style: { gap: "4px", marginTop: "8px" } },
      line("Check every day", d.summary.next_check ? `Next check: ${when(d.summary.next_check)}` : "Switched off: it only checks when you ask it to.", daily.el),
      line("Time of day", "Pick a time when nobody is working.", h("div", { style: { width: "130px" } }, hour))),
      note("info", "Between checks, the stored list of what is installed is compared with every new vulnerability, so a CVE published tonight is flagged tomorrow for machines that were off. The list itself is refreshed whenever a machine is read.")),
    h("div", { class: "card" }, h("h3", {}, "When patching"), h("div", { class: "stack", style: { gap: "4px", marginTop: "8px" } },
      line("Make a restore point first", "You can rewind a machine if an update breaks something. This is the default each time you patch.", restore.el),
      line("Restart afterwards when an update needs it", "Kernel and Windows updates only protect a machine once it has restarted. Each machine is read again after its restart to confirm.", restart.el),
      line("How Windows is told to run its update job", "Windows machines are updated by a one-time job Yado One puts on the switched-off disk. Automatic tries the start-up script first and the service entry if Windows did not run it.", h("div", { style: { width: "260px" } }, launcher)))),
    h("div", { class: "card" }, h("h3", {}, "Updates that are known to cause problems"), h("p", { class: "lead" }, "Yado One flags a Windows update as a Problem KB when one of three sites lists it as having a problem, and recommends skipping it. Microsoft's Windows release health and AskWoody's patch lists are read by every check. patchmanagement.org is a mailing list with no feed to read, so add what you find there below. A flag is advice, not a verdict: read the report before you decide."),
      kbList, h("h4", { style: { margin: "18px 0 10px" } }, "Add a problem update by hand"),
      h("div", { class: "grid g2" }, field("KB number", kbIn), field("Where it is listed", kbSite), field("What goes wrong", kbWhat), field("Link (optional)", kbUrl)),
      h("div", { class: "row", style: { marginTop: "10px" } }, h("button", { class: "btn sm admin", onclick: kbAdd }, icon("key", 14), "Add to the list"))),
    h("div", { class: "card" }, h("h3", {}, "How you are told"), h("p", { class: "lead" }, "Alerts always appear here and as a badge on the menu. You can also be sent a message when a check finds something new."),
      line("Smallest severity to be told about", "Alerts about weaknesses already being exploited always go out.", h("div", { style: { width: "220px" } }, min)),
      h("h4", { style: { margin: "18px 0 10px" } }, "E-mail"), line("Send e-mail", "", mailOn.el),
      h("div", { class: "grid g2", style: { marginTop: "10px" } }, field("Mail server", host), field("Port", port), field("Connection", secu), field("From", from), field("User name (if the server needs one)", user), field("Password", pass)), field("Send to (separate several with commas)", to),
      h("div", { class: "row" }, h("button", { class: "btn sm admin", onclick: () => test("email") }, icon("key", 14), "Save and send a test e-mail")),
      h("h4", { style: { margin: "22px 0 10px" } }, "Web hook"), h("p", { class: "hint", style: { marginBottom: "10px" } }, "For chat tools and monitoring systems that accept a simple JSON message (Slack, Teams, Discord and others do, sometimes through a small adapter)."), line("Call a web hook", "", hookOn.el),
      h("div", { style: { marginTop: "10px" } }, field("Address", hookUrl)), h("div", { class: "row" }, h("button", { class: "btn sm admin", onclick: () => test("hook") }, icon("key", 14), "Save and send a test message"))),
    h("div", { class: "card" }, h("h3", {}, "Public database key (optional)"), h("p", { class: "lead" }, "The US government's vulnerability database (NVD) answers anyone, but faster with a free key from nvd.nist.gov. It is only used to look up programs on Windows machines."), field("NVD API key", nvd, s.nvd_key_set ? "A key is saved. It is never shown again." : "")),
    h("div", { class: "card" }, h("h3", {}, "Teaching Yado One a program's name"), h("p", { class: "lead" }, "Programs are recognised by name. If Yado One does not recognise one you care about, tell it which vendor and product the public database uses for it. Find them on nvd.nist.gov: they are in the program's “CPE” entry, for example vendor “videolan”, product “vlc_media_player”."),
      alist, h("div", { class: "row", style: { marginTop: "10px" } }, h("button", { class: "btn sm", onclick: () => { aliases.push({ match: "", vendor: "", product: "" }); paintAliases(); } }, icon("plus", 14), "Add a name"))),
    h("div", { class: "row", style: { justifyContent: "flex-end" } }, h("button", { class: "btn admin", onclick: () => save() }, icon("key", 16), "Save settings"))) };
}
