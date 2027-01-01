// Developers: look at the changes waiting in the Hot Staging Zone, publish them to GitHub (which also updates this server) or reject them, and go back to an earlier version.
import { h, icon, clear, toast, copyText, modal, editing, confirmDialog } from "../dom.js";
import { api } from "../api.js";
import { devWithPhone } from "../phoneapprove.js";
import { mount as mountRoles } from "./roles.js";
import * as account from "./account.js";
import { totpCard } from "./totp2fa.js";

const fmtDate = (ts) => (ts ? new Date(ts * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "unknown time");
const fmtStamp = (ts) => (ts ? new Date(ts * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "medium" }) : "unknown time");      // date and time with seconds, for the visitor log
const KIND = { publish: "Published", rollback: "Went back", update: "Updated by hand", install: "Installed", pull: "Updated from this page" };
const when = (e) => fmtDate(e.at);

/** True for a name on the internet (yado.one), false for an address, "localhost", a one-word name or a .local / .lan name: those already reach the Hot Staging Zone's own port. */
export function isPublicName(hostname) {
  const direct = /^[\d.]+$/.test(hostname) || hostname.includes(":") || hostname === "localhost" || !hostname.includes(".") || /\.(local|lan|home|internal|localdomain)$/.test(hostname);
  return !direct;
}

/** Which computer name the Hot Staging Zone link should use. The zone listens on its own port, and a public name (yado.one through a tunnel) carries only the main one. So, through a public name:
 *  the Hot Staging address saved on this page (staging.yado.one, a second route of the same tunnel: no port) when there is one, otherwise the server's own address on the local network.
 *  via: "public" | "lan" | "" (the name this page was opened with, plus the port). */
export function stagingHost(hostname, lanAddresses, publicHost) {
  if (!isPublicName(hostname)) return { host: hostname, via: "" };
  if (publicHost) return { host: publicHost, via: "public" };
  const ip = (lanAddresses || [])[0];
  return ip ? { host: ip, via: "lan" } : { host: hostname, via: "" };
}

/** A small list of what changed: the first few lines, the rest behind a button. */
function bullets(items, max = 4) {
  if (!items || !items.length) return null;
  const ul = h("ul", { class: "dv-list" }, items.slice(0, max).map((t) => h("li", {}, t)));
  if (items.length > max) {
    const more = h("button", { class: "btn sm ghost", onclick: () => { ul.append(items.slice(max).map((t) => h("li", {}, t))); more.remove(); } }, `Show ${items.length - max} more`);
    return h("div", {}, ul, more);
  }
  return ul;
}

function bigPicture(src, title, link) {
  const m = modal({ title, wide: true, body: [h("img", { src, alt: title, class: "dv-big" }), link ? h("p", { class: "hint", style: { marginTop: "10px" } }, link) : null], actions: [{ label: "Close", kind: "primary", value: "ok" }] });
  return m;
}

function shotButton(src, title, sub, link) {
  return h("button", { class: "dv-shot", type: "button", title: "Click to see it larger", onclick: () => bigPicture(src, title, link) }, h("img", { src, alt: `Picture of ${title}`, loading: "lazy" }), h("span", {}, sub || title));
}

let xtermReady = null;
/** The terminal's display files (xterm.js, MIT licence, kept in this program's own static folder) are only fetched the first time a terminal is opened. */
function loadXterm() {
  if (window.Terminal && window.FitAddon) return Promise.resolve();
  if (xtermReady) return xtermReady;
  const add = (src) => new Promise((ok, no) => { const s = document.createElement("script"); s.src = src; s.onload = ok; s.onerror = () => no(new Error("The terminal's display files could not be loaded.")); document.head.append(s); });
  document.head.append(h("link", { rel: "stylesheet", href: "/static/vendor/xterm/xterm.css" }));
  xtermReady = add("/static/vendor/xterm/xterm.js").then(() => add("/static/vendor/xterm/addon-fit.js")).catch((e) => { xtermReady = null; throw e; });
  return xtermReady;
}

export function mount() {
  const el = h("div", { class: "stack dv", style: { gap: "22px" } });
  let st = null, timer = null, watch = null, dead = false, refreshing = false, testResult = null;
  let addr = null;                                                            // the Hot Staging address box: its text and the last check
  let rolesView = null;                                                       // Roles, mounted once and kept: the standalone Roles screen now lives here
  function rolesSection() { if (!rolesView) rolesView = mountRoles(); return rolesView.el; }
  let totpView = null;                                                        // Two-factor (authenticator) enrollment, kept once mounted
  const totpSection = () => (totpView || (totpView = totpCard()));
  let acctView = null;                                                        // System passwords (volume + admin) and Lock vault -- moved here from the Vulnerability Patching page
  function pwSection() {                                                      // wrapped in a titled card so it reads as its own section on the Developers page
    if (!acctView) acctView = account.mount("account");
    return h("div", { class: "stack", style: { gap: "12px" } }, h("h2", { class: "dv-sec-h" }, icon("key", 19), "System passwords"), acctView.el);
  }
  let stopping = false;                                                       // the awake machines are being shut down from the note at the top
  let term = null, termForm = null, termResult = null;                       // the open terminal (kept across redraws), the login boxes' text, and the last connection check
  const termHost = h("div", { class: "dv-term", role: "region", "aria-label": "Terminal on this server" });

  const stagingAt = () => stagingHost(location.hostname, st && st.staging.addresses, st && st.staging.host);
  const stagingUrl = () => (stagingAt().via === "public" ? `https://${stagingAt().host}/admin` : `${location.protocol}//${stagingAt().host}:${(st && st.staging.port) || 8444}/admin`);      // the administrator's door: the main address goes to the sign-in page
  const stagingSuggest = () => (isPublicName(location.hostname) ? `staging.${location.hostname.replace(/^www\./, "")}` : "");
  const stagingWhy = () => {
    if (stagingAt().via !== "lan") return null;
    const name = stagingSuggest();
    return h("span", { class: "hint", style: { alignSelf: "center" } },
      `You opened this page through ${location.hostname}, which does not carry the Hot Staging Zone's own port. The link goes to this server's address on your network (${stagingAt().host}), so it works from your home network. `,
      name ? h("span", {}, "To open it from anywhere, give it a name of its own: ", h("button", { class: "btn sm", id: "dv-stg-use", onclick: useSuggestedName }, icon("check", 15), `Use ${name}`), " (it is saved, then checked)")
           : "Give the Hot Staging Zone a name of its own below to open it from anywhere.");
  };
  /** One click from the note under "Open the Hot Staging Zone": save the suggested name, use it for every link on this page, then ask it whether it reaches the zone. */
  async function useSuggestedName() {
    const name = stagingSuggest();
    if (!name) return;
    try {
      await api("/api/dev/staging/address", { host: name });
      addr = { text: name, result: { level: "warn", message: "Asking the address…" }, busy: "" };
      await load(false, true);
      toast(`The Hot Staging address is saved: ${name}. The links on this page use it now.`, "ok");
      try { addr.result = await api("/api/dev/staging/address/check", {}); } catch (e) { addr.result = { level: "bad", message: e.message }; }
      draw();
    } catch (e) { err(e); }
  }

  /** Switch off the machines that are awake, one after the other, the way the Machines page does, so that publishing can go ahead. */
  async function stopRunning() {
    const list = st.running || [];
    if (!list.length) return;
    const names = list.map((m) => `“${m.name}”`).join(", ");
    const ok = await confirmDialog({ title: `Shut down ${list.length === 1 ? "this machine" : `these ${list.length} machines`}?`, confirm: "Shut down", danger: true,
      message: `${names} will be asked to shut down, like pressing the power button. Anything not saved inside ${list.length === 1 ? "it" : "them"} may be lost, and anyone using ${list.length === 1 ? "it" : "them"} is cut off. Nothing is deleted.` });
    if (!ok) return;
    stopping = true; draw();
    try {
      for (const m of list) {
        try { await api(`/api/workspace/shutdown?vm=${encodeURIComponent(m.id)}`, {}); toast(`“${m.name}” is off.`, "ok"); } catch (e) { toast(`“${m.name}”: ${e.message}`, "error"); }
      }
    } finally { stopping = false; await refresh(); }
  }
  const err = (e) => { if (e && e.locked) return; toast(e.message, "error"); };   // a session-end is handled by the unlock screen; don't also toast it (several polls hit it at once)

  // ---- the password gate ---------------------------------------------------------------------------------------------------------------
  function gate(note) {
    const inp = h("input", { class: "input", type: "password", autocomplete: "off", "aria-label": "Admin password", placeholder: "Admin password", onkeydown: (e) => { if (e.key === "Enter") { e.preventDefault(); go(); } } });
    const codeInp = h("input", { class: "input", type: "text", inputmode: "numeric", autocomplete: "one-time-code", maxlength: 16, "aria-label": "Authenticator code", placeholder: "6-digit code", onkeydown: (e) => { if (e.key === "Enter") { e.preventDefault(); go(); } } });
    const codeBox = h("div", { hidden: true, style: { marginTop: "14px" } }, h("p", { class: "hint", style: { margin: "0 0 6px" } }, "Two-factor is on. Enter the current code from your authenticator app (or a recovery code)."), codeInp);
    const msg = h("div", { class: "err", role: "alert" });
    async function go() {
      if (!inp.value) return inp.focus();
      if (!codeBox.hidden && !codeInp.value.trim()) return codeInp.focus();
      btn.disabled = true; clear(msg);
      try { await api("/api/dev/enter", { admin_password: inp.value, code: codeInp.value.trim() }); inp.value = ""; codeInp.value = ""; await load(); } catch (e) {
        const aboutCode = /authenticator/i.test(e.message);                   // the code, not the password: keep the password, and go to the code box
        if (aboutCode) codeBox.hidden = false;
        msg.textContent = e.message; btn.disabled = false; (aboutCode ? codeInp : inp).select();
      }
    }
    const btn = h("button", { class: "btn admin", onclick: go }, icon("key", 17), "Open the Developers page");
    const phoneSlot = h("div", { style: { marginTop: "14px" } });
    clear(el).append(h("div", { class: "page-head" }, h("div", { style: { flex: 1 } }, h("h1", {}, "Developers"), h("p", {}, "Where changes are tried out before they go live, and where you can go back to an earlier version."))),
      h("div", { class: "card dv-gate" }, h("div", { class: "row", style: { gap: "10px", marginBottom: "6px" } }, icon("lock", 22), h("h3", { style: { margin: 0 } }, "Administrator only")),
        h("p", { class: "muted", style: { margin: "6px 0 14px" } }, note || "This page can change the live site, so it asks for the admin password (the second one you chose, not the one that unlocks your vault). It stays open for 20 minutes after you last used it."),
        inp, codeBox, msg, h("div", { style: { marginTop: "14px" } }, btn), phoneSlot));
    setTimeout(() => inp.focus(), 50);
    api("/api/dev/gate").then((g) => {
      if (g && g.totp) codeBox.hidden = false;                                // an authenticator is set up: the password and the code go in together
      // a paired phone can open this page with a fingerprint (the password always still works)
      if (g && g.phone && !dead) phoneSlot.append(h("div", { class: "orline" }, h("span", {}, "or")), devWithPhone({ done: () => load(), show: (t) => { msg.textContent = t; } }));
    }).catch(() => {});
  }

  // ---- loading ---------------------------------------------------------------------------------------------------------------------------
  async function load(fetchNow = false, quiet = false) {
    if (dead) return;
    const before = quiet && st ? JSON.stringify(st) : "";
    let now;
    try {
      now = await api(fetchNow ? "/api/dev/refresh" : "/api/dev/state", fetchNow ? {} : undefined);
    } catch (e) {
      refreshing = false;
      if (e.code === "dev-locked") return gate();
      if (watch || quiet) return;                              // the site is restarting (the progress watcher carries on), or this was only the background check
      draw();
      return err(e);
    }
    refreshing = false;
    if (dead) return;
    const same = quiet && JSON.stringify(now) === before;
    st = now;
    if (!same) draw();
    if (st.deploy.state === "running" && !watch) follow(st.deploy.expect, st.deploy.job, st.deploy.action);
  }

  // ---- the parts ---------------------------------------------------------------------------------------------------------------------------
  function stagingCard() {
    const s = st.staging, inst = s.installed, ro = st.staging_mode;
    const pend = st.pending;
    const behind = pend.state === "ready" && !pend.installed_matches;
    const chip = ro ? h("span", { class: "chip warn" }, "You are in it") : s.running ? h("span", { class: "chip ok" }, h("span", { class: "dot lit" }), "Running") : h("span", { class: "chip" }, "Not started");
    return h("div", { class: "card" },
      h("div", { class: "dv-head" }, h("h3", { style: { margin: 0, flex: 1 } }, "Hot Staging Zone"), chip),
      h("p", { class: "lead", style: { marginTop: "6px" } }, "A separate copy of Yado One that runs the changes waiting for you, on its own address, with PREVIEW across every page. It starts with a copy of your live people, roles and settings (never what is inside your machines), and nothing you do there reaches the live site, your network or your phone app."),
      inst ? h("p", { class: "muted" }, `It is showing: ${inst.short} · ${inst.subject || "—"} ${inst.pending ? "(changes waiting for you)" : "(same as the live site)"}`) : h("div", {}, h("p", { class: "muted" }, "It has not been built yet."), !ro ? [h("div", { style: { margin: "8px 0" } }, updateBtn()), orRun()] : null),
      s.cloned_at ? h("p", { class: "hint" }, `Live site copied in: ${fmtDate(s.cloned_at)}.`) : null,
      behind ? h("div", { class: "dv-note" }, icon("info", 16), h("div", {}, h("b", {}, "GitHub has newer changes than the Hot Staging Zone is showing. "), "Press Update the Hot Staging Zone to bring them in.")) : null,
      !ro ? h("div", { class: "row", style: { gap: "10px", marginTop: "14px", flexWrap: "wrap" } },
        updateBtn(behind),
        h("a", { class: `btn primary ${s.running ? "" : "disabled"}`, href: stagingUrl(), target: "_blank", rel: "noopener", "aria-disabled": s.running ? null : "true", onclick: (e) => { if (!s.running) { e.preventDefault(); toast("It is not running yet. Press “Copy the live site into it” first.", "info"); } } }, icon("share", 17), "Open the Hot Staging Zone"),
        h("button", { class: "btn", onclick: cloneDialog }, icon("copy", 17), s.cloned_at ? "Copy the live site into it again" : "Copy the live site into it"),
        s.running ? h("button", { class: "btn ghost", onclick: async () => { try { const r = await api("/api/dev/staging/restart", {}); follow("", r.job, "restart-staging"); } catch (e) { err(e); } } }, icon("refresh", 17), "Restart it") : null,
        stagingWhy(),
        h("span", { class: "hint", style: { alignSelf: "center" } }, "The first time, your browser warns about the certificate for this address, as it did for the live one. Choose Advanced, then Continue.")) : null,
      !ro ? addressBox() : null);
  }

  /** A name of its own for the Hot Staging Zone (staging.yado.one): saved here, checked from the server, and used for every "open it in the Hot Staging Zone" link on this page. */
  function addressBox() {
    const s = st.staging;
    const suggest = stagingSuggest();
    addr = addr || { text: s.host || suggest, result: null, busy: "" };
    const clean = () => (addr.text || "").trim().toLowerCase().replace(/^https:\/\//, "").replace(/\/+$/, "");
    const saved = () => clean() === (s.host || "");
    const input = h("input", { class: "input", id: "dv-stg-host", value: addr.text, autocomplete: "off", spellcheck: "false", "aria-label": "Hot Staging address", placeholder: "staging.yado.one", style: { maxWidth: "320px" }, oninput: (e) => { addr.text = e.target.value; sync(); } });
    const saveBtn = h("button", { class: "btn", id: "dv-stg-save", onclick: save }, icon("check", 17), "Save");
    const checkBtn = h("button", { class: "btn", id: "dv-stg-check", onclick: check }, icon("refresh", 17), "Check it");
    const clearBtn = s.host ? h("button", { class: "btn ghost", id: "dv-stg-clear", onclick: clearIt }, "Remove") : null;
    function sync() { saveBtn.disabled = saved() || !!addr.busy; checkBtn.disabled = !s.host || !saved() || !!addr.busy; }
    async function save() {
      addr.busy = "save"; sync();
      try { await api("/api/dev/staging/address", { host: clean() }); addr.result = null; await load(false, true); toast(clean() ? "The Hot Staging address is saved. The links on this page use it now." : "The Hot Staging address is removed.", "ok"); } catch (e) { err(e); } finally { addr.busy = ""; draw(); }
    }
    async function clearIt() { addr.text = ""; await save(); }
    async function check() {
      addr.busy = "check"; addr.result = { level: "warn", message: "Asking the address…" }; draw();
      try { addr.result = await api("/api/dev/staging/address/check", {}); } catch (e) { addr.result = { level: "bad", message: e.message }; } finally { addr.busy = ""; draw(); }
    }
    sync();
    const r = addr.result;
    return h("div", { class: "dv-addr", style: { marginTop: "18px", paddingTop: "14px", borderTop: "1px solid var(--line)" } },
      h("div", { class: "lbl" }, "Hot Staging address (optional)"),
      h("p", { class: "muted", style: { margin: "4px 0 10px" } }, `A name of its own for the Hot Staging Zone, for example ${suggest || "staging.yado.one"}. It opens from anywhere you can open the live site: no port number, and Cloudflare shows its normal certificate. Every “open it in the Hot Staging Zone” link on this page then uses it.`),
      h("div", { class: "row", style: { gap: "10px", flexWrap: "wrap", alignItems: "center" } }, input, saveBtn, checkBtn, clearBtn),
      r ? h("div", { class: `dv-note ${r.level === "bad" ? "bad" : r.level === "ok" ? "ok" : ""}`, role: "status", style: { marginTop: "10px" } }, icon(r.level === "ok" ? "check" : r.level === "bad" ? "alert" : "info", 16), h("div", {}, r.message)) : null,
      h("details", { class: "dv-more", style: { marginTop: "10px" } }, h("summary", {}, "How to make the name work in Cloudflare (once)"),
        h("ol", { class: "dv-steps" },
          h("li", {}, "Open Cloudflare, then Networking → Tunnels, and choose the tunnel that serves this site."),
          h("li", {}, "Routes → Add route → Published application."),
          h("li", {}, `Subdomain: staging (or any name you like). Domain: the one this site uses. Service URL: https://localhost:${s.port || 8444}`),
          h("li", {}, "Open Additional application settings → TLS and switch on Disable TLS certificate verification (the Hot Staging Zone uses Yado One's own certificate, the same as the live route). Then Add route."),
          h("li", {}, "Cloudflare makes the DNS entry by itself. Type the name above, press Save, then Check it.")),
        h("p", { class: "hint" }, "The Hot Staging Zone starts with a copy of your live people and settings, and anyone who knows the name can reach its sign-in page, as with the live site. Its vault is sealed until it is unlocked with the volume password. For one more lock, put Cloudflare Access (an email code, for example) in front of the name."))
    );
  }

  /** The "Update the Hot Staging Zone" button: the helper gets GitHub's branches, builds the waiting preview into the Hot Staging Zone and restarts it (the same thing the update command does for the zone, without touching the live site). */
  async function updateZone() {
    try { const r = await api("/api/dev/staging/update", {}); follow("", r.job, "update-staging"); } catch (e) { err(e); }
  }
  const updateBtn = (primary = true) => h("button", { class: `btn dv-update ${primary ? "primary" : ""}`, disabled: !st.helper || st.deploy.state === "running", title: st.helper ? "" : "The update helper is not installed yet: run the update command on the server once.", onclick: updateZone }, icon("download", 17), "Update the Hot Staging Zone");
  const orRun = () => h("details", { class: "dv-more", style: { marginTop: "8px" } }, h("summary", {}, "Or run the update command on the server"), cmdBox());

  function cmdBox() {
    return h("div", { class: "codebox", style: { marginTop: "8px" } }, st.command, h("button", { class: "btn sm ghost", "aria-label": "Copy the update command", onclick: () => copyText(st.command) }, icon("copy", 15)));
  }

  function cloneDialog() {
    const m = modal({ title: "Copy the live site into the Hot Staging Zone?", body: [
      h("p", { class: "muted" }, "This replaces everything in the Hot Staging Zone with a fresh copy of the live site as it is now:"),
      h("ul", { class: "dv-list" }, h("li", {}, "Copied: your people, roles, templates, settings and the list of machines."), h("li", {}, "Not copied: anything inside a machine. Each machine starts empty, with a disk of the same size."), h("li", {}, "Left out: machines that belong to a person (only they can open those)."),
        h("li", {}, "The Hot Staging Zone restarts. Open it and unlock it with the same volume password as the live site.")),
      h("p", { class: "hint", style: { marginTop: "10px" } }, "The live site is not touched and keeps running.")], actions: [{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Copy the live site", kind: "primary", value: "yes", close: false, onclick: async () => {
      try { const r = await api("/api/dev/staging/clone", {}); m.close("yes"); follow("", r.job, "clone"); } catch (e) { err(e); }
    } }] });
  }

  function changesCard() {
    const p = st.pending, ro = st.staging_mode;
    const body = [h("h3", {}, "Waiting for your approval")];
    if (p.state === "none") body.push(h("p", { class: "lead" }, "Nothing is waiting. When Claude has changes for you to try, they appear here after you press Refresh, and you can look at them in the Hot Staging Zone before anything goes live."));
    else if (p.state === "stale") body.push(h("p", { class: "lead" }, p.message), h("div", { class: "row", style: { gap: "12px", marginTop: "12px", alignItems: "center", flexWrap: "wrap" } },
      h("button", { class: "btn", disabled: !st.can_reject || ro, title: st.why_not_reject || "", onclick: rejectDialog }, icon("trash", 17), "Remove this old preview"),
      st.why_not_reject ? h("span", { class: "hint", style: { flex: 1, minWidth: "240px" } }, st.why_not_reject) : null));
    else {
      body.push(h("div", { class: "dv-head" }, h("h2", { style: { margin: 0, flex: 1, fontSize: "19px" } }, p.title), h("span", { class: "chip" }, `${p.commits.length} change${p.commits.length === 1 ? "" : "s"} · ${p.files.length} file${p.files.length === 1 ? "" : "s"}`), h("span", { class: "chip ok" }, `+${p.added}`), h("span", { class: "chip bad" }, `−${p.removed}`)),
        p.summary ? h("p", { class: "muted", style: { margin: "8px 0" } }, p.summary) : null, bullets(p.changes, 8),
        p.pages.length ? h("div", { style: { marginTop: "14px" } }, h("div", { class: "lbl", style: { marginBottom: "6px" } }, "Pages to look at in the Hot Staging Zone"), h("div", { class: "dv-shots" },
          p.pages.map((pg) => (pg.shot ? shotButton(`/api/dev/pending/shot/${pg.n}?sha=${p.sha}`, pg.title, pg.title, h("span", {}, "Open ", h("a", { href: `${stagingUrl()}#/${pg.route}`, target: "_blank", rel: "noopener" }, "this page in the Hot Staging Zone"), " to try it.")) : h("a", { class: "chip", href: `${stagingUrl()}#/${pg.route}`, target: "_blank", rel: "noopener" }, pg.title))))) : null,
        p.manifest_error ? h("p", { class: "hint" }, `The description file was not used: ${p.manifest_error}`) : null,
        h("details", { class: "dv-more" }, h("summary", {}, "Commits and files"), h("div", { class: "grid g2", style: { marginTop: "10px" } },
          h("div", {}, h("div", { class: "lbl" }, "Commits"), h("ul", { class: "dv-list" }, p.commits.map((c) => h("li", {}, h("code", {}, c.short), " ", c.subject)))),
          h("div", {}, h("div", { class: "lbl" }, "Files"), h("ul", { class: "dv-list dv-files" }, p.files.slice(0, 80).map((f) => h("li", {}, h("code", {}, f.path), f.added == null ? " (binary)" : ` +${f.added} −${f.removed}`)), p.files.length > 80 ? h("li", {}, `…and ${p.files.length - 80} more`) : null)))));
      const why = st.why_not || (st.blockers.length && !ro ? `Publish Live waits until ${st.blockers.length === 1 ? "the machine that is running is" : "the machines that are running are"} shut down (see the note at the top of this page).` : "");
      body.push(h("div", { class: "row", style: { gap: "12px", marginTop: "16px", alignItems: "center", flexWrap: "wrap" } },
        h("button", { class: "btn primary", disabled: !st.can_publish || ro || st.blockers.length > 0, onclick: publishDialog }, icon("upload", 17), "Publish Live"),
        h("button", { class: "btn", disabled: !st.can_reject || ro, title: st.why_not_reject || "Throw these changes away without publishing them", onclick: rejectDialog }, icon("trash", 17), "Reject these changes"),
        why ? h("span", { class: "hint", style: { flex: 1, minWidth: "240px" } }, why) : null,
        !st.can_reject && st.why_not_reject && st.why_not_reject !== why && !ro ? h("span", { class: "hint", style: { flex: 1, minWidth: "240px" } }, `Reject: ${st.why_not_reject}`) : null));
      if (!p.installed_matches && !ro) body.push(h("div", { class: "dv-note" }, icon("info", 16), h("div", {}, "These changes are not in the Hot Staging Zone yet. Press Update the Hot Staging Zone, then open the pages below to look at them.", h("div", { style: { marginTop: "10px" } }, updateBtn()), orRun())));
    }
    return h("div", { class: "card" }, body);
  }

  function publishDialog() {
    const p = st.pending;
    const box = h("input", { type: "checkbox", id: "dv-approve", onchange: sync });
    const warn = [];
    if (st.frozen) warn.push(`${st.frozen} machine${st.frozen === 1 ? " is" : "s are"} frozen. If one does not wake up after the update, start it fresh.`);
    const m = modal({ title: "Publish these changes to the live site?", wide: true, body: [
      h("p", {}, h("b", {}, p.title)), p.summary ? h("p", { class: "muted" }, p.summary) : null, bullets(p.changes, 6),
      h("div", { class: "dv-note", style: { marginTop: "14px" } }, icon("alert", 16), h("div", {}, h("b", {}, "What happens when you press Publish Live. "), "The change is pushed to GitHub (main), then this server installs it, as if you had run the update command. The site restarts: everyone is signed out and the vault locks, so you unlock it again with the volume password. Machines that are switched off or frozen are not touched.", ...warn.map((w) => h("div", { class: "hint", style: { marginTop: "4px" } }, w)))),
      h("label", { class: "dv-approve", for: "dv-approve" }, box, h("span", {}, "Do you approve of and agree to publish all changes"))],
      actions: [{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Publish Live", kind: "primary", icon: "upload", disabled: true, close: false, onclick: go }] });
    function sync() { m.setActions([{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Publish Live", kind: "primary", icon: "upload", disabled: !box.checked, close: false, onclick: go }]); }
    async function go() {
      if (!box.checked) return false;
      try { const r = await api("/api/dev/publish", { sha: p.sha, approved: true }); m.close("yes"); follow(r.sha, r.job, "deploy"); } catch (e) { err(e); }
    }
  }

  function rejectDialog() {
    const p = st.pending, stale = p.state === "stale";
    const box = h("input", { type: "checkbox", id: "dv-reject", onchange: sync });
    const m = modal({ title: stale ? "Remove this old preview?" : "Reject these changes?", wide: true, body: [
      stale ? h("p", { class: "muted" }, p.message) : [h("p", {}, h("b", {}, p.title)), p.summary ? h("p", { class: "muted" }, p.summary) : null, bullets(p.changes, 6)],
      h("div", { class: "dv-note", style: { marginTop: "14px" } }, icon("alert", 16), h("div", {}, h("b", {}, "What happens when you press Reject. "),
        "The preview is deleted from GitHub (the branch called staging), and the Hot Staging Zone is rebuilt as a plain copy of the live version, so the rejected changes are gone from it. ",
        "The live site, GitHub's main branch, your machines, people and settings are not touched, and nothing restarts except the Hot Staging Zone. ",
        "To get these changes back, Claude would have to prepare them again.")),
      h("label", { class: "dv-approve", for: "dv-reject" }, box, h("span", {}, "I do not approve of these changes and want them thrown away"))],
      actions: [{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Reject and delete the preview", kind: "danger", icon: "trash", disabled: true, close: false, onclick: go }] });
    function sync() { m.setActions([{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Reject and delete the preview", kind: "danger", icon: "trash", disabled: !box.checked, close: false, onclick: go }]); }
    async function go() {
      if (!box.checked) return false;
      try { const r = await api("/api/dev/reject", { sha: p.sha, approved: true }); m.close("yes"); follow("", r.job, "reject"); } catch (e) { err(e); }
    }
  }

  function historyCard() {
    const hist = st.history, cur = hist.current, ro = st.staging_mode;
    const rows = [];
    if (cur) rows.push(version(cur, true));
    for (const e of hist.rollbacks) rows.push(version(e, false));
    return h("div", { class: "card" }, h("h3", {}, "Versions you can go back to"),
      h("p", { class: "lead" }, "Each time a change goes live, the version before it is kept here, up to four. Going back puts the program on this server exactly as it was; your machines, people and settings are not touched."),
      cur ? rows : h("p", { class: "muted" }, "Nothing is recorded yet. It starts with the next update."),
      cur && !hist.rollbacks.length ? h("p", { class: "hint", style: { marginTop: "10px" } }, "There is nothing to go back to yet: after the next change goes live, the version before it will be listed here.") : null);

    function version(e, live) {
      const thumb = e.shots.length ? shotButton(`/api/dev/history/${e.id}/shot/0`, e.shots[0].title, e.shots[0].title, null) : h("div", { class: "dv-noshot" }, "No picture");
      return h("div", { class: `dv-ver ${live ? "live" : ""}` }, thumb,
        h("div", {}, h("div", { class: "dv-head" }, h("b", {}, e.title), live ? h("span", { class: "chip ok" }, "Live now") : null, h("span", { class: "chip" }, KIND[e.kind] || e.kind)),
          h("div", { class: "hint" }, `${when(e)} · ${e.short}`), e.summary ? h("p", { class: "muted", style: { margin: "6px 0" } }, e.summary) : null, bullets(e.changes, 4)),
        live ? h("div") : h("div", {}, h("button", { class: "btn", disabled: !e.can_roll_back || ro, title: e.why_not || "", onclick: () => rollbackDialog(e) }, icon("rewind", 17), "Go back to this"), e.why_not ? h("div", { class: "hint", style: { maxWidth: "190px", marginTop: "6px" } }, e.why_not) : null,
          h("div", { style: { marginTop: "8px" } }, h("button", { class: "btn sm dv-delver", disabled: ro, title: "Take this version out of the list. You can no longer go back to it.", onclick: () => deleteVersionDialog(e) }, icon("trash", 15), "Delete"))));
    }
  }

  function rollbackDialog(e) {
    const hist = st.history, newer = [hist.current, ...hist.rollbacks.filter((x) => (x.at || 0) > (e.at || 0))].filter(Boolean).sort((a, b) => (b.at || 0) - (a.at || 0));
    const box = h("input", { type: "checkbox", id: "dv-undo", onchange: sync });
    const m = modal({ title: `Go back to ${when(e)}?`, wide: true, body: [
      h("p", {}, h("b", {}, e.title)), e.shots.length ? h("img", { src: `/api/dev/history/${e.id}/shot/0`, alt: `What ${e.title} looked like`, class: "dv-big", style: { maxHeight: "260px", objectFit: "contain", margin: "6px 0" } }) : null, bullets(e.changes, 6),
      h("p", { class: "muted", style: { marginTop: "10px" } }, "Going back will undo:"), h("ul", { class: "dv-list" }, newer.filter((x) => x.id !== e.id).map((x) => h("li", {}, `${when(x)}: ${x.title}${x === hist.current ? " (live now)" : ""}`))),
      h("div", { class: "dv-note", style: { marginTop: "12px" } }, icon("alert", 16), h("div", {}, "The site restarts: everyone is signed out and the vault locks, so you unlock it again with the volume password. Nothing is deleted: the versions you go back from stay in this list, so you can return to them.")),
      h("label", { class: "dv-approve", for: "dv-undo" }, box, h("span", {}, "I understand what will be undone and want to go back to this version"))],
      actions: [{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Go back to this version", kind: "danger", disabled: true, close: false, onclick: go }] });
    function sync() { m.setActions([{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Go back to this version", kind: "danger", disabled: !box.checked, close: false, onclick: go }]); }
    async function go() {
      if (!box.checked) return false;
      try { const r = await api("/api/dev/rollback", { id: e.id, approved: true }); m.close("yes"); follow(r.sha, r.job, "deploy"); } catch (er) { err(er); }
    }
  }

  function deleteVersionDialog(e) {
    const box = h("input", { type: "checkbox", id: "dv-delver", onchange: sync });
    const m = modal({ title: `Delete the version of ${when(e)}?`, wide: true, body: [
      h("p", {}, h("b", {}, e.title)), e.shots.length ? h("img", { src: `/api/dev/history/${e.id}/shot/0`, alt: `What ${e.title} looked like`, class: "dv-big", style: { maxHeight: "200px", objectFit: "contain", margin: "6px 0" } }) : null, bullets(e.changes, 4),
      h("div", { class: "dv-note", style: { marginTop: "12px" } }, icon("alert", 16), h("div", {}, h("b", {}, "What happens. "), "This version is taken out of the list, with its picture, and you can no longer go back to it from here. Nothing else changes: the live site, GitHub and your machines stay as they are. If an older version was being kept in reserve, it takes its place in the list.")),
      h("label", { class: "dv-approve", for: "dv-delver" }, box, h("span", {}, "I understand this version will be deleted from the list"))],
      actions: [{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Delete this version", kind: "danger", icon: "trash", disabled: true, close: false, onclick: go }] });
    function sync() { m.setActions([{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Delete this version", kind: "danger", icon: "trash", disabled: !box.checked, close: false, onclick: go }]); }
    async function go() {
      if (!box.checked) return false;
      try { const r = await api("/api/dev/history/delete", { id: e.id, approved: true }); m.close("yes"); follow("", r.job, "forget-version"); } catch (er) { err(er); }
    }
  }

  // ---- the Public Preview: the hidden Preview person, undoing what visitors did, and the comments they leave ---------------------------------------------------------
  let pv = null, pvLoading = false, pvTimer = null;
  const pvHost = h("div", {});
  const KINDS = { comment: "Comment", idea: "Improvement idea" };

  async function pvLoad(quiet) {
    if (dead || pvLoading) return;
    pvLoading = true;
    const before = pv ? JSON.stringify(pv) : "";
    try { const now = await api("/api/dev/preview"); pv = now; } catch (e) { pvLoading = false; if (e.code !== "dev-locked" && !quiet) err(e); return; }
    pvLoading = false;
    if (dead) return;
    if (!quiet || JSON.stringify(pv) !== before) pvPaint();
    clearTimeout(pvTimer);
  }

  function tickDialog({ title, what, label, button, run }) {
    const box = h("input", { type: "checkbox", id: "pv-tick", onchange: sync });
    const m = modal({ title, body: [h("div", { class: "dv-note", style: { marginTop: 0 } }, icon("alert", 16), h("div", {}, what)), h("label", { class: "dv-approve", for: "pv-tick" }, box, h("span", {}, label))],
      actions: [{ label: "Cancel", kind: "ghost", value: "no" }, { label: button, kind: "danger", disabled: true, close: false, onclick: go }] });
    function sync() { m.setActions([{ label: "Cancel", kind: "ghost", value: "no" }, { label: button, kind: "danger", disabled: !box.checked, close: false, onclick: go }]); }
    async function go() { if (!box.checked) return false; try { await run(); m.close("yes"); } catch (e) { err(e); } return false; }
  }
  const pvDone = (r, said) => { toast(said, "ok", 4000); return pvLoad(); };

  async function pvOn() {
    pvBusy(true);
    try { pvDone(await api("/api/dev/preview/on", {}), "The Public Preview is on. Visitors join at the Public Preview page with their own e-mail address."); } catch (e) { err(e); } finally { pvBusy(false); }
  }
  async function pvOff() {
    try { const r = await api("/api/dev/preview/off", {}); toast(r.signed_out ? `The Public Preview is off. ${r.signed_out} ${r.signed_out === 1 ? "visitor was" : "visitors were"} signed out.` : "The Public Preview is off.", "ok"); await pvLoad(); } catch (e) { err(e); }
  }
  const pvRevert = () => tickDialog({ title: "Revert all Previewer changes?", button: "Revert everything",
    what: ["Everyone signed in as a visitor is signed out, its phones and QR codes are removed, and any machines left over from before visitors could only join by e-mail are deleted. ", h("b", {}, "This cannot be undone. "), "A machine you gave to Preview is not touched (roll it back from its Restore points if you want it as it was), and neither are the comments."],
    label: "I understand the Previewer will be set back to how it started", run: async () => { pvDone(await api("/api/dev/preview/revert", { approved: true }), "The Previewer is back to how it started."); } });
  const pvDelete = async (n) => { try { await api("/api/dev/preview/comments/delete", { id: n.id }); await pvLoad(); } catch (e) { err(e); } };
  const pvDeleteAll = () => tickDialog({ title: "Delete every comment?", button: "Delete them all", what: "Every comment visitors left is deleted from the list. This cannot be undone.",
    label: "I understand every comment will be deleted", run: async () => { await api("/api/dev/preview/comments/delete", { all: true, approved: true }); toast("The comments were deleted.", "ok"); await pvLoad(); } });
  const pvDeleteVisit = async (v) => { try { await api("/api/dev/preview/visits/delete", { id: v.id }); await pvLoad(); } catch (e) { err(e); } };
  const pvDeleteVisits = () => tickDialog({ title: "Delete the whole visitor log?", button: "Delete the log", what: ["Every line of the visitor log (who signed in as Preview, when, and from where) is deleted. ", h("b", {}, "This cannot be undone. "), "Press Download first if you want to keep a copy."],
    label: "I understand the whole visitor log will be deleted", run: async () => { await api("/api/dev/preview/visits/delete", { all: true, approved: true }); toast("The visitor log was deleted.", "ok"); await pvLoad(); } });
  /** Saves a spreadsheet file (CSV) the server makes: the visitor log, or the comments. */
  async function pvDownload(path, btn) {
    btn.disabled = true;
    try {
      const r = await fetch(path, { method: "POST", headers: { "X-VMOS": "1", "Content-Type": "application/json" }, body: "{}", credentials: "same-origin" });
      if (!r.ok) { let j = {}; try { j = await r.json(); } catch { /* no body */ } const e = new Error(j.error || r.statusText); e.code = j.code; throw e; }
      const name = (/filename="([^"]+)"/.exec(r.headers.get("Content-Disposition") || "") || [])[1] || "yado-preview.csv";
      const url = URL.createObjectURL(await r.blob());
      const a = h("a", { href: url, download: name }); document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 15000);
      toast(`Saved ${name}.`, "ok");
    } catch (e) { if (e.code === "dev-locked") gate("The Developers page locked itself. Type the admin password again."); else err(e); }
    btn.disabled = false;
  }
  function pvBusy(on) { for (const b of pvHost.querySelectorAll("button")) b.disabled = on; }
  async function pvSaveMax() {
    const el = pvHost.querySelector("#pv-max"), n = parseInt(el && el.value, 10);
    if (!(n >= 1 && n <= 100)) { toast("Pick a number from 1 to 100.", "error"); return; }
    try { const r = await api("/api/dev/preview/max", { max: n }); toast(`Up to ${r.max} visitor${r.max === 1 ? "" : "s"} in the Public Preview at once.`, "ok"); await pvLoad(); }
    catch (e) { err(e); }
  }

  function pvPaint() {
    if (!pv) return;
    const ro = !!pv.staging, state = pv.on ? "On" : pv.exists ? "Off" : "Not set up";
    const mine = pv.machines || [];
    const setup = !pv.exists ? [
      h("p", { class: "muted" }, "Visitors try Yado One by joining at the ", h("a", { href: "/preview", target: "_blank", rel: "noopener" }, "Public Preview page"), " with their own e-mail address (see the card below) and signing in there. There is no shared password and no other way in."),
      h("p", { class: "hint" }, "It starts with no machine. Once it is on, give it one of yours from the ", h("a", { href: "#/machines" }, "Machines page"), ": open a machine's menu and choose Assign to Preview. It stays yours."),
      h("div", { class: "pv-row" }, h("button", { class: "btn primary", type: "button", disabled: ro, onclick: pvOn }, icon("power", 17), "Turn the Public Preview on"))] : [
      h("div", { class: "dv-facts" },
        h("div", {}, h("span", { class: "hint" }, "Signed in now"), h("b", {}, String(pv.sessions))),
        h("div", { id: "pv-machines" }, h("span", { class: "hint" }, "Its machines"),
          mine.length ? mine.map((m) => h("b", { style: { display: "block" } }, `${m.name} · ${m.state}`, h("small", { class: "hint", style: { marginLeft: "6px" } }, m.given ? "yours, given to it" : "made by Preview"), m.held ? h("small", { class: "hint", style: { display: "block" } }, `Closed to visitors. ${m.held}`) : null))
            : [h("b", {}, "None yet"), h("small", { class: "hint" }, "Give it one from the Machines page: a machine's menu, Assign to Preview.")],
          mine.some((m) => m.given) ? h("small", { class: "hint", style: { display: "block", marginTop: "4px" } }, "A machine you gave it goes back to how it was when you gave it, automatically: every 24 hours, and whenever a visitor's own time is over. Its disk, settings and restore points all go back, and anyone using it at that moment is stopped. Restore points you make on it later go too, unless you lock them.") : null),
        h("div", {}, h("span", { class: "hint" }, "Last set back"), h("b", {}, pv.reverted ? fmtDate(pv.reverted) : "Never"))),
      h("div", { class: "pv-row", style: { marginTop: "12px" } },
        pv.on ? h("button", { class: "btn", type: "button", disabled: ro, onclick: pvOff }, icon("power", 17), "Turn off") : h("button", { class: "btn primary", type: "button", disabled: ro, onclick: pvOn }, icon("power", 17), "Turn on"),
        h("button", { class: "btn danger", type: "button", disabled: ro, onclick: pvRevert }, icon("rewind", 17), "Revert all Previewer changes")),
      h("div", { class: "pv-row", style: { marginTop: "14px", paddingTop: "14px", borderTop: "1px solid var(--line)", flexWrap: "wrap", alignItems: "flex-end" } },
        h("div", { style: { flex: "1 1 240px" } },
          h("label", { for: "pv-max", class: "lbl" }, "Visitors at once (Max Preview Users)"),
          h("p", { class: "hint", style: { margin: "2px 0 0" } }, `At most this many people use the Public Preview at the same time; the rest wait in a queue and are let in as others leave or go idle. Now: ${(pv.queue || {}).active || 0} in, ${(pv.queue || {}).waiting || 0} waiting.`)),
        h("input", { class: "input", id: "pv-max", type: "number", min: "1", max: "100", value: String(pv.max_users || 5), disabled: ro, style: { width: "88px" }, "aria-label": "Maximum Public Preview users at once" }),
        h("button", { class: "btn", type: "button", disabled: ro, onclick: pvSaveMax }, icon("check", 17), "Save"))];
    const notes = h("div", { class: "pv-notes" }, pv.comments.length ? pv.comments.map((n) => h("div", { class: "pv-note" },
      h("div", { class: "meta" }, h("span", { class: `chip ${n.kind === "idea" ? "ice" : ""}` }, KINDS[n.kind] || n.kind),
        n.page ? h("span", { class: "chip lit", title: "The page this is about" }, `About: ${n.page}`) : null,
        n.name ? h("b", {}, n.name) : null, h("span", {}, `${n.who} · ${fmtStamp(n.created)}`),
        n.ip ? h("span", { class: "pv-from" }, `${n.ip} · ${n.place || "Unknown"}`) : null),
      h("button", { class: "btn sm ghost", type: "button", disabled: ro, "aria-label": "Delete this comment", onclick: () => pvDelete(n) }, icon("trash", 15), "Delete"), h("p", {}, n.body)))
      : h("p", { class: "muted", style: { margin: "8px 0 0" } }, "No comments yet. When a visitor uses the Comments / Improvements button on a page, it appears here with the page it is about."));
    const vs = pv.visits || { unique: 0, signins: 0, last: 0, items: [] };
    const visitors = pv.exists ? [
      h("div", { class: "dv-head", style: { marginTop: "18px" } }, h("h3", { style: { margin: 0, flex: 1 } }, "Visitors"),
        vs.signins ? h("button", { class: "btn sm ghost", type: "button", id: "pv-visits-dl", onclick: (e) => pvDownload("/api/dev/preview/visits/download", e.currentTarget) }, icon("download", 15), "Download") : null,
        vs.signins ? h("button", { class: "btn sm ghost", type: "button", id: "pv-visits-del", disabled: ro, onclick: pvDeleteVisits }, icon("trash", 15), "Delete the log") : null),
      h("div", { class: "dv-facts" },
        h("div", {}, h("span", { class: "hint" }, "Unique visitors"), h("b", { id: "pv-unique" }, String(vs.unique)), h("small", { class: "hint" }, "different IP addresses")),
        h("div", {}, h("span", { class: "hint" }, "Sign-ins"), h("b", {}, String(vs.signins))),
        h("div", {}, h("span", { class: "hint" }, "Latest sign-in"), h("b", {}, vs.last ? fmtStamp(vs.last) : "None yet"))),
      vs.signins ? h("div", { class: "pv-visits" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Date and time"), h("th", {}, "IP address"), h("th", {}, "Location"), h("th", { "aria-label": "Delete" }))),
        h("tbody", {}, vs.items.map((v) => h("tr", {}, h("td", {}, fmtStamp(v.at)), h("td", { class: "ip" }, v.ip || "?"), h("td", {}, v.place || "Unknown"),
          h("td", { class: "x" }, h("button", { class: "btn sm ghost", type: "button", disabled: ro, "aria-label": "Delete this line", title: "Delete this line", onclick: () => pvDeleteVisit(v) }, icon("trash", 15))))))))
        : h("p", { class: "muted", style: { margin: "8px 0 0" } }, "Nobody has signed in as Preview yet. Each sign-in is listed here with the time, the IP address and the place Cloudflare gives for it."),
      vs.signins > vs.items.length ? h("p", { class: "hint", style: { margin: "6px 0 0" } }, `The newest ${vs.items.length} of ${vs.signins} are shown. The download has them all.`) : null,
      h("p", { class: "hint", style: { margin: "6px 0 0" } }, "A unique visitor is one IP address. People on the same network share one, and a phone that changes network counts again. Your own test sign-ins count too. The log is kept when you revert or set a new password.")] : [];
    clear(pvHost).append(h("div", { class: "card", id: "pv-card" },
      h("div", { class: "dv-head" }, h("h3", { style: { margin: 0, flex: 1 } }, "Public Preview"), h("span", { class: `chip ${pv.on ? "ok" : pv.exists ? "warn" : ""}` }, state)),
      ro ? h("div", { class: "dv-note" }, icon("info", 16), h("div", {}, "This only works on the live site. In the Hot Staging Zone you can look, not change.")) : null, ...setup, ...visitors,
      h("div", { class: "dv-head", style: { marginTop: "18px" } }, h("h3", { style: { margin: 0, flex: 1 } }, "Comments from visitors"), pv.total ? h("span", { class: "chip" }, String(pv.total)) : null,
        pv.total ? h("button", { class: "btn sm ghost", type: "button", id: "pv-comments-dl", onclick: (e) => pvDownload("/api/dev/preview/comments/download", e.currentTarget) }, icon("download", 15), "Download") : null,
        pv.total ? h("button", { class: "btn sm ghost", type: "button", disabled: ro, onclick: pvDeleteAll }, icon("trash", 15), "Delete all") : null), notes));
  }

  // ---- joining the Public Preview by e-mail, the mail account that sends the links, and the portal sign-in page switch ----------------------------------------------
  let su = null, suLoading = false;
  const suHost = h("div", {});

  // ---- Screen encoding: the Open H.264 VNC encoding (only does anything on a server whose QEMU was built with it) -------------------------------------------------
  let vid = null, vidLoading = false;
  const vidHost = h("div", {});
  async function vidLoad() {
    vidLoading = true;
    try { vid = await api("/api/dev/video"); } catch (e) { vidLoading = false; if (e.code !== "dev-locked") err(e); return; }
    vidLoading = false;
    if (dead) return;
    vidPaint();
  }
  async function vidToggle(on) {
    try {
      vid = await api("/api/dev/video/h264", { enabled: on });
      vidPaint();
      toast(on ? "H.264 screen encoding is on. New machines use it; machines already running keep their current screen until restarted." : "H.264 screen encoding is off.", "ok");
    } catch (e) { err(e); }
  }
  function vidPaint() {
    if (!vid) return;
    const on = vid.enabled, supported = vid.supported;
    clear(vidHost).append(h("div", { class: "card", id: "vid-card" },
      h("h3", {}, "Screen encoding (H.264)"),
      h("p", { class: "muted" }, "When this server's QEMU supports it, the screen can be sent as H.264 video. Dragging a window, scrolling and video become far lighter and smoother; a still screen stays as cheap as before. Only the moving parts change."),
      supported
        ? h("div", { class: "row", style: { gap: "12px", alignItems: "center", flexWrap: "wrap" } },
            h("button", { class: on ? "btn" : "btn ghost", onclick: () => vidToggle(!on) }, icon(on ? "power" : "play", 17), on ? "Turn off" : "Turn on"),
            on ? h("span", { class: "chip ok" }, h("span", { class: "dot lit" }), "On") : h("span", { class: "chip" }, "Off"),
            h("span", { class: "hint" }, "Uses software encoding; it costs some CPU per awake machine."))
        : h("div", { class: "dv-note" }, icon("info", 16), h("div", {}, h("b", {}, "This server's QEMU cannot do H.264 yet. "), "Build it on the server with ", h("code", {}, "sudo bash tools/build-qemu-h264.sh"), " and restart Yado One; then this switch turns it on."))));
  }
  const fld = (label, el, hint) => h("div", { class: "field", style: { textAlign: "left", maxWidth: "420px" } }, h("label", {}, label), el, hint ? h("small", { class: "hint" }, hint) : null);
  const suInput = (label, type, value, ac) => h("input", { class: "input", type, value: value || "", autocomplete: ac || "off", "aria-label": label });
  async function suLoad() {
    if (dead || suLoading) return;
    suLoading = true;
    const before = su ? JSON.stringify(su) : "";
    try { su = await api("/api/dev/signup"); } catch (e) { suLoading = false; if (e.code !== "dev-locked") err(e); return; }
    suLoading = false;
    if (!dead && JSON.stringify(su) !== before && !suHost.contains(document.activeElement && document.activeElement.tagName === "INPUT" ? document.activeElement : null)) suPaint();     // not while someone is typing in it
  }
  const suSave = async (path, body, said) => { try { su = await api(path, body); toast(said, "ok", 4000); suPaint(); } catch (e) { err(e); } };
  async function portalSwitch(open) {
    if (!open) {
      const ok = await confirmDialog({ title: "Turn the portal sign-in page off?", confirm: "Turn it off", danger: true,
        message: "Everyone who signs in at the portal with an ordinary account is signed out, and the main address and /portal go to the Public Preview page instead. Only Public Preview visitors can sign in there. Your own sign-in at /admin is not affected. You can turn it back on here at any time." });
      if (!ok) return;
    }
    await suSave("/api/dev/portal", { open }, open ? "The portal sign-in page is on." : "The portal sign-in page is off.");
  }
  function suPaint() {
    if (!su) return;
    const ro = !!su.staging, m = su.mail || {};
    const host = suInput("Mail server", "text", m.host), port = suInput("Port", "number", m.port || 587), user = suInput("Mail user name", "text", m.user, "off");
    const pw = suInput("Mail password", "password", "", "new-password"); pw.placeholder = m.has_password ? "Saved. Leave empty to keep it." : "The mail account's password";
    const from = suInput("Sender address", "email", m.from_addr), fromName = suInput("Sender name", "text", m.from_name || "Yado One");
    const sec = h("select", { class: "input", "aria-label": "Connection" }, h("option", { value: "starttls" }, "STARTTLS (port 587)"), h("option", { value: "ssl" }, "SSL (port 465)")); sec.value = m.security || "starttls";
    const base = suInput("Public address", "text", su.base); base.placeholder = "https://yado.one";
    const to = suInput("Send a test to", "email", ""); to.placeholder = "you@example.com";
    const ttl = suInput("Access lasts", "number", su.ttl_hours); ttl.min = "0"; ttl.max = String(24 * 90); ttl.step = "1";
    const members = su.members || [];
    clear(suHost).append(h("div", { class: "card", id: "su-card" },
      h("div", { class: "dv-head" }, h("h3", { style: { margin: 0, flex: 1 } }, "Portal sign-in page"), h("span", { class: `chip ${su.portal_open ? "ok" : "warn"}`, id: "su-portal-chip" }, su.portal_open ? "On" : "Off")),
      h("p", { class: "muted" }, su.portal_open ? "The portal sign-in page at /portal is open to everyone with an account." : "The portal sign-in page is off: /portal and the main address go to the Public Preview page, and only Public Preview visitors can sign in there. Your own sign-in at /admin is not affected."),
      h("div", { class: "pv-row" }, h("button", { class: su.portal_open ? "btn danger" : "btn primary", id: "su-portal-btn", type: "button", disabled: ro, onclick: () => portalSwitch(!su.portal_open) }, icon("power", 17), su.portal_open ? "Turn the portal sign-in page off" : "Turn the portal sign-in page on")),
      h("div", { class: "dv-head", style: { marginTop: "22px" } }, h("h3", { style: { margin: 0, flex: 1 } }, "Join the Public Preview by e-mail"), h("span", { class: `chip ${su.available ? "ok" : "warn"}`, id: "su-chip" }, su.available ? "Working" : "Not working yet")),
      h("p", { class: "muted" }, "A visitor types their e-mail address on the Public Preview page and is sent a link that works once for 15 minutes. They choose their own password there. Nothing secret is ever e-mailed. Each address is limited (one link every two minutes, three a day), each network address is limited, and the whole page is limited to 40 e-mails an hour."),
      !su.available ? h("div", { class: "dv-note" }, icon("info", 16), h("div", {}, "It needs: the Public Preview turned on, this switch on, the public address below, and a mail account below.")) : null,
      h("div", { class: "pv-row" }, h("label", { class: "dv-approve" }, h("input", { type: "checkbox", id: "su-on", checked: su.on, disabled: ro, onchange: (e) => suSave("/api/dev/signup/settings", { on: e.target.checked, base: null }, e.target.checked ? "Sign-up by e-mail is on." : "Sign-up by e-mail is off.") }), h("span", {}, "Let visitors join by e-mail"))),
      fld("Access lasts (hours)", ttl, "How long a visitor's own password keeps working before they need a new link. 0 means it never expires on its own."),
      h("div", { class: "pv-row" }, h("button", { class: "btn", id: "su-ttl-save", type: "button", disabled: ro, onclick: () => suSave("/api/dev/signup/settings", { on: su.on, base: null, ttl_hours: Number(ttl.value) }, "The access window was saved.") }, "Save the access window")),
      fld("This site's public address", base, "Used in the e-mailed link. It is never taken from a visitor's request."),
      h("div", { class: "pv-row" }, h("button", { class: "btn", id: "su-base-save", type: "button", disabled: ro, onclick: () => suSave("/api/dev/signup/settings", { on: su.on, base: base.value }, "The public address was saved.") }, "Save the address")),
      h("h4", { style: { margin: "18px 0 6px" } }, "Mail account"),
      h("p", { class: "hint" }, "Any mail account that can send, for example yado@yado.one. The password is kept encrypted in your vault and is never shown again."),
      fld("Mail server", host), fld("Port", port), fld("Connection", sec), fld("User name", user), fld("Password", pw), fld("Sender address", from, "Use an address on yado.one, so SPF, DKIM and DMARC match."), fld("Sender name", fromName),
      h("div", { class: "pv-row" }, h("button", { class: "btn primary", id: "su-mail-save", type: "button", disabled: ro, onclick: () => suSave("/api/dev/signup/mail", { host: host.value, port: Number(port.value) || 0, security: sec.value, user: user.value, password: pw.value, from_addr: from.value, from_name: fromName.value }, "The mail settings were saved.") }, icon("check", 17), "Save the mail settings")),
      h("div", { class: "pv-row", style: { marginTop: "10px" } }, to, h("button", { class: "btn", id: "su-test", type: "button", disabled: ro || !m.ready, onclick: async (e) => { e.currentTarget.disabled = true; try { await api("/api/dev/signup/test", { to: to.value }); toast("The test message was sent. Check the inbox (and spam).", "ok", 5000); } catch (er) { err(er); } e.currentTarget.disabled = false; } }, "Send a test message")),
      h("div", { class: "dv-head", style: { marginTop: "22px" } }, h("h3", { style: { margin: 0, flex: 1 } }, "Visitors who joined"), h("span", { class: "chip" }, String(su.count || 0))),
      members.length ? h("div", { class: "pv-visits" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "E-mail"), h("th", {}, "Joined"), h("th", { "aria-label": "Remove" }))),
        h("tbody", {}, members.map((x) => h("tr", {}, h("td", {}, x.email), h("td", {}, fmtStamp(x.at)),
          h("td", { class: "x" }, h("button", { class: "btn sm ghost", type: "button", disabled: ro, "aria-label": `Remove ${x.email}`, title: "Remove this visitor", onclick: async () => { try { await api("/api/dev/signup/remove", { id: x.id }); toast("The visitor was removed.", "ok"); await suLoad(); } catch (er) { err(er); } } }, icon("trash", 15))))))))
        : h("p", { class: "muted", style: { margin: "8px 0 0" } }, "Nobody has joined by e-mail yet."),
      h("p", { class: "hint", style: { margin: "6px 0 0" } }, su.ttl_hours ? `Removing a visitor deletes their account; they can join again with a new link. The same happens on its own after ${su.ttl_hours} hour${su.ttl_hours === 1 ? "" : "s"}.` : "Removing a visitor deletes their account; they can join again with a new link.")));
  }

  function keyCard() {
    const r = st.repo, k = r.key, ro = st.staging_mode;
    if (ro) return null;
    const body = [h("h3", {}, "GitHub connection"), h("p", { class: "lead" }, `To publish, this server needs permission to write to ${r.slug || "your GitHub repository"}. Yado One makes a key that works for that one repository only, and keeps it encrypted in your vault. You never type a GitHub password or token into Yado One.`)];
    if (!r.ssh && st.helper) body.push(h("p", { class: "muted" }, "This repository is not on github.com, so no key is needed here."));
    else if (!k) body.push(h("button", { class: "btn primary", onclick: async () => { try { await api("/api/dev/key", {}); await load(); } catch (e) { err(e); } } }, icon("key", 17), "Make the GitHub key"));
    else {
      body.push(h("div", { class: "lbl" }, "Public key"), h("div", { class: "codebox" }, k.public, h("button", { class: "btn sm ghost", "aria-label": "Copy the key", onclick: () => copyText(k.public) }, icon("copy", 15))),
        h("ol", { class: "dv-list dv-steps" }, h("li", {}, "Open ", h("a", { href: `https://github.com/${r.slug}/settings/keys/new`, target: "_blank", rel: "noopener" }, `github.com/${r.slug}/settings/keys/new`), " (you need to own the repository)."),
          h("li", {}, "Title: ", h("b", {}, "Yado One Hot Staging"), ". Paste the key above into “Key”."), h("li", {}, "Tick ", h("b", {}, "Allow write access"), ", then press Add key.")),
        h("div", { class: "row", style: { gap: "10px", flexWrap: "wrap" } },
          h("button", { class: "btn", onclick: async (ev) => { ev.currentTarget.disabled = true; try { testResult = await api("/api/dev/key/test", {}); } catch (e) { testResult = { ok: false, message: e.message }; } draw(); } }, icon("check", 17), "Check the connection"),
          h("button", { class: "btn ghost", onclick: async () => { try { await api("/api/dev/key", undefined, "DELETE"); testResult = null; await load(); } catch (e) { err(e); } } }, icon("trash", 17), "Remove the key"),
          testResult ? h("span", { class: `chip ${testResult.ok ? "ok" : "bad"}`, style: { whiteSpace: "normal" } }, icon(testResult.ok ? "check" : "alert", 14), testResult.message) : null),
        h("p", { class: "hint" }, `Fingerprint ${k.fingerprint}`));
    }
    return h("div", { class: "card" }, body);
  }

  // ---- update from this page --------------------------------------------------------------------------------------------------------------
  function updateCard() {
    const u = st.update || { can: false, why: "" }, ro = st.staging_mode;
    return h("div", { class: "card" },
      h("div", { class: "dv-head" }, h("h3", { style: { margin: 0, flex: 1 } }, "Update Yado One on this server"), st.live ? h("span", { class: "chip" }, `Now: ${st.live.short}`) : null),
      h("p", { class: "lead", style: { marginTop: "6px" } }, "The update command, without logging in to the server: Yado One gets the latest version from GitHub (git pull) and installs it. Use it when a change is on GitHub and this server has not caught up."),
      h("div", { class: "lbl" }, "The command it runs on the server"), cmdBox(),
      h("div", { class: "row", style: { gap: "12px", marginTop: "14px", alignItems: "center", flexWrap: "wrap" } },
        h("button", { class: "btn primary", disabled: !u.can || ro, title: u.why || "", onclick: updateDialog }, icon("download", 17), "Update Yado One now"),
        u.why ? h("span", { class: "hint", style: { flex: 1, minWidth: "240px" } }, u.why) : null));
  }

  function updateDialog() {
    const box = h("input", { type: "checkbox", id: "dv-upd", onchange: sync });
    const m = modal({ title: "Update Yado One on this server now?", wide: true, body: [
      h("p", { class: "muted" }, "Yado One will get the latest version from GitHub and install it, exactly as the update command does."),
      h("div", { class: "dv-note", style: { marginTop: "12px" } }, icon("alert", 16), h("div", {}, h("b", {}, "What happens. "), "The site restarts: everyone is signed out and the vault locks, so you unlock it again with the volume password. Machines that are switched off or frozen are not touched.",
        st.frozen ? h("div", { class: "hint", style: { marginTop: "4px" } }, `${st.frozen} machine${st.frozen === 1 ? " is" : "s are"} frozen. If one does not wake up after the update, start it fresh.`) : null)),
      h("label", { class: "dv-approve", for: "dv-upd" }, box, h("span", {}, "I want to update this server now"))],
      actions: [{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Update now", kind: "primary", icon: "download", disabled: true, close: false, onclick: go }] });
    function sync() { m.setActions([{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Update now", kind: "primary", icon: "download", disabled: !box.checked, close: false, onclick: go }]); }
    async function go() {
      if (!box.checked) return false;
      try { const r = await api("/api/dev/update", { approved: true }); m.close("yes"); follow("", r.job, "deploy"); } catch (e) { err(e); }
    }
  }

  // ---- the configuration file: this server's setup in one file, to carry to a new server ------------------------------------------------------------------
  let cfgNote = null;
  const b64 = (bytes) => { let t = ""; for (let i = 0; i < bytes.length; i += 0x8000) t += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000)); return btoa(t); };
  function configCard() {
    const ro = st.staging_mode, machines = (st.config && st.config.machines) || 0;
    const why = ro ? "This is the Hot Staging Zone, a preview. Saving and restoring only work on the live site." : "";
    const restoreWhy = why || (!st.helper ? "The update helper is not installed on this server yet, and restoring needs it." : machines ? `This server already has ${machines} machine${machines === 1 ? "" : "s"}. Restore onto a new server that has none.` : "");
    const n = cfgNote && cfgNote.info;
    return h("div", { class: "card", id: "dv-config" },
      h("div", { class: "dv-head" }, h("h3", { style: { margin: 0, flex: 1 } }, "Move this setup to another server")),
      h("p", { class: "lead", style: { marginTop: "6px" } }, "Save this server's setup in one file on your own computer, and restore it on a new server to make that one a copy: the people and their passwords, roles, the paired phones, the firewall, VPN and cloud hub settings, the GitHub key and the server's certificate. Machines, templates, backups and restore points are not in it."),
      h("div", { class: "row", style: { gap: "12px", marginTop: "12px", alignItems: "center", flexWrap: "wrap" } },
        h("button", { class: "btn primary", id: "dv-cfg-backup", disabled: ro, title: why, onclick: (e) => backupConfig(e.currentTarget) }, icon("download", 17), "Backup Current Config"),
        h("button", { class: "btn", id: "dv-cfg-restore", disabled: !!restoreWhy, title: restoreWhy, onclick: restoreDialog }, icon("upload", 17), "Restore Config from Backup"),
        restoreWhy && !ro ? h("span", { class: "hint", style: { flex: 1, minWidth: "240px" } }, restoreWhy) : null),
      n ? h("div", { class: `dv-note ${n.certificate ? "" : "bad"}`, id: "dv-cfg-note" }, icon(n.certificate ? "check" : "alert", 16), h("div", {},
        h("b", {}, `Saved ${cfgNote.name}. `), `${n.people} ${n.people === 1 ? "person" : "people"}, ${n.roles} role${n.roles === 1 ? "" : "s"}, ${n.phones} paired phone${n.phones === 1 ? "" : "s"}. `,
        n.certificate ? `The certificate is included${n.ca_key ? ", with its authority's key" : ""}. ${n.certificate_note || ""} ` : `The certificate is NOT included: ${n.certificate_note} Phones that check it will have to be paired again. `,
        `Keep the file safe: it can be opened only with this server's volume password.`)) : null);
  }
  async function backupConfig(btn) {
    btn.disabled = true;
    try {
      const r = await fetch("/api/dev/config/backup", { method: "POST", headers: { "X-VMOS": "1", "Content-Type": "application/json" }, body: "{}", credentials: "same-origin" });
      if (!r.ok) { let j = {}; try { j = await r.json(); } catch { /* no body */ } const e = new Error(j.error || r.statusText); e.code = j.code; throw e; }
      const info = JSON.parse(r.headers.get("X-VMOS-Config") || "{}");
      const name = (/filename="([^"]+)"/.exec(r.headers.get("Content-Disposition") || "") || [])[1] || "vmos-config.vmosconf";
      const url = URL.createObjectURL(await r.blob());
      const a = h("a", { href: url, download: name }); document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 15000);
      cfgNote = { name, info }; draw();
    } catch (e) { if (e.code === "dev-locked") gate("The Developers page locked itself. Type the admin password again."); else err(e); }
    btn.disabled = false;
  }
  function restoreDialog() {
    let token = "";
    const file = h("input", { type: "file", id: "dv-cfg-file", accept: ".vmosconf,application/octet-stream" });
    const pw = h("input", { type: "password", id: "dv-cfg-pw", autocomplete: "off", placeholder: "Volume password of the server the file came from", style: { width: "100%" } });
    const out = h("div", { id: "dv-cfg-out", style: { marginTop: "12px" } });
    const box = h("input", { type: "checkbox", id: "dv-cfg-ok", onchange: () => stage2() });
    const m = modal({ title: "Restore configuration from a file", wide: true, body: [
      h("p", { class: "muted" }, "Choose the file that Backup Current Config saved on your computer, and type the volume password of the server it came from (the file can be opened with nothing else). Nothing is changed until you have seen what is in it and agreed."),
      h("div", { class: "lbl" }, "The file"), file, h("div", { class: "lbl", style: { marginTop: "10px" } }, "Volume password of the old server"), pw, out],
      actions: [{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Open the file", kind: "primary", icon: "upload", close: false, onclick: check }] });
    async function check() {
      const f = file.files[0];
      if (!f) { toast("Choose the file first.", "error"); return false; }
      if (!pw.value) { toast("Type the volume password of the old server.", "error"); return false; }
      try {
        const r = await api("/api/dev/config/check", { file: b64(new Uint8Array(await f.arrayBuffer())), volume_password: pw.value });
        pw.value = ""; token = r.token; const s = r.summary;
        clear(out).append(h("div", { class: "dv-note", style: { marginTop: 0 } }, icon("info", 16), h("div", {},
          h("b", {}, `Saved ${fmtDate(s.made)}${s.from ? ` on ${s.from}` : ""}. `), `It holds ${s.people} ${s.people === 1 ? "person" : "people"}, ${s.roles} role${s.roles === 1 ? "" : "s"} and ${s.phones} paired phone${s.phones === 1 ? "" : "s"}. `,
          s.certificate ? "It has the server's certificate, so paired phones keep trusting this server. " : "It has no certificate: this server keeps its own, and paired phones that check the certificate must be paired again. ",
          (s.left_out.machines || s.left_out.templates) ? `The ${s.left_out.machines} machine${s.left_out.machines === 1 ? "" : "s"} and ${s.left_out.templates} template${s.left_out.templates === 1 ? "" : "s"} of that server are not in it. ` : "",
          s.roles_with_template ? `${s.roles_with_template} role${s.roles_with_template === 1 ? "" : "s"} built machines from a template: pick a template again on the Roles screen. ` : "")),
          h("div", { class: "dv-note", style: { marginTop: "10px" } }, icon("alert", 16), h("div", {}, h("b", {}, "What happens. "), "This server's own people, passwords, phones and settings are replaced by the saved ones (the current ones are kept in the vault folder). The site restarts and everyone is signed out. Then you unlock it with the OLD server's volume password, and the old server's admin password is the admin password here too.")),
          h("label", { class: "dv-approve", for: "dv-cfg-ok" }, box, h("span", {}, "Replace this server's configuration with the file's")));
        stage2();
      } catch (e) { err(e); }
      return false;
    }
    function stage2() { m.setActions([{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Replace the configuration", kind: "danger", icon: "upload", disabled: !box.checked, close: false, onclick: go }]); }
    async function go() {
      if (!box.checked || !token) return false;
      try { const r = await api("/api/dev/config/restore", { token, approved: true }); m.close("yes"); follow("", r.job, "config-write"); } catch (e) { err(e); }
      return false;
    }
  }

  // ---- the terminal ------------------------------------------------------------------------------------------------------------------------
  function termCard() {
    const t = st.term;
    if (!t) return null;
    const ro = st.staging_mode;
    const body = [h("div", { class: "dv-head" }, h("h3", { style: { margin: 0, flex: 1 } }, "Terminal on this server"), t.enabled ? h("span", { class: "chip ok" }, h("span", { class: "dot lit" }), "On") : h("span", { class: "chip" }, "Off")),
      h("p", { class: "lead", style: { marginTop: "6px" } }, "A shell on the Ubuntu host inside this page, so updates and fixes do not need a separate SSH program. It signs in as your own Ubuntu login with a key that Yado One made and keeps in its encrypted vault, and that key only works from this machine. Opening and closing it is written to the Activity log; what you type is not recorded.")];
    if (ro || !t.live) { body.push(h("div", { class: "dv-note" }, icon("info", 16), h("div", {}, t.why || "The terminal only works on the live site."))); return h("div", { class: "card" }, body); }
    if (!t.lib) { body.push(h("div", { class: "dv-note" }, icon("info", 16), h("div", {}, t.why), cmdBox())); return h("div", { class: "card" }, body); }
    if (!t.key) {
      body.push(h("button", { class: "btn primary", onclick: async () => { try { await api("/api/dev/term/key", {}); await load(); } catch (e) { err(e); } } }, icon("key", 17), "Make the terminal key"));
      return h("div", { class: "card" }, body);
    }
    termForm = termForm || { user: t.user || "", port: String(t.port) };
    const chk = t.checked, res = termResult || (chk ? { ok: chk.ok, message: chk.message } : null);
    const isSaved = () => termForm.user.trim() === (t.user || "") && String(termForm.port).trim() === String(t.port);
    const sync = () => { const s = isSaved(); saveBtn.disabled = s || !termForm.user.trim(); checkBtn.disabled = !s || !t.user; onBtn.disabled = !(chk && chk.ok) || !s; };
    const user = h("input", { class: "input", value: termForm.user, autocomplete: "off", spellcheck: "false", "aria-label": "Login name on this server", placeholder: "your Ubuntu login", oninput: (e) => { termForm.user = e.target.value; sync(); } });
    const port = h("input", { class: "input", value: termForm.port, inputmode: "numeric", autocomplete: "off", "aria-label": "SSH port", style: { maxWidth: "110px" }, oninput: (e) => { termForm.port = e.target.value; sync(); } });
    const saveBtn = h("button", { class: "btn", onclick: async () => { try { await api("/api/dev/term/login", { user: termForm.user.trim(), port: Number(termForm.port) }); termResult = null; termForm = null; await load(); } catch (e) { err(e); } } }, icon("check", 17), "Save");
    const checkBtn = h("button", { class: "btn", onclick: async (ev) => { ev.currentTarget.disabled = true; try { const r = await api("/api/dev/term/check", {}); termResult = { ok: r.ok, message: r.message }; } catch (e) { termResult = { ok: false, message: e.message }; } await load(); draw(); } }, icon("terminal", 17), "Check the connection");
    const onBtn = t.enabled ? h("button", { class: "btn", onclick: async () => { try { await api("/api/dev/term/enable", { enabled: false }); await load(); } catch (e) { err(e); } } }, icon("x", 17), "Switch the terminal off")
      : h("button", { class: "btn admin", title: "The connection has to be checked first", onclick: enableDialog }, icon("lock", 17), "Switch the terminal on");
    body.push(
      h("div", { class: "lbl", style: { marginTop: "6px" } }, "1. Add the key to your Ubuntu login (once)"),
      h("div", { class: "codebox" }, t.key.command, h("button", { class: "btn sm ghost", "aria-label": "Copy the command", onclick: () => copyText(t.key.command) }, icon("copy", 15))),
      h("p", { class: "hint", style: { overflowWrap: "anywhere" } }, "Run that on the server, signed in as the login below. The key line starts with ", h("code", {}, 'restrict,pty,from="127.0.0.1,::1"'), ": it is refused from any other computer and cannot forward ports. ", `Fingerprint ${t.key.fingerprint}.`),
      h("div", { class: "lbl" }, "2. Which login, and the SSH port"),
      h("div", { class: "row", style: { gap: "10px", flexWrap: "wrap", alignItems: "center" } }, user, h("span", { class: "muted" }, "port"), port, saveBtn),
      h("div", { class: "lbl", style: { marginTop: "14px" } }, "3. Check the connection"),
      h("div", { class: "row", style: { gap: "10px", flexWrap: "wrap", alignItems: "center" } }, checkBtn,
        res ? h("span", { class: `chip ${res.ok ? "ok" : "bad"}`, style: { whiteSpace: "normal" } }, icon(res.ok ? "check" : "alert", 14), res.message) : null),
      h("div", { class: "lbl", style: { marginTop: "14px" } }, "4. Switch it on"),
      h("div", { class: "row", style: { gap: "10px", flexWrap: "wrap", alignItems: "center" } }, onBtn,
        h("button", { class: "btn ghost", onclick: forgetKeyDialog }, icon("trash", 17), "Remove the key"),
        h("span", { class: "hint" }, "Off until you switch it on with the admin password. One terminal at a time; it closes after 15 minutes without typing.")));
    sync();
    if (t.can_open) {
      body.push(h("div", { class: "row", style: { gap: "12px", marginTop: "18px", alignItems: "center", flexWrap: "wrap" } },
        h("button", { class: "btn primary", disabled: !!term && term.state !== "closed", onclick: openTerm }, icon("terminal", 17), term && term.state !== "closed" ? "A terminal is open" : term ? "Open a new terminal" : "Open the terminal"),
        t.open && !term ? h("span", { class: "hint" }, "A terminal is already open in another window. Opening one here closes that one.") : null));
    }
    if (term) {
      const stateChip = term.state === "open" ? h("span", { class: "chip ok" }, h("span", { class: "dot lit" }), `Connected as ${term.user}`) : term.state === "closed" ? h("span", { class: "chip" }, "Closed") : h("span", { class: "chip warn" }, h("span", { class: "spin" }), "Connecting…");
      body.push(h("div", { class: "row", style: { gap: "10px", marginTop: "14px", alignItems: "center", flexWrap: "wrap" } }, stateChip,
        h("button", { class: "btn sm", onclick: closeTerm }, icon("x", 15), term.state === "closed" ? "Close this box" : "Close the terminal"),
        h("span", { class: "hint" }, "Closes by itself after 15 minutes without typing.")), termHost);
    }
    return h("div", { class: "card" }, body);
  }

  function enableDialog() {
    const pw = h("input", { class: "input", type: "password", autocomplete: "off", "aria-label": "Admin password", placeholder: "Admin password", onkeydown: (e) => { if (e.key === "Enter") { e.preventDefault(); go(); } } });
    const msg = h("div", { class: "err", role: "alert" });
    const m = modal({ title: "Switch the terminal on?", body: [
      h("p", { class: "muted" }, "Anyone who can open this page with the admin password will then be able to open a shell on this server as your login. It is switched off again whenever you change the login or the key."), pw, msg],
      actions: [{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Switch it on", kind: "primary", icon: "lock", close: false, onclick: go }] });
    setTimeout(() => pw.focus(), 50);
    async function go() {
      if (!pw.value) return false;
      try { await api("/api/dev/term/enable", { enabled: true, admin_password: pw.value }); m.close("yes"); await load(); } catch (e) { msg.textContent = e.message; pw.select(); }
    }
  }

  function forgetKeyDialog() {
    const m = modal({ title: "Remove the terminal key?", body: [h("p", { class: "muted" }, "The key is deleted from the vault and the terminal is switched off (an open terminal closes). The line you added to your Ubuntu login stays there but no longer matches anything: you can delete it from ~/.ssh/authorized_keys.")],
      actions: [{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Remove the key", kind: "danger", icon: "trash", close: false, onclick: async () => { try { await api("/api/dev/term/key", undefined, "DELETE"); termResult = null; termForm = null; m.close("yes"); await load(); } catch (e) { err(e); } } }] });
  }

  async function openTerm() {
    if (term && term.state !== "closed") return;
    if (term) closeTerm();
    try { await loadXterm(); } catch (e) { return err(e); }
    const x = new window.Terminal({ fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace', fontSize: 14, cursorBlink: true, scrollback: 5000, convertEol: false,
      theme: { background: "#000000", foreground: "#8fd3ff", cursor: "#8fd3ff", cursorAccent: "#000000", selectionBackground: "#1f5a8a" } });
    const fit = new window.FitAddon.FitAddon();
    x.loadAddon(fit);
    const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/api/dev/term/ws`);
    ws.binaryType = "arraybuffer";
    const t = term = { x, fit, ws, state: "connecting", user: "", note: "", ro: null };
    draw();
    x.open(termHost);
    try { fit.fit(); } catch { /* not laid out yet: the observer below fits it */ }
    termHost.scrollIntoView({ block: "center" });                      // xterm draws only what is on screen, and the box is far down this page
    x.focus();
    const enc = new TextEncoder(), sendSize = () => { if (ws.readyState === 1) ws.send(JSON.stringify({ t: "size", cols: x.cols, rows: x.rows })); };
    ws.onopen = sendSize;
    ws.onmessage = (e) => {
      if (typeof e.data !== "string") return x.write(new Uint8Array(e.data));
      let m; try { m = JSON.parse(e.data); } catch { return; }
      if (m.ev === "open") { t.state = "open"; t.user = m.user || ""; draw(); x.focus(); }
      else if (m.ev === "closed") { t.note = m.message || "Closed."; if (m.why === "refused") load(false, true); }
    };
    ws.onclose = () => end(t);
    ws.onerror = () => { t.note = t.note || "The connection to the terminal failed."; };
    x.onData((d) => { if (ws.readyState === 1 && t.state === "open") ws.send(enc.encode(d)); });
    x.onResize(sendSize);
    t.ro = new ResizeObserver(() => { try { fit.fit(); } catch { /* hidden */ } });
    t.ro.observe(termHost);
  }
  function end(t) {
    if (t.state === "closed") return;
    t.state = "closed";
    t.x.write(`\r\n\x1b[90m[${t.note || "The connection closed."}]\x1b[0m\r\n`);
    if (!dead) { draw(); load(false, true); }
  }
  function closeTerm() {
    const t = term; if (!t) return;
    term = null;
    try { t.ro && t.ro.disconnect(); t.ws.onclose = null; t.ws.close(); t.x.dispose(); } catch { /* already gone */ }
    clear(termHost);
    if (!dead) { draw(); load(false, true); }
  }

  function progressCard() {
    const d = st.deploy;
    if (!d || d.state === "idle" || !d.job) return null;
    const recent = d.state === "running" || (d.finished && Date.now() / 1000 - d.finished < (d.state === "failed" ? 86400 : 600));
    if (!recent) return null;
    const label = d.action === "deploy" ? "Updating the live site" : d.action === "clone" ? "Copying the live site into the Hot Staging Zone" : d.action === "reject" ? "Throwing away the rejected changes" : d.action === "forget-version" ? "Deleting an old version" : d.action === "update-staging" ? "Updating the Hot Staging Zone" : d.action === "config-write" ? "Restoring the saved configuration" : d.action === "config-read" ? "Reading the certificate" : "Hot Staging Zone";
    return h("div", { class: `card dv-progress ${d.state}` }, h("div", { class: "dv-head" }, h("h3", { style: { margin: 0, flex: 1 } }, label),
      d.state === "running" ? h("span", { class: "chip warn" }, h("span", { class: "spin" }), "Working") : d.state === "done" ? h("span", { class: "chip ok" }, icon("check", 14), "Done") : h("span", { class: "chip bad" }, icon("alert", 14), "Did not finish")),
      h("ol", { class: "dv-steps2" }, d.steps.map((s) => h("li", { class: s.state }, h("span", { class: "dv-mark" }, s.state === "done" ? icon("check", 14) : s.state === "failed" ? icon("x", 14) : s.state === "running" ? h("span", { class: "spin" }) : null), s.title))),
      d.message ? h("p", { class: d.state === "failed" ? "err" : "muted", style: { marginTop: "10px" } }, d.message) : null,
      d.state === "failed" ? h("button", { class: "btn sm", onclick: showLog }, icon("list", 15), "Show the details") : null);
  }

  async function showLog() {
    try { const d = await api("/api/dev/deploy"); modal({ title: "What the helper did", wide: true, body: h("pre", { class: "dv-log" }, d.log || "(nothing was written)"), actions: [{ label: "Close", kind: "primary", value: "ok" }] }); } catch (e) { err(e); }
  }

  function draw() {
    if (dead || !st) return;
    const ro = st.staging_mode;
    clear(el).append(
      h("div", { class: "page-head" }, h("div", { style: { flex: 1 } }, h("h1", {}, "Developers"),
        h("p", {}, "Try changes in the Hot Staging Zone first, publish them to GitHub when you are happy, and go back to an earlier version if something goes wrong.")),
      h("div", { class: "dv-head-actions" },
        h("a", { class: "btn dv-scrum", href: "/scrum", target: "_blank", rel: "noopener", title: "Opens the Smart SCRUM board — the living record of the build — in a new tab" }, icon("list", 17), "Smart SCRUM Board"),
        h("div", { class: "dv-head-btns" },
          h("button", { class: "btn", disabled: refreshing || ro, onclick: refresh }, icon("refresh", 17), "Refresh"), h("button", { class: "btn ghost", onclick: leave }, icon("lock", 17), "Lock this page")))),
      ro ? h("div", { class: "dv-note" }, icon("info", 16), h("div", {}, h("b", {}, "You are looking at the Hot Staging Zone. "), "Publishing and going back only work on the live site. This is how the page will look there.")) : null,
      st.github.error && !ro ? h("div", { class: "dv-note bad" }, icon("alert", 16), h("div", {}, st.github.error)) : null,
      st.blockers.length && !ro ? h("div", { class: "dv-note" }, icon("alert", 16), h("div", {}, st.blockers.join(" "), " Publishing and going back wait until then.",
        (st.running || []).length ? h("div", { style: { marginTop: "10px" } }, h("button", { class: "btn", disabled: stopping, onclick: stopRunning }, icon("power", 17), stopping ? "Shutting down…" : `Shut down ${st.running.length === 1 ? "this machine" : `these ${st.running.length} machines`}`)) : null)) : null,
      h("div", { class: "dv-livebar" }, h("span", { class: "chip ok" }, "Live site"), st.live ? h("span", {}, `${st.live.short} · ${st.live.subject || "—"}`) : h("span", { class: "muted" }, "version not recorded yet"),
        st.github.at ? h("span", { class: "hint" }, `GitHub checked ${fmtDate(st.github.at)}`) : null),
      termCard(), progressCard(), updateCard(), changesCard(), stagingCard(), pvHost, suHost, configCard(), vidHost, rolesSection(), historyCard(), keyCard(), totpSection(), pwSection());
    if (!pv && !pvLoading) pvLoad();
    if (!su && !suLoading) suLoad();
    if (!vid && !vidLoading) vidLoad();
    if (term && term.state !== "closed") requestAnimationFrame(() => { try { term.fit.fit(); } catch { /* hidden */ } });
  }

  async function refresh() {
    refreshing = true; draw();
    await load(true);
  }
  async function leave() { try { await api("/api/dev/leave", {}); } catch { /* ignore */ } closeTerm(); gate("The Developers page is locked again."); }

  // ---- following an update: the site restarts in the middle of it, so this must cope with the site going away and coming back --------------------------------------
  // `job` is the helper's number for what was asked (so an older, finished job is never mistaken for this one).
  const restartAction = (a) => a === "deploy" || a === "config-write";   // these restart the live site, so the person must sign in again afterwards
  function follow(expect, job, action) {
    const act = action || (st && st.deploy && st.deploy.action) || "deploy";
    watch = { expect, job: job || "", since: Date.now(), seen: false, installing: false, down: false, action: act };
    if (!st) return;
    st.deploy = { ...st.deploy, state: "running", action: act, job: job || st.deploy.job || "pending", steps: st.deploy.steps || [], message: st.deploy.steps && st.deploy.steps.length ? "" : "Starting…" };
    draw();
    clearInterval(timer);
    timer = setInterval(tick, 1200);
    setTimeout(tick, 400);
  }
  async function tick() {
    if (!watch) return clearInterval(timer);
    let s;
    try { s = await fetch("/api/dev/deploy-status", { cache: "no-store", credentials: "same-origin" }).then((r) => r.json()); }
    catch {
      if (watch.installing) watch.down = true;                                  // the restart has begun: the site went away mid-install
      if (st) { st.deploy.message = "The site is restarting…"; draw(); }
      return;
    }
    // The site went away during the restart and is answering again: the update is applied (and the helper may have been stopped by
    // its own restart before it could write "done"). Either way, take the administrator to the sign-in screen, never sit forever.
    if (watch.down && restartAction(watch.action)) return backToSignin(watch.action);
    if (!s || !s.state) return;
    const mine = !watch.job || s.job === watch.job;
    if (mine) watch.seen = true;
    if (mine && restartAction(watch.action) && (s.step >= 4 || /^Installing/.test(((s.steps || [])[4] || {}).title || ""))) {
      watch.installing = true;                                                  // reached the install step; a restart is expected from here on
      if (s.state === "running" && s.updated && Date.now() / 1000 - s.updated > 45) return backToSignin(watch.action);   // stuck at install with no progress (the restart stopped the helper): move on
    }
    if (!mine || s.state === "running") {
      if (!mine && Date.now() - watch.since > 60000) return finish({ state: "failed", message: "The update helper did not start. On the server, check it with: systemctl status vmos-devops.path" });
      if (mine && st) { Object.assign(st.deploy, { state: "running", action: s.action || st.deploy.action, steps: s.steps || st.deploy.steps, message: s.message || "" }); draw(); }
      return;
    }
    finish(s);
  }
  // The live site restarted during a deploy (or a config restore), so this browser is signed out: show the done state briefly, then reload to the sign-in / unlock screen.
  function backToSignin(action) {
    clearInterval(timer); timer = null; watch = null;
    const msg = action === "config-write" ? "The configuration is restored. Unlock Yado One with the old server's volume password." : "The live site was updated. Unlock it again to sign in.";
    if (st) { Object.assign(st.deploy, { state: "done", message: "Update finished — taking you to the sign-in screen…" }); draw(); }
    toast(msg, "ok", 6000);
    setTimeout(() => location.reload(), 1500);
  }
  async function finish(s) {
    clearInterval(timer); timer = null; watch = null;
    if (s.state === "done" && s.action === "deploy") {
      if (st) { Object.assign(st.deploy, s, { job: s.job || "x" }); draw(); }
      toast("The live site was updated. Unlock it again with the volume password.", "ok", 7000);
      setTimeout(() => location.reload(), 2500);
      return;
    }
    if (s.state === "done" && s.action === "config-write") {
      if (st) { Object.assign(st.deploy, s, { job: s.job || "x" }); draw(); }
      toast("The configuration is restored. Unlock Yado One with the old server's volume password.", "ok", 7000);
      setTimeout(() => location.reload(), 2500);
      return;
    }
    await load(s.action === "update-staging");                 // after an update of the Hot Staging Zone, ask GitHub again so that the page knows what the zone now shows
    if (st) { Object.assign(st.deploy, s, { job: s.job || st.deploy.job || "x" }); draw(); }
    toast(s.message || (s.state === "done" ? "Done." : "That did not finish."), s.state === "done" ? "ok" : "error", 6000);
  }

  // ---- start ---------------------------------------------------------------------------------------------------------------------------------------------
  clear(el).append(h("div", { class: "row muted" }, h("span", { class: "spin" }), "Opening…"));
  api("/api/dev/gate").then((g) => (g.open ? load() : gate())).catch(err);
  const poll = setInterval(() => { if (!dead && st && !watch && !term && !document.hidden && !document.querySelector("dialog[open]") && !editing(el)) { load(false, true); pvLoad(true); suLoad(); } }, 30000);
  return { el, destroy() { dead = true; clearInterval(timer); clearInterval(poll); clearTimeout(pvTimer); closeTerm(); rolesView && rolesView.destroy && rolesView.destroy(); } };
}
