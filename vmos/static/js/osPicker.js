// "Download an operating system": live catalog -> family -> version -> edition.
import { api, bus, mode } from "./api.js";
import { h, icon, fmtBytes, clear } from "./dom.js";
import { recoveryBox } from "./views/common.js";

const POLL_MS = 1200;

/** Returns { el, ok } and keeps itself fresh. `st` is the New-machine dialog's state; redraw() repaints the step, refresh() only re-evaluates the Continue button. */
export function osPicker(st, { redraw, refresh, alive }) {
  const o = (st.os ||= { cat: null, fam: null, ver: null, entry: null, url: "", sha: "", err: "", timer: null });
  if (!o.cat && !o.timer) load();

  async function load(refresh = false) {
    try { o.cat = await api("/api/catalog" + (refresh ? "?refresh=1" : "")); o.err = ""; }
    catch (e) { o.err = e.message; }
    clearTimeout(o.timer); o.timer = null;
    if (alive() && st.source === "online" && o.cat && o.cat.scanning) o.timer = setTimeout(() => { o.timer = null; load(); }, POLL_MS);
    if (alive() && st.step === 0) redraw();                    // the list of systems is only on the first step: a repaint of a later step would rebuild the form under the person's hands
  }

  const cat = o.cat, pvw = mode.preview;            // pvw: a Public Preview visitor. The server says why an entry is not for them (e.no), which need a network (e.net), and which may be looked through but not run here (e.block)
  let fams = cat ? cat.families : [];
  if (pvw && cat) fams = [...fams].sort((a, b) => (b.id === "windows") - (a.id === "windows"));   // Windows first in the Preview, so visitors see Yado One is not Linux-only
  let verLbl, edLbl;                                                                              // scroll targets: after a visitor picks a base system we bring the version step into view
  const shut = (id) => pvw && (cat.entries[id] || []).length > 0 && cat.entries[id].every((e) => e.no);
  const el = h("div", { class: "stack", style: { marginTop: "16px", gap: "14px" } });

  if (!cat) {
    el.append(h("div", { class: "row", style: { gap: "10px" } }, o.err ? icon("alert", 18) : h("span", { class: "spin" }), h("span", { class: o.err ? "err" : "muted" }, o.err || "Looking up what's available online…")),
      o.err ? h("button", { class: "btn", onclick: () => load(true) }, icon("refresh", 16), "Try again") : null);
    return { el, ok: false };
  }

  const allFailed = !cat.scanning && fams.length && fams.filter((f) => f.id !== "windows").every((f) => f.status === "error");
  el.append(h("div", { class: "row", style: { gap: "10px" } }, h("div", { class: "lbl", style: { flex: 1 } }, "1. Pick a system"),
    cat.scanning ? h("span", { class: "hint row", style: { gap: "8px" } }, h("span", { class: "spin" }), "Scanning vendors' download sites…") : null,
    h("button", { class: "btn sm", onclick: () => load(true), "aria-label": "Scan again", title: "Scan the vendors' sites again" }, icon("refresh", 15), "Rescan")));
  if (allFailed) el.append(h("div", { class: "err" }, "None of the download sites could be reached from this computer. Check that it is online, then press Rescan. ", h("span", { class: "hint" }, fams.find((f) => f.status === "error").error)));

  el.append(h("div", { class: "osgrid" }, fams.map((f) => {
    const sel = o.fam === f.id, ready = f.status === "ok", bad = f.status === "error";
    return h("button", { class: `osfam ${sel ? "sel" : ""} ${bad ? "bad" : ""}`, "aria-pressed": sel ? "true" : "false", disabled: ((f.status === "loading" || f.status === "idle") && !f.count) || shut(f.id),
      title: bad ? f.error : shut(f.id) ? cat.entries[f.id][0].no : f.note || f.blurb, onclick: () => { if (bad) return load(true); if (o.fam !== f.id) Object.assign(o, { fam: f.id, ver: null, entry: null, url: "" }); o.scroll = "ver"; redraw(); } },
      h("b", {}, f.label), h("span", { class: "d" }, f.blurb),
      h("span", { class: "st" }, shut(f.id) ? "not in the Public Preview" : f.status === "loading" || f.status === "idle" ? [h("span", { class: "spin" }), " scanning"] : ready ? [`${f.count} choice${f.count === 1 ? "" : "s"}`, f.refreshing ? [" · ", h("span", { class: "spin" }), " refreshing"] : f.note ? [" · ", icon("alert", 12), " old list"] : ""] : [icon("alert", 13), " unavailable – tap to retry"]));
  }), pvw ? null : h("button", { class: `osfam ${o.fam === "custom" ? "sel" : ""}`, "aria-pressed": o.fam === "custom" ? "true" : "false", onclick: () => { Object.assign(o, { fam: "custom", ver: null, entry: null }); redraw(); } },
    h("b", {}, "Something else"), h("span", { class: "d" }, "Paste the address of any installer you trust."), h("span", { class: "st" }, "your own link"))));

  const failed = fams.find((f) => f.id === o.fam && f.status === "error");
  if (failed) el.append(h("div", { class: "err" }, `${failed.label} could not be loaded: ${failed.error}`));

  // ---- custom link
  const customOk = () => /^https:\/\/\S+$/.test(o.url) && (!o.sha || /^[0-9a-fA-F]{64}$/.test(o.sha));
  const syncCustom = () => refresh(customOk());
  if (o.fam === "custom") {
    el.append(h("div", { class: "lbl" }, "2. Paste the installer's address"),
      h("div", { class: "field" }, h("input", { class: "input", type: "url", placeholder: "https://example.com/installer.iso", value: o.url, "aria-label": "Installer address", oninput: (e) => { o.url = e.target.value.trim(); syncCustom(); } })),
      h("div", { class: "field" }, h("label", {}, "Checksum ", h("span", { class: "hint" }, "(optional SHA-256, 64 characters, from the publisher)")),
        h("input", { class: "input mono", placeholder: "paste it here to verify the download", value: o.sha, oninput: (e) => { o.sha = e.target.value.trim(); syncCustom(); } })),
      h("p", { class: "hint" }, "Only https:// links work. Without a checksum Yado One cannot tell whether the file is the one the publisher intended."));
    o.entry = { id: "custom", family: "custom", custom: true };
    return { el, ok: customOk() };
  }

  // ---- versions and editions
  const list = (cat.entries[o.fam] || []);
  if (o.fam && list.length) {
    const versions = [...new Set(list.map((e) => e.version))];
    verLbl = h("div", { class: "lbl" }, "2. Which version?");
    el.append(verLbl,
      h("div", { class: "chips", role: "radiogroup", "aria-label": "Version" }, versions.map((v) => h("button", { class: `vchip ${o.ver === v ? "sel" : ""}`, role: "radio", "aria-checked": o.ver === v ? "true" : "false",
        onclick: () => { Object.assign(o, { ver: v, entry: null }); o.scroll = "ed"; redraw(); } }, v))));
    if (o.ver) {
      edLbl = h("div", { class: "lbl" }, "3. Which edition?");
      el.append(edLbl,
        h("div", { class: "choice", role: "radiogroup" }, list.filter((e) => e.version === o.ver).map((e) => h("button", { class: "opt", role: "radio", "aria-checked": o.entry?.id === e.id ? "true" : "false", disabled: !!e.no,
          onclick: () => { o.entry = e; redraw(); } }, h("span", { class: "ico" }, icon(e.guided ? "monitor" : "disc", 22)),
          h("span", {}, h("b", {}, e.edition), h("span", { class: "d" }, [e.size ? fmtBytes(e.size) + " · " : "", e.sha256 || e.sha_url ? "download is checked against the publisher's checksum" : e.guided ? "downloaded from Microsoft" : "no checksum published", e.block ? ` · ${e.block}` : e.no ? ` · ${e.no}` : e.net ? " · its installer needs a network, which a Preview machine does not have: it starts, but cannot finish installing. Pick a live or full one to see it work" : ""].join("")))))));
    }
  }
  if (o.entry && o.entry.block) el.append(h("div", { class: "oswarn", role: "note" }, icon("alert", 16), h("span", {}, o.entry.block)));   // selectable (so visitors see it), but the download step will refuse it

  // ---- Microsoft's guided download (admins only: a Preview visitor never pastes a Microsoft link; Windows is blocked at the download step)
  if (o.entry && o.entry.guided && !pvw) {
    const e = o.entry;
    el.append(h("div", { class: "guide" }, h("b", {}, "Microsoft hands out its download links one visit at a time, so this part is a quick three clicks:"),
      h("ol", {}, h("li", {}, h("a", { href: e.info_url, target: "_blank", rel: "noopener noreferrer" }, "Open Microsoft's download page"), " (opens in a new tab)."),
        h("li", {}, "Choose the edition and language, then press the download button so the link appears."),
        h("li", {}, "Right-click the download button, choose “Copy link address”, and paste it below. The link works for 24 hours.")),
      h("div", { class: "field" }, h("input", { class: "input", type: "url", placeholder: "https://software.download.prss.microsoft.com/…", value: o.url, "aria-label": "Microsoft download link", oninput: (ev) => { o.url = ev.target.value.trim(); sync(); } })),
      e.notes ? h("p", { class: "hint", style: { marginTop: "8px" } }, icon("info", 14), " ", e.notes) : null));
  } else if (o.entry && o.entry.notes) el.append(h("p", { class: "hint" }, icon("info", 14), " ", o.entry.notes));

  const ok = () => !!o.entry && !o.entry.no && (pvw || !o.entry.guided || /^https:\/\/\S+$/.test(o.url));   // a visitor needs no Microsoft link: they go through to the download step, which shows the Windows warning
  function sync() { refresh(ok()); }
  if (o.scroll) {                                                           // after a base system (or version) is picked, bring the next step into view so the person is not left at the top wondering what to do
    const target = o.scroll === "ed" ? edLbl : verLbl;
    o.scroll = null;
    if (target) requestAnimationFrame(() => { try { target.scrollIntoView({ behavior: "smooth", block: "start" }); } catch { /* older browsers */ } });
  }
  return { el, ok: ok() };
}

/** The progress cards shown at the top of the Machines page. */
export function downloadsPanel({ onDone }) {
  const el = h("div", { class: "stack dlpanel", style: { gap: "10px", marginBottom: "16px" } });
  let timer = null, dead = false, seenDone = new Set();
  async function tick() {
    clearTimeout(timer);
    let jobs = [];
    try { jobs = (await api("/api/downloads")).jobs; } catch { /* the lock screen handles auth */ }
    if (dead) return;
    clear(el);
    for (const j of jobs) {
      const pct = j.total ? Math.min(100, Math.round((j.got / j.total) * 100)) : 0, run = ["queued", "waiting", "preparing", "downloading", "verifying", "sealing"].includes(j.state);
      const label = { queued: `Waiting for a free download slot${j.queue_pos ? ` (number ${j.queue_pos} in line)` : ""}…`, waiting: "Waiting for disk space that another download is using…", preparing: "Getting ready…", downloading: j.total ? `Downloading ${fmtBytes(j.got)} of ${fmtBytes(j.total)}${j.speed ? ` · ${fmtBytes(j.speed)}/s` : ""}` : `Downloading ${fmtBytes(j.got)}`,
        verifying: "Checking the file against the publisher's checksum…", sealing: "Sealing it into your encrypted vault…",
        done: (j.vm_id ? mode.preview ? "Ready. The downloaded installer file has been deleted. The copy inside your machine is deleted with it when its time is over." : "Ready. The installer file has been deleted; the sealed copy lives only inside the vault." : "Saved to your image library.") + ` Downloaded ${fmtBytes(j.got)}${j.sha256 ? ` · SHA-256 ${j.sha256.slice(0, 12)}…` : ""}.` + (j.warning ? " Note: " + j.warning : ""), error: j.error, cancelled: "Cancelled." }[j.state];
      el.append(h("div", { class: `card dl ${j.state}` }, h("div", { class: "row", style: { gap: "12px", flexWrap: "nowrap" } },
        h("span", { class: "ico" }, run ? h("span", { class: "spin" }) : icon(j.state === "done" ? "check" : "alert", 20)),
        h("div", { style: { flex: 1, minWidth: 0 } }, h("b", {}, j.name), h("span", { class: "hint" }, "  " + j.title + (j.visitor ? ` · for the visitor ${j.visitor}` : "")), h("div", { class: j.state === "error" ? "err" : "hint" }, label),
          run ? h("div", { class: `meter ${["sealing", "verifying"].includes(j.state) ? "ok" : ""}`, role: "progressbar", "aria-valuenow": pct, "aria-valuemin": 0, "aria-valuemax": 100 }, h("i", { style: { width: `${["queued", "waiting"].includes(j.state) ? 0 : j.state === "downloading" ? pct : 100}%` } })) : null,
          j.recovery_code ? recoveryBox(j.recovery_code) : null),
        run ? h("button", { class: "btn sm", onclick: async () => { await api(`/api/downloads/${j.id}/cancel`, {}); tick(); } }, "Cancel")
          : h("button", { class: "btn sm", onclick: async () => { await api(`/api/downloads/${j.id}`, undefined, "DELETE"); tick(); } }, "Dismiss"))));
      if (j.state === "done" && j.vm_id && !seenDone.has(j.id)) { seenDone.add(j.id); onDone(j); }
    }
    timer = setTimeout(tick, jobs.some((j) => ["queued", "waiting", "preparing", "downloading", "verifying", "sealing"].includes(j.state)) ? 1000 : 4000);
  }
  bus.addEventListener("downloads", tick);
  tick();
  return { el, destroy() { dead = true; clearTimeout(timer); bus.removeEventListener("downloads", tick); } };
}
