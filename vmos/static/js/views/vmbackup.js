// VM Backups & Disaster Recovery: full, incremental, differential and "new full" backups of whole machines -- compressed, encrypted under the volume
// password, and kept on whichever Storage pools, NAS or cloud connections are turned on below. A restore can overwrite a machine as it is, or create a
// new one, so a backup is also how a machine gets to a different server (restore the server's own Backup/Restore Config there first, then this).
import { h, icon, clear, toast, modal, askAdmin, confirmDialog, ago, fmtBytes, copyText } from "../dom.js";
import { api } from "../api.js";
import { go } from "../nav.js";
import { note, chip, field } from "./storui.js";
import { withAdmin } from "../actions.js";
import { refreshExtra } from "../store.js";

const qs = (o) => Object.entries(o).filter(([, v]) => v !== undefined && v !== "").map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join("&");
const joinPath = (dir, name) => (dir === "/" ? "" : dir) + "/" + name;
// A backup point's own moment, as a plain calendar date and clock time (the same convention other pages use for a fixed moment) -- ago() alone
// ("35 min ago") says how long ago but not which day, which matters once there is more than a day or two of backups to tell apart.
const fmtDate = (ts) => (ts ? new Date(ts * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "–");

// A backup point's own time, formatted the one way it shows up everywhere: in its folder name at the destination (server-side, vmbackup.py's own
// point_timestamp) and in the name a restore suggests by default, below -- so the two read as the same moment at a glance.
function fmtPointStamp(t) {
  const d = new Date(t * 1000), pad = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}_${pad(d.getHours())}-${pad(d.getMinutes())}-${pad(d.getSeconds())}`;
}
// The name a restore suggests by default: the machine's own name plus the backup's own moment, trimmed so it always fits the 60-character limit
// a machine's name has everywhere else, the same way vmbackupsvc.py's own fallback does.
function fmtRestoreName(name, t) {
  const stamp = fmtPointStamp(t);
  return `${(name || "Machine").slice(0, 59 - stamp.length)}_${stamp}`;
}

const FILENAME_UNSAFE_RE = /[^A-Za-z0-9._-]+/g;
const safeFileName = (s, max = 60) => (String(s || "").trim().replace(FILENAME_UNSAFE_RE, "_").replace(/^_+|_+$/g, "") || "file").slice(0, max);
// The suggested name for a "Download selected" zip: the machine, the backup's own moment, and -- when exactly one item was picked -- that
// item's own name, its extension dropped (the zip's own .zip extension replaces it): "notepad.exe" from "Preview"'s backup suggests
// "Preview_2026-12-23_13-46-05_notepad.zip" rather than the meaningless "selected-files.zip". Several items picked at once get a plain
// "_files.zip" tail instead, since no single name would describe the lot of them.
function zipFileName(machineName, pointTime, items) {
  const base = `${safeFileName(machineName)}_${fmtPointStamp(pointTime)}`;
  if (items.length === 1) {
    const leaf = (items[0].path.split("/").pop() || "file").replace(/\.[^.]+$/, "");
    return `${base}_${safeFileName(leaf)}.zip`;
  }
  return `${base}_files.zip`;
}

const TYPE_HELP = {
  full: ["Full", "Every bit of the machine's disks, kept on its own. The slowest and biggest backup, but the only kind a restore can start from."],
  incremental: ["Incremental", "Only what changed since the last backup of any kind. Small and quick, but restoring a later one means replaying the full backup and every incremental after it, in order."],
  differential: ["Differential", "Everything that has changed since the last full backup. Grows bigger over time than an incremental, but a restore only ever needs the full backup plus the single latest differential."],
};
const typeChip = (t) => chip((TYPE_HELP[t] || [t])[0], t === "full" ? "lit" : "", (TYPE_HELP[t] || ["", ""])[1]);

const DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
function describeSchedule(s) {
  if (!s.on) return "Not scheduled -- only when you press “Back up now”";
  const when = s.every === "day" ? "Every day" : s.every === "week" ? `Every ${DAYS[s.day]}` : `On day ${s.day} of every month`;
  return `${when} at ${s.time} (${s.tz || "UTC"})`;
}

// A schedule's editing controls, bound to (and mutating) `sch` in place, shared by the manual Plan card and the guided setup wizard. `tzInfo`
// ({zones, system}) is the page's own /api/vmbackup load's "timezones": every zone name this server's copy of the IANA database has, and which
// one this server's own clock happens to be set to -- offered as a clearly-labelled starting point, never assumed silently (the schedule's own
// "tz" is what actually governs when it fires, wherever this server is or later moves to).
function scheduleEditor(sch, tzInfo) {
  const schedOn = h("input", { type: "checkbox", checked: sch.on });
  const schedEvery = h("select", { class: "input", "aria-label": "How often" },
    [["day", "Every day"], ["week", "Every week"], ["month", "Every month"]].map(([k, t]) => h("option", { value: k, selected: k === sch.every }, t)));
  const schedDayWeek = h("select", { class: "input", "aria-label": "Day of the week" },
    DAYS.map((d, i) => h("option", { value: i, selected: i === (sch.every === "week" ? sch.day : 5) }, d)));
  const schedDayMonth = h("input", { class: "input", type: "number", min: 1, max: 28, value: sch.every === "month" ? sch.day : 1, style: { width: "70px" }, "aria-label": "Day of the month" });
  const schedTime = h("input", { class: "input", type: "time", value: sch.time, "aria-label": "Time" });
  const sysTz = (tzInfo && tzInfo.system) || "UTC";
  const zones = (tzInfo && tzInfo.zones && tzInfo.zones.length) ? tzInfo.zones : [sch.tz || sysTz];
  const curTz = sch.tz && zones.includes(sch.tz) ? sch.tz : (zones.includes(sysTz) ? sysTz : zones[0]);
  const schedTz = h("select", { class: "input", "aria-label": "Time zone" },
    zones.map((z) => h("option", { value: z, selected: z === curTz }, z === sysTz ? `${z} (this server's own)` : z)));
  const schedDesc = h("span", { class: "muted" }, describeSchedule(sch));
  const controls = [schedEvery, schedDayWeek, schedDayMonth, schedTime, schedTz];

  const shape = () => { schedDayWeek.style.display = schedEvery.value === "week" ? "" : "none"; schedDayMonth.style.display = schedEvery.value === "month" ? "" : "none"; };
  const refresh = () => {
    sch.on = schedOn.checked; sch.every = schedEvery.value; sch.time = schedTime.value; sch.tz = schedTz.value;
    sch.day = +(schedEvery.value === "month" ? schedDayMonth.value : schedDayWeek.value);
    schedDesc.textContent = describeSchedule(sch);
    controls.forEach((c) => { c.disabled = !sch.on; });
  };
  schedOn.onchange = refresh;
  schedEvery.onchange = () => { shape(); refresh(); };
  schedDayWeek.onchange = schedTime.onchange = schedTz.onchange = refresh;
  schedDayMonth.oninput = refresh;
  shape(); refresh();

  return { toggle: schedOn, row: h("div", { class: "stack", style: { gap: "8px" } },
    h("div", { class: "row", style: { gap: "10px", alignItems: "center", flexWrap: "wrap" } }, schedEvery, schedDayWeek, schedDayMonth, h("span", { class: "muted" }, "at"), schedTime, schedDesc),
    h("div", { class: "row", style: { gap: "8px", alignItems: "center", flexWrap: "wrap" } }, h("span", { class: "muted" }, "Time zone"), schedTz)) };
}

// A small step-by-step wizard inside a modal. steps: [{heading, text?, build(): Node, validate()?: "" | message, finishLabel?, finishIcon?, onFinish()?: Promise<bool>}].
// Any step but the last just moves on past validate(); the last step's "Finish" button calls onFinish(), which must return true to close the wizard.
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
      err ? note("bad", err) : null);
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

export function mount() {
  const el = h("div", { class: "stack dir", style: { gap: "20px" } });
  let v = null, timer = null, dead = false, busy = false, again = false, sig = "";
  const seenJobs = new Set();                                    // finished backups already announced, so each is announced once
  // This server's own configuration backup and its monthly archive: each loads and polls itself, independent of the machine-backup overview
  // this page otherwise polls below, so they are built once here rather than recreated (and re-fetched) on every draw().
  const sysBackupEl = sysBackupCard();
  const sysArchiveEl = archiveSystemCard(() => dead);

  const changing = async (why, fn) => {
    const pw = await askAdmin(why);
    if (pw == null) return null;
    try { return await fn(pw); } catch (e) { toast(e.message, "error"); return null; }
  };
  const ctx = { get v() { return v; }, changing, reload: () => load(true) };

  async function load(force) {
    if (dead) return;
    if (busy) { again = again || !!force; return; }
    busy = true;
    try {
      const s = await api("/api/vmbackup");
      const k = JSON.stringify(s);
      v = s;
      const fresh = (s.jobs || []).filter((j) => j.status !== "running" && j.status !== "cancelling" && !seenJobs.has(j.id));
      fresh.forEach((j) => seenJobs.add(j.id));
      for (const j of fresh) {
        if (j.status === "done") toast(`${TYPE_HELP[j.type] ? TYPE_HELP[j.type][0] : j.type} backup of ${j.vm_name} finished.`, "ok");
        else if (j.status === "cancelled") toast(`Backup of ${j.vm_name} was cancelled. What it had already written there is deleted.`, "info", 7000);
        else toast(`${j.vm_name}: ${j.error}`, "error");
      }
      if (force || k !== sig || fresh.length) { sig = k; draw(); }
    } catch (e) { if (!v) clear(el).append(note("bad", e.message)); } finally { busy = false; }
    clearTimeout(timer);
    if (again) { again = false; return load(true); }
    if (!dead) timer = setTimeout(() => load(), v && (v.jobs || []).some((j) => j.status === "running" || j.status === "cancelling") ? 1500 : 5000);
  }

  function draw() {
    if (!v) return;
    const realDests = v.destinations.filter((d) => d.id !== "system");
    // Every machine worth a card: the plan's own list, first and in its own order, plus any machine that has backups at some destination but
    // has since dropped out of the plan (or was never re-added after a restore) -- its history must not go dark just because the plan moved on.
    const shown = [...v.plan.machines, ...(v.backed_up || []).filter((vid) => !v.plan.machines.includes(vid))];
    clear(el).append(head(),
      h("p", { class: "muted", style: { margin: 0 } }, "Back up whole machines -- compressed and encrypted -- to any of your destinations below, whenever you like. A restore can overwrite a machine as it is, or bring it back as a new one, on this server or another."),
      !v.ready ? note("warn", h("b", {}, "No backup destination is turned on yet. "), "Turn on at least one destination below before you can back up a machine.",
        !realDests.length ? h("div", { style: { marginTop: "8px" } }, h("button", { class: "btn sm", type: "button", onclick: () => go("storage") }, icon("drive", 14), "Add a pool, NAS or cloud connection on Storage first")) : null) : null,
      h("div", { class: "row", style: { gap: "10px", flexWrap: "wrap" } },
        h("button", { class: "btn", type: "button", onclick: () => setupWizard(ctx, v) }, icon("spark", 16), "Guided setup…"),
        shown.length ? h("button", { class: "btn ghost", type: "button", onclick: () => restoreWizard(ctx, v) }, icon("spark", 16), "Guided restore…") : null,
        v.plan.machines.length ? h("button", { class: "btn ghost", type: "button", onclick: () => searchDialog(ctx, v) }, icon("search", 16), "Find a file…") : null),
      destCard(ctx, v), plansCard(ctx, v),
      shown.length ? h("div", { class: "stack", style: { gap: "12px" } }, shown.map((vid) => machineCard(ctx, v, vid, v.plan.machines.includes(vid)))) :
        h("div", { class: "card muted" }, v.ready ? "Add a machine to the plan above to start backing it up." : "Turn on a destination above to start backing machines up."),
      sysBackupEl, sysArchiveEl);
  }
  const head = () => h("div", { class: "dir-head" }, h("div", {}, h("h1", {}, "Backup and Disaster Recovery"),
    h("p", { class: "muted" }, "Everything this server protects against loss, in one place: whole machines below, and this server's own configuration and secrets further down.")));

  clear(el).append(h("div", { class: "row muted" }, h("span", { class: "spin" }), "Looking at your backups…"));
  load(true);
  return { el, update() { /* the page polls on its own */ }, destroy() { dead = true; clearTimeout(timer); } };
}

// ---- destinations ---------------------------------------------------------------------------------------------------------------------------------
function destCard(ctx, v) {
  return h("div", { class: "card stack", style: { gap: "10px" } },
    h("b", {}, "Destinations"),
    h("p", { class: "muted", style: { margin: 0 } }, "A destination off this server (a NAS or cloud connection) protects your machines if this server itself is lost, stolen or damaged; the server's own drive does not."),
    v.destinations.length ? h("div", { class: "stack", style: { gap: "6px" } }, v.destinations.map((d) => h("label", { class: "row", style: { gap: "10px", alignItems: "center", cursor: d.eligible ? "pointer" : "default" } },
      h("input", { type: "checkbox", checked: d.allowed, disabled: !d.eligible, onchange: (e) => toggleDest(ctx, d.id, e.target.checked, e.target) }),
      h("span", {}, d.name), d.id === "system" ? chip("This server", "") : chip(d.kind, ""), !d.eligible ? chip(d.why_not, "warn") : null))) :
      h("p", { class: "muted", style: { margin: 0 } }, h("a", { href: "#/storage" }, "No storage destinations yet -- add one on the Storage page.")), // the "system" destination always exists once initialised, so this is the never-initialised edge case
    h("div", { style: { borderTop: "1px solid var(--line, #2a323d)", paddingTop: "10px" } },
      h("button", { class: "btn sm ghost", type: "button", onclick: () => cleanStray(ctx) }, icon("refresh", 14), "Clean up stray files…"),
      h("p", { class: "muted", style: { margin: "4px 0 0", fontSize: "13px" } }, "Removes files this feature can leave behind at every destination above that nothing can ever restore or look inside: a backup that never finished writing (the server was restarted or crashed mid-run), and a browse or search session's working files once nothing is still using them. A real, complete backup is never touched by this.")));
}

async function cleanStray(ctx) {
  if (!(await confirmDialog({ title: "Clean up stray backup files?", confirm: "Clean up", danger: false,
    message: "This looks at every destination above for files nothing can ever restore or look inside -- a backup point that never finished because the server was restarted or crashed mid-run, and a browse or search session's working files that are not open right now -- and deletes just those. A real, complete backup, or a session actually in use, is never touched." }))) return;
  const apw = await askAdmin("Cleaning up stray backup files needs your admin password.");
  if (!apw) return;
  try {
    const r = await api("/api/vmbackup/clean-stray", { admin_password: apw });
    const parts = [];
    if (r.points) parts.push(`${r.points} unfinished backup${r.points === 1 ? "" : "s"}`);
    if (r.scratch) parts.push(`${r.scratch} leftover browse/search folder${r.scratch === 1 ? "" : "s"}`);
    toast(parts.length ? `Removed ${parts.join(" and ")}.` : "Nothing stray was found -- your destinations are already clean.", "ok");
  } catch (e) { toast(e.message, "error"); }
}

async function toggleDest(ctx, id, on, el) {
  const r = await ctx.changing(`${on ? "Allow" : "Stop allowing"} VM Backups on this destination.`, (pw) => api(`/api/vmbackup/destinations/${id}`, { admin_password: pw, on }));
  if (!r) { el.checked = !on; return; }
  ctx.reload();
}

// ---- backup plans -------------------------------------------------------------------------------------------------------------------------------
// Only one plan exists at a time (which machines, one destination, how long to keep backups, which steady-state type, and on what schedule) --
// shown as a small section of its own, named so it reads as something deliberately set up rather than an always-open settings form. Created and
// edited the same way, through the Guided setup wizard (prefilled with whatever the plan already has, so "Edit" and "Create" are the same flow);
// deleting it clears every setting back to nothing, so no machine is backed up again until a new plan is made -- it never touches a backup
// already made anywhere, which stays fully visible and restorable in its own Backup History regardless of what the plan says now or later.
function plansCard(ctx, v) {
  const has = v.plan.machines.length > 0 || !!v.plan.destination;
  const destName = (v.destinations.find((d) => d.id === v.plan.destination) || {}).name || v.plan.destination;
  const names = v.machines.filter((m) => v.plan.machines.includes(m.id)).map((m) => m.name);
  const del = async () => {
    if (!(await confirmDialog({ title: "Delete this backup plan?", confirm: "Delete plan", danger: true,
      message: "No machine is backed up again until a new plan is made. Backups already made, anywhere, are not touched by this -- they stay exactly as they are, in each machine's own Backup History." }))) return;
    const apw = await askAdmin("Deleting the backup plan needs your admin password.");
    if (!apw) return;
    try {
      await api("/api/vmbackup/plan", { admin_password: apw, machines: [], destination: "", keep_days: 30, steady_type: "incremental", schedule: {}, new_full_days: 0 });
      toast("The backup plan is deleted.", "ok");
      ctx.reload();
    } catch (e) { toast(e.message, "error"); }
  };
  return h("div", { class: "card stack", style: { gap: "10px" } },
    h("b", {}, "Backup Plans"),
    has ? h("div", { class: "stack", style: { gap: "8px" } },
      h("div", { class: "row", style: { gap: "10px", alignItems: "flex-start", flexWrap: "wrap" } },
        h("div", { style: { flex: 1 } },
          h("p", { style: { margin: 0 } }, h("b", {}, names.length ? names.join(", ") : "(no machines)"), " to ", h("b", {}, destName || "(no destination)"), "."),
          h("p", { class: "muted", style: { margin: "4px 0 0" } }, `Keep backups for ${v.plan.keep_days} days, ${v.plan.steady_type} in between full backups. ${describeSchedule(v.plan.schedule)}.`)),
        h("div", { class: "row", style: { gap: "8px" } },
          h("button", { class: "btn sm ghost", type: "button", onclick: () => setupWizard(ctx, v) }, icon("spark", 14), "Edit…"),
          h("button", { class: "btn sm ghost danger", type: "button", onclick: del }, icon("trash", 14), "Delete plan")))) :
      h("div", { class: "stack", style: { gap: "8px" } },
        h("p", { class: "muted", style: { margin: 0 } }, "No backup plan yet."),
        h("button", { class: "btn sm", type: "button", onclick: () => setupWizard(ctx, v) }, icon("spark", 14), "Create a plan…")));
}

// ---- guided setup ---------------------------------------------------------------------------------------------------------------------------------
function setupWizard(ctx, v) {
  const allowedDests = v.destinations.filter((d) => d.allowed);
  const state = { machines: new Set(v.plan.machines), destination: v.plan.destination, keep_days: v.plan.keep_days || 30,
    steady_type: v.plan.steady_type || "incremental", schedule: { ...v.plan.schedule }, new_full_days: v.plan.new_full_days || 0 };

  const steps = [
    { heading: "What these backups are",
      build: () => h("div", { class: "stack", style: { gap: "10px" } },
        h("p", { class: "muted", style: { margin: 0 } }, "A backup plan says which machines to copy, where to keep the copies, and how often. Here is what the different kinds mean:"),
        h("div", { class: "stack", style: { gap: "6px" } },
          ["full", "incremental", "differential"].map((t) => h("div", { class: "row", style: { gap: "8px", alignItems: "flex-start" } }, typeChip(t), h("span", {}, TYPE_HELP[t][1]))),
          h("div", { class: "row", style: { gap: "8px", alignItems: "flex-start" } }, chip("New full", "lit"),
            h("span", {}, "Starts a fresh chain and discards every earlier backup here -- by hand, or automatically after a number of days you choose.")))) },
    { heading: "Which machines, and where",
      build: () => h("div", { class: "stack", style: { gap: "14px" } },
        h("div", {}, h("div", { class: "muted", style: { marginBottom: "4px" } }, "Machines to back up"),
          v.machines.length ? h("div", { class: "stack", style: { gap: "4px" } }, v.machines.map((m) => h("label", { class: "row", style: { gap: "8px", alignItems: "center" } },
            h("input", { type: "checkbox", checked: state.machines.has(m.id), onchange: (e) => { e.target.checked ? state.machines.add(m.id) : state.machines.delete(m.id); } }), h("span", {}, m.name)))) :
            h("p", { class: "muted", style: { margin: 0 } }, "No machines yet.")),
        allowedDests.length ? field("Destination", h("select", { class: "input", onchange: (e) => { state.destination = e.target.value; } },
            [h("option", { value: "", selected: !state.destination }, "Choose a destination…"), ...allowedDests.map((d) => h("option", { value: d.id, selected: d.id === state.destination }, d.name))]),
            { help: "Where backups are kept. Only destinations turned on, on this page, are offered." }) :
          note("warn", "No backup destination is turned on yet. Cancel this wizard and turn one on under Destinations above, or set one up on the Storage page first.")),
      validate: () => !state.machines.size ? "Pick at least one machine." : !state.destination ? "Choose a destination." : "" },
    { heading: "How much to keep",
      text: "Full backups are always kept. Between them, pick whichever kind suits you -- small and quick, or simpler to restore from.",
      build: () => h("div", { class: "stack", style: { gap: "14px" } },
        field("Keep backups for", h("div", { class: "row", style: { gap: "6px", alignItems: "center" } },
            h("input", { class: "input", type: "number", min: 1, max: 3650, value: state.keep_days, style: { width: "100px" }, "aria-label": "Keep backups for, in days", oninput: (e) => { state.keep_days = +e.target.value; } }), h("span", { class: "muted" }, "days")),
          { help: "A retention policy: whole backup chains older than this are removed automatically after every run, except the newest, which is always kept." }),
        field("Between full backups, keep", h("select", { class: "input", "aria-label": "Kind of backup to keep between full backups", onchange: (e) => { state.steady_type = e.target.value; } },
            [["incremental", "Incremental (small, quick)"], ["differential", "Differential (simpler restores)"]].map(([k, t]) => h("option", { value: k, selected: k === state.steady_type }, t))),
          { help: "Incremental: smaller, but a restore replays every step since the last full. Differential: bigger over time, but a restore only ever needs the full plus the latest one." }),
        field("Start a fresh full backup automatically after", h("div", { class: "row", style: { gap: "6px", alignItems: "center" } },
            h("input", { class: "input", type: "number", min: 0, max: 3650, value: state.new_full_days, style: { width: "90px" }, "aria-label": "Start a fresh full backup automatically after this many days", oninput: (e) => { state.new_full_days = +e.target.value; } }), h("span", { class: "muted" }, "days (0 = never)")),
          { help: "Keeps an incremental or differential chain from growing forever unattended." })) },
    { heading: "Run it automatically?",
      text: "Optional -- without a schedule, backups only happen when you press “Back up now”.",
      build: () => { const { toggle, row } = scheduleEditor(state.schedule, v.timezones);
        return h("div", { class: "stack", style: { gap: "10px" } }, h("label", { class: "row", style: { gap: "8px", alignItems: "center", cursor: "pointer" } }, toggle, h("b", {}, "Back up automatically on a schedule")), row); } },
    { heading: "Review", finishLabel: "Save plan", finishIcon: "check",
      build: () => { const names = v.machines.filter((m) => state.machines.has(m.id)).map((m) => m.name).join(", ");
        const destName = (v.destinations.find((d) => d.id === state.destination) || {}).name || state.destination;
        return h("div", { class: "stack", style: { gap: "6px" } },
          h("p", {}, "Back up ", h("b", {}, names || "(no machines)"), " to ", h("b", {}, destName || "(no destination)"), "."),
          h("p", {}, "Keep backups for ", h("b", {}, state.keep_days), " days, ", state.steady_type, " in between full backups."),
          h("p", {}, state.new_full_days ? `Start a fresh full backup automatically every ${state.new_full_days} days.` : "Never start a fresh full backup automatically."),
          h("p", {}, describeSchedule(state.schedule), "."));
      },
      onFinish: async () => {
        const r = await ctx.changing("Save the VM Backups plan.", (pw) => api("/api/vmbackup/plan", {
          admin_password: pw, machines: [...state.machines], destination: state.destination, keep_days: state.keep_days, steady_type: state.steady_type,
          schedule: state.schedule, new_full_days: state.new_full_days,
        }));
        if (!r) return false;
        toast("The VM Backups plan is saved.", "ok");
        ctx.reload();
        return true;
      } },
  ];
  return stepWizard("Guided setup", steps);
}

function fmtElapsed(seconds) {
  const s = Math.max(0, Math.round(seconds));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

// Opening a backup's files, a cross-backup search, and zipping a tree-view selection all start a background job and hand back its row at once --
// reconstructing a chain, even without apply_restore's own re-encrypt pass, can take a while against a slow destination, long enough that a plain
// request would time out before an answer came back (the same reason "Back up now" got its own background job earlier). This polls jobs2() the
// same way the page's own top-level poll loop watches backup-run jobs, and resolves with the finished job's result, or throws its error.
async function waitJob2(started, onTick) {
  let job = started;
  for (;;) {
    if (onTick) onTick(job);
    if (job.status !== "running") {
      if (job.status === "error") throw new Error(job.error || "That could not be finished.");
      return job.result;
    }
    await new Promise((res) => setTimeout(res, 600));
    const r = await api("/api/vmbackup/jobs2");
    job = (r.jobs || []).find((j) => j.id === started.id);
    if (!job) throw new Error("That preview has gone -- try again.");
  }
}

// ---- per-machine backups and restore ------------------------------------------------------------------------------------------------------------------
function machineCard(ctx, v, vid, inPlan) {
  const name = (v.machines.find((m) => m.id === vid) || {}).name || vid;
  const job = (v.jobs || []).find((j) => j.vid === vid && (j.status === "running" || j.status === "cancelling"));
  const box = h("div", { class: "stack", style: { gap: "8px" } }, h("p", { class: "muted", style: { margin: 0 } }, "Loading backups…"));
  const run = async (kind) => {
    const r = await ctx.changing(kind === "new_full" ? "Start a fresh full backup of this machine, and remove its earlier backups here." : "Back up this machine now.",
      (pw) => api(`/api/vmbackup/${vid}/run`, { admin_password: pw, kind }));
    if (r) { toast(`${TYPE_HELP[r.type] ? TYPE_HELP[r.type][0] : r.type} backup has started. This can take a while for a large disk or a slow destination -- you can leave this page, or come back later.`, "ok", 7000); ctx.reload(); }
  };
  const cancel = async (j) => {
    if (!(await confirmDialog({ title: "Cancel this backup?", confirm: "Cancel backup", danger: true,
      message: "The part of it made so far at this destination is deleted. Backups you already have there from earlier runs are not touched." }))) return;
    const apw = await askAdmin("Cancelling a backup needs your admin password."); if (!apw) return;
    try { await api(`/api/vmbackup/jobs/${j.id}/cancel`, { admin_password: apw }); toast("Cancelling -- this finishes once the part it's doing right now stops.", "info", 6000); ctx.reload(); }
    catch (e) { toast(e.message, "error"); }
  };
  if (!job) loadPoints(ctx, vid, box, name);
  const destName = (v.destinations.find((d) => d.id === (job || {}).destination) || {}).name || (job || {}).destination;
  const cancelling = job && job.status === "cancelling";
  const pctKnown = job && job.pct != null;
  return h("div", { class: "card stack machine-card", style: { gap: "10px" } },   // "machine-card": the Backup Plans card above can also name this same machine in a <b>, so a plain "card:has(b:has-text(...))" is ambiguous -- this is the one class that always means a real machine's own card
    h("div", { class: "row", style: { gap: "10px", alignItems: "center", flexWrap: "wrap" } }, icon("cube", 20), h("b", { style: { fontSize: "16px" } }, name),
      !inPlan ? chip("Not in the current plan", "warn", "Its past backups are still here, but it won't be backed up again until you add it back above.") : null, h("span", { style: { flex: 1 } }),
      job ? chip(cancelling ? "Cancelling…" : "Backing up…", "") : inPlan ? h("div", { class: "row", style: { gap: "10px" } },
        h("button", { class: "btn sm", type: "button", onclick: () => run() }, icon("upload", 14), "Back up now"),
        h("button", { class: "btn sm ghost", type: "button", title: "Starts a fresh full backup and removes this machine's earlier backups here.", onclick: () => run("new_full") }, icon("refresh", 14), "New full (destroy earlier backups)")) : null),
    job ? h("div", { class: "stack", style: { gap: "6px" } },
      h("div", { class: `meter${pctKnown ? "" : " indeterminate"}`, role: "progressbar", "aria-valuemin": 0, "aria-valuemax": 100, ...(pctKnown ? { "aria-valuenow": job.pct } : {}), "aria-label": "Backup progress" },
        h("i", pctKnown ? { style: { width: `${Math.max(3, job.pct)}%` } } : {})),
      h("div", { class: "row", style: { gap: "10px", alignItems: "center", flexWrap: "wrap" } },
        h("p", { class: "muted", style: { margin: 0, flex: 1 } },
          cancelling ? `Cancelling the backup to ${destName}…` : pctKnown ? `${job.pct}% complete -- backing up to ${destName}.` : `Backing up to ${destName} -- working out what to send.`),
        h("span", { class: "hint" }, `${fmtElapsed(Date.now() / 1000 - job.started)} elapsed`),
        cancelling ? null : h("button", { class: "btn sm ghost", type: "button", onclick: () => cancel(job) }, icon("x", 14), "Cancel"))) : box);
}

async function loadPoints(ctx, vid, box, name) {
  let r;
  try { r = await api(`/api/vmbackup/${vid}/points`); } catch (e) { clear(box).append(note("bad", e.message)); return; }
  // Every destination this server has ever known about, not only the plan's current one -- a machine backed up to one place yesterday and
  // another today keeps its whole history here, each point saying where it actually lives. Oldest first, exactly as the backend already returns
  // them: within one backup run (a full, and every incremental or differential built on it) that always shows the full first, then the rest of
  // its own chain in the order they were made -- not newest-first, which would split a run apart and show it back-to-front.
  const points = r.points.filter((p) => p.complete);
  clear(box).append(h("div", { class: "muted", style: { fontSize: "13px", fontWeight: 600, textTransform: "uppercase", letterSpacing: "0.02em" } }, "Backup History"),
    points.length ? h("div", { class: "tscroll" }, h("table", { class: "dir-table", style: { width: "100%" } },
    h("tbody", {}, points.map((p) => h("tr", {},
      h("td", {}, icon("clock", 14), " ", h("span", { title: ago(p.time) }, fmtDate(p.time))), h("td", {}, typeChip(p.type)),
      h("td", { class: "muted", style: { fontSize: "13px", whiteSpace: "nowrap" } }, icon("drive", 14), " ", p.destination_name || p.destination || "–"),
      h("td", { class: "muted", style: { fontSize: "12px" } },
        h("span", { style: { fontFamily: "monospace" }, title: "This backup's own folder name at its destination" }, p.id), " ", chip("pack", "", "A folder of compressed, encrypted .pack files -- one per disk -- plus its own point.json.")),
      h("td", { style: { textAlign: "right", whiteSpace: "nowrap" } },
        h("button", { class: "btn sm ghost", type: "button", onclick: () => browseDialog(vid, name, p) }, icon("folder", 14), "File Level Restore…"), " ",
        h("button", { class: "btn sm ghost", type: "button", onclick: () => restoreDialog(ctx, vid, name, p, () => loadPoints(ctx, vid, box, name)) }, icon("download", 14), "Restore…"), " ",
        h("button", { class: "btn sm ghost danger", type: "button", onclick: () => deleteBackup(vid, name, p, () => loadPoints(ctx, vid, box, name)) }, icon("trash", 14), "Delete…"))))))) :
    h("p", { class: "muted", style: { margin: 0 } }, "No backups yet."));
}

// Permanently removes a backup -- a real, admin-approved deletion off wherever it actually lives (this server, a NAS, or the cloud), never just
// hiding the row. Mirrors machineCard's own cancel(): an explicit, named confirmation first, since this cannot be undone, then the admin password.
async function deleteBackup(vid, name, p, afterDelete) {
  const destName = p.destination_name || p.destination || "its destination";
  if (!(await confirmDialog({ title: "Delete this backup?", confirm: "Delete backup", danger: true,
    message: `This permanently deletes the real files for ${name}'s backup from ${ago(p.time)} off ${destName} -- not just this entry in the list. If a later incremental or differential backup was built on top of it, that is deleted too, since it could never be restored without this one. This cannot be undone.` }))) return;
  const apw = await askAdmin("Deleting a backup needs your admin password.");
  if (!apw) return;
  try {
    const r = await api(`/api/vmbackup/${vid}/delete`, { admin_password: apw, point: p.id, destination: p.destination });
    toast(r.deleted > 1 ? `Deleted ${r.deleted} backups (this one, and ${r.deleted - 1} built on top of it).` : "The backup was deleted.", "ok");
    afterDelete();
  } catch (e) { toast(e.message, "error"); }
}

// ---- file-level recovery: a tree view of one backup point's files, with checkboxes and one download button -------------------------------------
function browseDialog(vid, name, point) {
  let handle = null, vols = [], vol = null, alive = true, zipping = false;
  const dirCache = new Map();    // "vol:path" -> {entries, truncated} once loaded, or "loading" while a browse_list call for it is in flight
  const expanded = new Set();    // "vol:path" of folders (below the root) the person has opened
  const selected = new Map();    // "vol:path" -> {volume, path, type}: the tree view's own checkboxes
  const body = h("div", { class: "stack", style: { gap: "10px" } }, h("p", { class: "muted row", style: { margin: 0, gap: "8px" } }, h("span", { class: "spin" }), "Opening the backup…"));
  const dlBtn = h("button", { class: "btn sm primary", type: "button", disabled: true, onclick: downloadSelected }, icon("download", 14), "Download selected");
  const m = modal({ title: `File Level Restore -- ${name}`, wide: true, body: [body], actions: [{ label: "Close", kind: "ghost", value: "no" }] });
  m.done.then(async () => {
    alive = false;
    for (let i = 0; i < 20 && zipping; i++) await new Promise((res) => setTimeout(res, 300));   // let a zip already building finish first, briefly
    if (handle) api(`/api/vmbackup/browse/${handle}/close`, {}).catch(() => {});
  });

  function volLabel(v, i) { return v.system === "windows" ? "Windows" : v.system === "linux" ? "Linux" : `Disk ${i + 1}`; }
  function key(volId, path) { return `${volId}:${path}`; }

  function updateDlBtn() {
    dlBtn.disabled = selected.size === 0 || zipping;
    dlBtn.replaceChildren(icon("download", 14), zipping ? "Zipping…" : selected.size ? `Download selected (${selected.size})` : "Download selected");
  }

  function toggleSelect(k, volume, path, type, checked) {
    if (checked) selected.set(k, { volume, path, type }); else selected.delete(k);
    updateDlBtn();
  }

  function toggleExpand(k, path) {
    if (expanded.has(k)) { expanded.delete(k); draw(); return; }
    expanded.add(k);
    if (!dirCache.has(k)) loadDir(vol.id, path);
    else draw();
  }

  async function loadDir(volId, path) {
    const k = key(volId, path);
    dirCache.set(k, "loading");
    if (k === key(vol.id, path)) draw();
    let r;
    try { r = await api(`/api/vmbackup/browse/${handle}/list?${qs({ volume: volId, path })}`); }
    catch (e) { if (!alive) return; dirCache.set(k, { entries: [], truncated: false }); if (vol && volId === vol.id) { toast(e.message, "error"); draw(); } return; }
    if (!alive) return;
    dirCache.set(k, r);
    if (vol && volId === vol.id) draw();
  }

  function rowsFor(path, depth) {
    const k = key(vol.id, path);
    const got = dirCache.get(k);
    if (got === undefined) { loadDir(vol.id, path); return [h("p", { class: "muted", style: { margin: 0, paddingLeft: `${depth * 18 + 26}px` } }, "Loading…")]; }
    if (got === "loading") return [h("p", { class: "muted", style: { margin: 0, paddingLeft: `${depth * 18 + 26}px` } }, "Loading…")];
    if (!got.entries.length) return [h("p", { class: "muted", style: { margin: 0, paddingLeft: `${depth * 18 + 26}px` } }, "This folder is empty.")];
    const out = [];
    for (const e of got.entries) {
      const p = joinPath(path, e.name), ek = key(vol.id, p), isDir = e.type === "dir", isOpen = expanded.has(ek);
      out.push(h("div", { class: "row", style: { gap: "6px", alignItems: "center", paddingLeft: `${depth * 18}px` } },
        isDir ? h("button", { class: "icon-btn sm", type: "button", "aria-label": isOpen ? `Collapse ${e.name}` : `Expand ${e.name}`, onclick: () => toggleExpand(ek, p) }, icon(isOpen ? "down" : "right", 14)) :
          h("span", { style: { width: "32px", display: "inline-block" } }),
        h("input", { type: "checkbox", checked: selected.has(ek), "aria-label": `Select ${e.name}`, onchange: (ev) => toggleSelect(ek, vol.id, p, e.type, ev.target.checked) }),
        icon(isDir ? "folder" : "file", 15), h("span", { style: { flex: 1 } }, e.name),
        h("span", { class: "muted", style: { fontSize: "12px", whiteSpace: "nowrap" } }, e.type === "file" ? fmtBytes(e.size) : ""),
        h("span", { class: "muted", style: { fontSize: "12px", whiteSpace: "nowrap" } }, e.mtime ? ago(e.mtime) : ""),
        e.type === "file" ? h("a", { class: "icon-btn sm", "aria-label": `Download ${e.name}`, title: "Download just this file", href: `/api/vmbackup/browse/${handle}/download?${qs({ volume: vol.id, path: p })}`, download: e.name }, icon("download", 14)) : null));
      if (isDir && isOpen) out.push(...rowsFor(p, depth + 1));
    }
    if (got.truncated) out.push(h("p", { class: "muted", style: { fontSize: "13px", paddingLeft: `${depth * 18 + 26}px` } }, "This folder holds a lot of items -- only the first ones are shown."));
    return out;
  }

  function draw() {
    if (!alive) return;
    if (!vols.length) { clear(body).append(h("p", { class: "muted", style: { margin: 0 } }, "Yado One found no file system it could read in this backup.")); return; }
    const volRow = vols.length > 1 ? h("div", { class: "row", style: { gap: "8px" } }, vols.map((v, i) =>
      h("button", { class: `btn sm ${v.id === vol.id ? "" : "ghost"}`, type: "button", onclick: () => { vol = v; draw(); } }, volLabel(v, i)))) : null;
    clear(body).append(...(volRow ? [volRow] : []),
      h("div", { style: { marginBottom: "4px" } }, dlBtn),
      h("div", { class: "stack", style: { gap: "2px" } }, rowsFor("/", 0)));
  }

  async function downloadSelected() {
    if (!selected.size || zipping) return;
    zipping = true; updateDlBtn();
    try {
      const items = [...selected.values()];
      const started = await api(`/api/vmbackup/browse/${handle}/download-selected`, { items });
      const r = await waitJob2(started);
      if (!alive) return;
      if (r.cut_short) toast("The selection held more files than could be zipped at once -- only the first ones are included.", "info", 7000);
      const a = h("a", { href: `/api/vmbackup/browse/${handle}/download-zip`, download: zipFileName(name, point.time, items) });
      document.body.append(a); a.click(); a.remove();
    } catch (e) { if (alive) toast(e.message, "error"); }
    finally { zipping = false; if (alive) updateDlBtn(); }
  }

  (async () => {
    let started;
    try { started = await api(`/api/vmbackup/${vid}/browse`, { point: point.id, destination: point.destination }); }
    catch (e) { if (alive) clear(body).append(note("bad", e.message)); return; }
    let r;
    try {
      r = await waitJob2(started, (job) => {
        if (!alive || job.status !== "running") return;
        const pctKnown = job.pct != null;
        clear(body).append(h("div", { class: "stack", style: { gap: "8px" } },
          h("div", { class: `meter${pctKnown ? "" : " indeterminate"}`, role: "progressbar", "aria-label": "Opening the backup" },
            h("i", pctKnown ? { style: { width: `${Math.max(3, job.pct)}%` } } : {})),
          h("p", { class: "muted", style: { margin: 0 } }, pctKnown ? `${job.pct}% complete -- opening the backup.` : "Opening the backup…")));
      });
    } catch (e) { if (alive) clear(body).append(note("bad", e.message)); return; }
    if (!alive) { api(`/api/vmbackup/browse/${r.bid}/close`, {}).catch(() => {}); return; }
    handle = r.bid; vols = r.volumes; vol = vols[0] || null;
    draw();
  })();
  return m;
}

function restoreDialog(ctx, vid, name, point, onDone) {
  const to = h("select", { class: "input", "aria-label": "Restore to" }, [["existing", `Overwrite ${name} as it is`], ["new", "Create a new machine"]].map(([k, t]) => h("option", { value: k }, t)));
  const newName = h("input", { class: "input", type: "text", maxlength: 60, value: fmtRestoreName(name, point.time), "aria-label": "New machine's name", style: { display: "none" } });
  to.onchange = () => { newName.style.display = to.value === "new" ? "" : "none"; };
  const kind = (TYPE_HELP[point.type] || [point.type])[0].toLowerCase();
  const m = modal({
    title: "Restore a backup", wide: false,
    body: [h("p", { class: "muted" }, `This is ${/^[aeiou]/.test(kind) ? "an" : "a"} ${kind} backup from ${ago(point.time)}.`, " ", (TYPE_HELP[point.type] || ["", ""])[1]),
      field("Restore to", to, { help: "Overwriting needs the machine shut down first. Creating a new machine leaves the original untouched -- the usual way to test a backup, or to bring a machine back on a different server." }),
      field("New machine's name", newName)],
    actions: [{ label: "Cancel", kind: "ghost", value: "no" },
      { label: "Restore", kind: "primary", icon: "download", close: false, onclick: async () => {
        const r = await ctx.changing(to.value === "new" ? "Restore this backup as a new machine." : `Restore this backup over ${name}, overwriting it.`,
          (pw) => api(`/api/vmbackup/${vid}/restore`, { admin_password: pw, point: point.id, destination: point.destination, to: to.value, new_name: newName.value }));
        if (!r) return false;
        toast(to.value === "new" ? "The new machine is ready." : "The machine was restored.", "ok");
        m.close(); onDone(); ctx.reload();
        return false;
      } }],
  });
  return m;
}

// ---- guided restore ---------------------------------------------------------------------------------------------------------------------------------
function restoreWizard(ctx, v) {
  const names = Object.fromEntries(v.machines.map((m) => [m.id, m.name]));
  // Every machine there is a backup to restore from, not only ones still in the current plan -- a machine dropped from the plan keeps its
  // history, and that history must stay reachable from the guided restore too.
  const candidates = [...v.plan.machines, ...(v.backed_up || []).filter((vid) => !v.plan.machines.includes(vid))];
  const state = { vid: "", point: null, points: [], to: "existing", new_name: "" };

  const steps = [
    { heading: "Which machine to restore",
      build: () => h("div", { class: "stack", style: { gap: "4px" } },
        candidates.length ? candidates.map((vid) => h("label", { class: "row", style: { gap: "8px", alignItems: "center" } },
          h("input", { type: "radio", name: "rw-vid", checked: state.vid === vid, onchange: () => { state.vid = vid; } }), h("span", {}, names[vid] || vid),
          !v.plan.machines.includes(vid) ? chip("not in the current plan", "") : null)) :
          h("p", { class: "muted", style: { margin: 0 } }, "No machines have any backups yet.")),
      validate: () => state.vid ? "" : "Pick a machine." },
    { heading: "Which backup to restore",
      build: () => {
        const box = h("div", { class: "stack", style: { gap: "8px" } }, h("p", { class: "muted", style: { margin: 0 } }, "Loading backups…"));
        api(`/api/vmbackup/${state.vid}/points`).then((r) => {
          state.points = r.points.filter((p) => p.complete).slice().reverse();
          clear(box).append(state.points.length ? h("div", { class: "stack", style: { gap: "8px" } }, state.points.map((p) => h("label", { class: "row", style: { gap: "8px", alignItems: "flex-start" } },
            h("input", { type: "radio", name: "rw-point", checked: state.point === p.id, onchange: () => { state.point = p.id; } }),
            h("div", {}, h("div", {}, icon("clock", 14), " ", ago(p.time), " ", typeChip(p.type), " ", h("span", { class: "muted", style: { fontSize: "13px" } }, icon("drive", 14), " ", p.destination_name || p.destination)),
              h("div", { class: "muted", style: { fontSize: "13px" } }, (TYPE_HELP[p.type] || ["", ""])[1]),
              h("div", { class: "muted", style: { fontSize: "12px", fontFamily: "monospace" } }, p.id))))) :
            h("p", { class: "muted", style: { margin: 0 } }, "No backups for this machine yet."));
        }).catch((e) => clear(box).append(note("bad", e.message)));
        return box;
      },
      validate: () => state.point ? "" : "Pick a backup to restore." },
    { heading: "Overwrite, or create a new machine?",
      build: () => {
        if (!state.new_name) {
          const chosen = state.points.find((x) => x.id === state.point) || {};
          state.new_name = fmtRestoreName(names[state.vid] || state.vid, chosen.time || Date.now() / 1000);
        }
        const to = h("select", { class: "input" }, [["existing", `Overwrite ${names[state.vid] || state.vid} as it is`], ["new", "Create a new machine"]].map(([k, t]) => h("option", { value: k, selected: k === state.to }, t)));
        const newName = h("input", { class: "input", type: "text", maxlength: 60, value: state.new_name, style: { display: state.to === "new" ? "" : "none" } });
        to.onchange = () => { state.to = to.value; newName.style.display = to.value === "new" ? "" : "none"; };
        newName.oninput = () => { state.new_name = newName.value; };
        return h("div", { class: "stack", style: { gap: "14px" } },
          field("Restore to", to, { help: "Overwriting needs the machine shut down first. Creating a new machine leaves the original untouched -- the usual way to test a backup, or to bring a machine back on a different server." }),
          field("New machine's name", newName));
      } },
    { heading: "Review", finishLabel: "Restore", finishIcon: "download",
      build: () => {
        const p = state.points.find((x) => x.id === state.point) || {};
        return h("div", { class: "stack", style: { gap: "8px" } },
          h("p", {}, "About to restore ", h("b", {}, names[state.vid] || state.vid), "'s backup from ", ago(p.time || 0), " ", p.type ? typeChip(p.type) : null, "."),
          h("p", {}, state.to === "new" ? `This creates a new machine named “${state.new_name}”.` : `This overwrites ${names[state.vid] || state.vid} as it is now -- that cannot be undone.`));
      },
      onFinish: async () => {
        const chosen = state.points.find((x) => x.id === state.point) || {};
        const r = await ctx.changing(state.to === "new" ? "Restore this backup as a new machine." : `Restore this backup over ${names[state.vid] || state.vid}, overwriting it.`,
          (pw) => api(`/api/vmbackup/${state.vid}/restore`, { admin_password: pw, point: state.point, destination: chosen.destination, to: state.to, new_name: state.new_name }));
        if (!r) return false;
        toast(state.to === "new" ? "The new machine is ready." : "The machine was restored.", "ok");
        ctx.reload();
        return true;
      } },
  ];
  return stepWizard("Guided restore", steps);
}

// ---- cross-backup search: a file by name, everywhere or on one machine, across a date or a date range -------------------------------------------
function searchDialog(ctx, v) {
  const names = Object.fromEntries(v.machines.map((m) => [m.id, m.name]));
  const handles = new Map();                                     // "vid:point" -> Promise<bid>, opened the first time a file from that point is downloaded
  const selected = new Map();                                    // "vid:point" -> Map("volume:path" -> {volume, path, type}): that backup's own checked matches
  const groupButtons = new Map();                                // "vid:point" -> its own "Download selected" button, updated in place (no full redraw)
  let alive = true;

  const scopeEverywhere = h("input", { type: "radio", name: "vmbk-search-scope", checked: true });
  const scopeOne = h("input", { type: "radio", name: "vmbk-search-scope" });
  const vidSelect = h("select", { class: "input", disabled: true, "aria-label": "Machine" },
    v.plan.machines.map((vid) => h("option", { value: vid }, names[vid] || vid)));
  scopeEverywhere.onchange = () => { vidSelect.disabled = true; };
  scopeOne.onchange = () => { vidSelect.disabled = false; };
  const from = h("input", { class: "input", type: "date" });
  const to = h("input", { class: "input", type: "date" });
  const q = h("input", { class: "input", type: "text", placeholder: "File or folder name" });
  const results = h("div", { class: "stack", style: { gap: "12px" } });

  function groupKey(grp) { return `${grp.vid}:${grp.point_id}`; }
  async function ensureHandle(grp) {
    const gk = groupKey(grp);
    // the search itself already decrypted this point to look inside it, and kept that open as a real browse session (grp.bid) rather than
    // throwing it away -- reuse it so downloading right after a search doesn't pay to decrypt the whole backup all over again. Only fall back
    // to opening a fresh one if the search didn't keep one open (too many were already open at once) or this came from an older search result.
    if (grp.bid && !handles.has(gk)) handles.set(gk, Promise.resolve(grp.bid));
    if (!handles.has(gk)) handles.set(gk, api(`/api/vmbackup/${grp.vid}/browse`, { point: grp.point_id }).then((started) => waitJob2(started).then((r) => r.bid)).catch((e) => { handles.delete(gk); throw e; }));
    return handles.get(gk);
  }

  async function download(grp, mt) {
    let handle;
    try { handle = await ensureHandle(grp); } catch (e) { toast(e.message, "error"); return; }
    if (!alive) return;
    const a = h("a", { href: `/api/vmbackup/browse/${handle}/download?${qs({ volume: mt.volume, path: mt.path })}`, download: mt.path.split("/").pop() || "file" });
    document.body.append(a); a.click(); a.remove();
  }

  function updateGroupButton(gk) {
    const btn = groupButtons.get(gk);
    if (!btn) return;
    const n = (selected.get(gk) || new Map()).size;
    btn.disabled = n === 0;
    btn.replaceChildren(icon("download", 14), n ? `Download selected (${n})` : "Download selected");
  }
  function toggleSelect(grp, mt, checked) {
    const gk = groupKey(grp);
    if (!selected.has(gk)) selected.set(gk, new Map());
    const m = selected.get(gk);
    const ik = `${mt.volume}:${mt.path}`;
    if (checked) m.set(ik, { volume: mt.volume, path: mt.path, type: mt.type }); else m.delete(ik);
    updateGroupButton(gk);
  }
  async function downloadSelectedGroup(grp) {
    const gk = groupKey(grp), btn = groupButtons.get(gk);
    const items = [...(selected.get(gk) || new Map()).values()];
    if (!items.length) return;
    if (btn) { btn.disabled = true; btn.replaceChildren(icon("download", 14), "Zipping…"); }
    try {
      const handle = await ensureHandle(grp);
      const started = await api(`/api/vmbackup/browse/${handle}/download-selected`, { items });
      const r = await waitJob2(started);
      if (!alive) return;
      if (r.cut_short) toast("The selection held more files than could be zipped at once -- only the first ones are included.", "info", 7000);
      const a = h("a", { href: `/api/vmbackup/browse/${handle}/download-zip`, download: zipFileName(grp.vm_name, grp.point_time, items) });
      document.body.append(a); a.click(); a.remove();
    } catch (e) { if (alive) toast(e.message, "error"); }
    finally { if (alive) updateGroupButton(gk); }
  }

  function drawResults(r) {
    clear(results);
    groupButtons.clear();
    if (r.errors.length) results.append(note("warn", `${r.errors.length} backup${r.errors.length === 1 ? "" : "s"} could not be read and ${r.errors.length === 1 ? "was" : "were"} skipped.`));
    if (!r.results.length) { results.append(h("p", { class: "muted" }, "No matches.")); return; }
    for (const grp of r.results) {
      const gk = groupKey(grp);
      const dlBtn = h("button", { class: "btn sm ghost", type: "button", disabled: true, onclick: () => downloadSelectedGroup(grp) }, icon("download", 14), "Download selected");
      groupButtons.set(gk, dlBtn);
      results.append(h("div", { class: "card", style: { padding: "12px" } },
        h("div", { class: "row", style: { gap: "8px", alignItems: "center", flexWrap: "wrap" } },
          icon("cube", 16), h("b", {}, grp.vm_name), typeChip(grp.point_type), h("span", { class: "muted" }, fmtDate(grp.point_time)), h("span", { style: { flex: 1 } }), dlBtn),
        h("table", { class: "dir-table", style: { width: "100%", marginTop: "8px" } }, h("tbody", {}, grp.matches.map((mt) => h("tr", {},
          h("td", { style: { width: "26px" } }, h("input", { type: "checkbox", "aria-label": `Select ${mt.path}`, onchange: (ev) => toggleSelect(grp, mt, ev.target.checked) })),
          h("td", {}, icon(mt.type === "dir" ? "folder" : "file", 14), " ", mt.path),
          h("td", {}, mt.type === "file" ? fmtBytes(mt.size) : ""),
          h("td", { style: { textAlign: "right" } }, mt.type === "file" ? h("button", { class: "btn sm ghost", type: "button", onclick: () => download(grp, mt) }, icon("download", 14), "Download") : null)))))));
    }
    if (r.truncated) results.append(note("warn", "This stopped before looking at everything -- narrow it to one machine or a shorter date range to see the rest."));
  }

  async function run() {
    if (!q.value.trim()) { toast("Type something to search for.", "error"); return; }
    if (!scopeEverywhere.checked && !vidSelect.value) { toast("Pick a machine, or search everywhere.", "error"); return; }
    clear(results).append(h("p", { class: "muted row", style: { margin: 0, gap: "8px" } }, h("span", { class: "spin" }), "Searching…"));
    const params = { q: q.value };
    if (!scopeEverywhere.checked) params.vid = vidSelect.value;
    if (from.value) params.since = Math.floor(new Date(`${from.value}T00:00:00`).getTime() / 1000);
    if (to.value) params.until = Math.floor(new Date(`${to.value}T23:59:59`).getTime() / 1000);
    let started;
    try { started = await api(`/api/vmbackup/search?${qs(params)}`); } catch (e) { if (alive) clear(results).append(note("bad", e.message)); return; }
    let r;
    try {
      r = await waitJob2(started, (job) => {
        if (alive && job.status === "running") clear(results).append(h("p", { class: "muted row", style: { margin: 0, gap: "8px" } }, h("span", { class: "spin" }), "Searching…"));
      });
    } catch (e) { if (alive) clear(results).append(note("bad", e.message)); return; }
    if (alive) drawResults(r);
  }
  q.onkeydown = (e) => { if (e.key === "Enter") run(); };

  const m = modal({
    title: "Find a file across your backups", wide: true,
    body: [h("div", { class: "stack", style: { gap: "12px" } },
      h("div", { class: "row", style: { gap: "18px", flexWrap: "wrap" } },
        h("label", { class: "row", style: { gap: "6px", alignItems: "center" } }, scopeEverywhere, "Everywhere"),
        h("label", { class: "row", style: { gap: "6px", alignItems: "center" } }, scopeOne, "This machine:", vidSelect)),
      h("div", { class: "row", style: { gap: "16px", flexWrap: "wrap" } },
        field("From", from, { help: "Optional. Leave both dates blank to search every backup, newest first." }),
        field("To", to),
        field("File or folder name", q)),
      h("div", {}, h("button", { class: "btn primary", type: "button", onclick: run }, icon("search", 16), "Search"))),
      results],
    actions: [{ label: "Close", kind: "ghost", value: "no" }],
  });
  m.done.then(() => { alive = false; for (const p of handles.values()) p.then((handle) => api(`/api/vmbackup/browse/${handle}/close`, {}).catch(() => {})).catch(() => {}); });
  return m;
}

// ---- YadoOne System Backup and DR: this server's own configuration and secrets (who exists, roles, machine registrations, every setting) --
// not machine disks, which Backup History above already covers on their own schedule. Moved here from the "Passwords & backups" tab on
// Security and Vulnerabilities, where mixing backup and disaster recovery in with the volume/admin passwords was confusing -- this is the one
// page for backup and disaster recovery, machine or server. ------------------------------------------------------------------------------------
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
async function sysRestoreWizard(preselected) {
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
          h("p", { class: "hint" }, "A machine listed here keeps its own disk only if it also has a backup of its own in Backup History above -- this kind of backup never copies machine disks."),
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
function howRestore(r) {
  const asc = r.slice().reverse();                                           // oldest first; the last set used must be a finished one (it carries the index and the restore points)
  let last = -1; asc.forEach((b, i) => { if (b.complete !== false) last = i; });
  if (last < 0) { toast("There is no finished backup yet.", "error"); return; }
  const sets = asc.slice(0, last + 1).map((b) => `/var/lib/vmos/backups/${b.name}`).join(" ");
  const cmd = `sudo systemctl stop vmos\nsudo -u vmos /opt/vmos/venv/bin/python -m vmos restore-backup ${sets} --into /var/lib/vmos/vault-restored\nsudo mv /var/lib/vmos/vault /var/lib/vmos/vault-old && sudo mv /var/lib/vmos/vault-restored /var/lib/vmos/vault\nsudo systemctl start vmos`;
  // A person who cannot reach Yado One at all cannot read these commands here, so they can have the whole thing -- a full walkthrough
  // from a bare machine, not just this one block -- e-mailed to themselves (or whoever will do the rebuild) as a PDF instead.
  const emailInput = h("input", { class: "input", type: "email", placeholder: "you@example.com", autocomplete: "email" });
  const sendBtn = h("button", { class: "btn sm", onclick: async (e) => {
    const to = emailInput.value.trim();
    if (!to) { toast("Enter an e-mail address first.", "error"); return; }
    const btn = e.currentTarget; btn.disabled = true;
    try {
      await withAdmin("E-mailing the disaster recovery runbook sends these commands, as a PDF, to the address below.",
        async (pw) => { await api("/api/backup/dr-runbook/email", { to, admin_password: pw }); });
      toast(`Sent to ${to}.`, "ok");
    } catch { /* shown */ }
    btn.disabled = false;
  } }, "Send");
  modal({ title: "Restore from a backup (terminal, advanced)", wide: true, body: [h("p", { class: "muted", style: { marginBottom: "10px" } }, "Restoring replaces the whole vault, so this does it from a terminal on the server rather than the browser. The commands below use your real backup names, oldest first. The old vault is kept as vault-old until you delete it."), h("div", { class: "codebox" }, cmd, h("button", { class: "btn sm ghost", onclick: () => copyText(cmd) }, icon("copy", 15))), h("p", { class: "hint", style: { marginTop: "10px" } }, "You will be asked for your volume password. Backups are a chain: keep every set from the first one."), h("p", { class: "hint" }, "The guided restore above does this for you, from the browser, for a single backup or a backup archive -- use this only if that does not fit your situation."),
    h("div", { style: { marginTop: "14px", borderTop: "1px solid var(--line)", paddingTop: "12px" } },
      h("div", { class: "field" }, h("label", {}, "Can't get into Yado One at all?"), emailInput,
        h("span", { class: "hint" }, "E-mails the full rebuild-and-restore walkthrough above, with the exact commands, as a PDF.")),
      h("div", { class: "row" }, sendBtn))], actions: [{ label: "Close", kind: "primary" }] });
}
export function sysBackupCard() {
  const backups = h("div");
  async function deleteBackup(b) {
    const newest = b._newest;
    if (!(await confirmDialog({ title: `Delete “${b.name}”?`, danger: true, confirm: "Delete",
      message: newest ? "This removes this backup. The older backups in the list stay restorable."
        : "This removes this restore point. Its data is merged into the next backup first, so every other backup in the list stays restorable. This cannot be undone." }))) return;
    try {
      await withAdmin("Deleting a system backup needs your admin password.", async (pw) => {
        const r = await api("/api/backup/delete", { name: b.name, admin_password: pw });
        toast(`Deleted “${b.name}”${r.freed ? `, freeing ${fmtBytes(r.freed)}` : ""}.`, "ok");
      });
    } catch (e) { if (e && e.message) toast(e.message, "error"); return; }
    await loadBackups(); refreshExtra();
  }
  async function loadBackups() {
    const r = (await api("/api/backups")).backups;
    r.forEach((b, i) => { b._newest = i === 0; });                 // newest first; the newest can be removed outright, older ones are merged into the next first
    clear(backups).append(r.length ? h("div", { class: "stack", style: { gap: "8px" } }, r.map((b) => h("div", { class: "libitem" }, icon("drive", 18),
      h("div", { style: { flex: 1 } }, h("b", { class: "mono" }, b.name), h("div", { class: "hint" }, `${ago(b.mtime)} · ${fmtBytes(b.size)}`, b.complete === false ? " · unfinished: what it saved is merged into the next backup" : "")),
      h("button", { class: "btn sm ghost danger", title: "Delete this backup", onclick: () => deleteBackup(b) }, icon("trash", 15), "Delete")))) : h("p", { class: "hint" }, "No backups yet."),
      r.length ? h("div", { class: "row", style: { marginTop: "10px" } },
        h("button", { class: "btn sm", onclick: () => sysRestoreWizard() }, icon("rewind", 15), "Restore from a backup"),
        h("button", { class: "btn sm ghost", onclick: () => howRestore(r) }, "Email terminal command for DR use")) : null);
  }
  const el = h("div", { class: "card" }, h("div", { class: "row", style: { marginBottom: "6px" } }, h("h3", { style: { flex: 1 } }, "YadoOne System Backup and DR"),
    h("button", { class: "btn sm primary", onclick: async (e) => { const b = e.currentTarget; b.disabled = true; try { const r = await api("/api/backup", {}); toast(`Backed up ${r.sectors.toLocaleString()} changed blocks.` + ((r.skipped || []).length ? ` Left out because they are private to their owners: ${r.skipped.join(", ")}.` : ""), (r.skipped || []).length ? "info" : "ok", (r.skipped || []).length ? 9000 : 4200); await loadBackups(); refreshExtra(); } catch (er) { toast(er.message, "error"); } b.disabled = false; } }, icon("drive", 16), "Back up now")),
    h("p", { class: "lead" }, "Who exists, their roles, machine registrations and every setting on this server -- not machine disks, which Backup History above already covers. Only what changed since the last backup is copied, encrypted. Yado One also does this once a week by itself, and keeps the last two weeks: older backups are merged into the oldest one it keeps, so every backup in the list can still be restored."), backups);
  loadBackups();
  return el;
}

// ---- Archive System Backups: once a month, moves the (now small) weekly backup folder above to a chosen Storage destination to free the ------
// space it was using here. Also moved here from Security and Vulnerabilities, for the same reason. --------------------------------------------
export function archiveSystemCard(isDead = () => false) {
  const archiveBody = h("div");
  let pollTimer = null, reportedFinish = null;   // null until the first load; then the job.finished we last announced, so each new outcome is announced exactly once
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
      if (!(await confirmDialog({ title: `Delete “${a.name}”?`, message: "This cannot be undone. The backups it holds will no longer be restorable from this archive, and it is removed from its storage for good.", confirm: "Delete", danger: true }))) return;
      try { await api("/api/backuparchive/delete", { name: a.name, admin_password: pw }); list = list.filter((x) => x.name !== a.name); paint(); toast("Archive deleted.", "ok"); await loadArchive(); } catch (e) { toast(e.message, "error"); }
    }
    async function doRestore(a) { m.close(); await sysRestoreWizard({ name: a.name, time: a.mtime, kind: "remote" }); }
    paint();
  }
  async function archiveNow() {
    try { await withAdmin("Archiving now copies every finished backup to storage and frees the space it used here.", async (pw) => { await api("/api/backuparchive/run", { admin_password: pw }); }); } catch { return; }
    await loadArchive();
  }
  async function cancelArchive() {
    if (!(await confirmDialog({ title: "Cancel this archive?", confirm: "Cancel archive", danger: true,
      message: "The part of it written so far at the destination (Dropbox, say) is deleted. Backup archives you already have there from earlier runs are not touched." }))) return;
    try { await withAdmin("Cancelling an archive needs your admin password.", async (pw) => { await api("/api/backuparchive/cancel", { admin_password: pw }); }); toast("Cancelling -- this finishes once the part it's doing right now stops.", "info", 6000); await loadArchive(); } catch { /* shown */ }
  }
  async function loadArchive() {
    clearTimeout(pollTimer);
    if (isDead()) return;                                           // the page was left while an archive ran -- stop polling rather than leak a timer
    const [status, dests] = await Promise.all([api("/api/backuparchive/status"), api("/api/backuparchive/destinations")]);
    const job = status.job, busy = job.status === "running" || job.status === "cancelling";
    // Announce the outcome once, keyed on WHEN the job finished -- so a run that fails (or finishes) between two polls, or even before the first
    // poll after starting it, is still surfaced. The old code only spoke up if an earlier poll had caught the job "running", so a fast failure left
    // "Last archived: never" with no hint at all why -- which is exactly what "Archive now appears to do nothing" looks like.
    if (reportedFinish === null) {
      reportedFinish = job.finished || 0;                           // first load: adopt the current state without announcing a stale, old outcome
    } else if (!busy && job.finished && job.finished !== reportedFinish && (job.status === "error" || job.status === "cancelled" || job.name)) {
      reportedFinish = job.finished;
      if (job.status === "error") toast(`Archiving failed: ${job.error}`, "error", 10000);
      else if (job.status === "cancelled") toast("Archiving was cancelled; the partial archive at the destination was removed.", "info", 7000);
      else toast(`Archived to “${job.name}”.`, "ok");
    }
    const sel = h("select", { class: "input", "aria-label": "Where to store backup archives", disabled: busy,
      onchange: async () => {
        const id = sel.value;
        try { await withAdmin("Changing where backup archives are stored.", async (pw) => { await api("/api/backuparchive/destination", { id, admin_password: pw }); toast("Destination set.", "ok"); }); }
        catch { /* shown */ }
        await loadArchive();
      } },
      h("option", { value: "", selected: !status.destination }, "Choose a destination…"),
      dests.destinations.map((d) => h("option", { value: d.id, selected: d.id === status.destination, disabled: !d.eligible, title: d.eligible ? "" : d.why_not || "" }, d.name + (d.eligible ? "" : ` (${d.why_not || "not usable"})`))));
    const pctKnown = job.pct != null;
    clear(archiveBody).append(
      status.uncovered.length ? h("div", { class: "chip warn", style: { whiteSpace: "normal", display: "block", padding: "10px 12px", marginBottom: "10px" } },
        h("div", { class: "row", style: { gap: "8px" } }, icon("alert", 16), h("b", {}, "Not backed up anywhere else")),
        h("div", { class: "hint", style: { marginTop: "4px" } }, `Archive System Backups never copies machine disks. ${status.uncovered.length === 1 ? "This machine has" : "These machines have"} no backup plan of its own above, so losing its own disk would lose it for good: `, status.uncovered.join(", "), ".")) : null,
      status.cleanup_due ? h("div", { class: "chip", style: { whiteSpace: "normal", display: "block", padding: "10px 12px", marginBottom: "10px" } },
        h("div", { class: "row", style: { gap: "8px" } }, icon("info", 16), h("b", {}, "Time to review old backup archives")),
        h("div", { class: "row", style: { marginTop: "6px" } }, h("button", { class: "btn sm", onclick: manageArchives }, "Review now"),
          h("button", { class: "btn sm ghost", onclick: async () => { try { await api("/api/backuparchive/cleanup-ack", {}); await loadArchive(); } catch (e) { toast(e.message, "error"); } } }, "Remind me in 3 months"))) : null,
      h("div", { class: "field" }, h("label", {}, "Storage destination"), sel),
      busy ? h("div", { class: "stack", style: { gap: "6px", marginTop: "10px" } },
        h("div", { class: `meter${pctKnown ? "" : " indeterminate"}`, role: "progressbar", "aria-valuemin": 0, "aria-valuemax": 100, ...(pctKnown ? { "aria-valuenow": job.pct } : {}), "aria-label": "Archiving progress" },
          h("i", pctKnown ? { style: { width: `${Math.max(3, job.pct)}%` } } : {})),
        h("div", { class: "row", style: { gap: "10px", alignItems: "center", flexWrap: "wrap" } },
          h("p", { class: "muted", style: { margin: 0, flex: 1 } }, job.status === "cancelling" ? "Cancelling…" : pctKnown ? `${job.pct}% complete.` : "Working out what to send."),
          job.status === "cancelling" ? null : h("button", { class: "btn sm ghost", type: "button", onclick: cancelArchive }, icon("x", 14), "Cancel"))) :
        h("p", { class: "hint", style: { marginTop: "6px" } }, status.destination ? `${status.due ? "Due now. " : ""}Last archived: ${status.last ? ago(status.last) : "never"}.` : "Choose a destination to turn this on."),
      h("div", { class: "row", style: { marginTop: "10px" } },
        h("button", { class: "btn sm primary", disabled: !status.destination || busy, onclick: archiveNow }, icon("box", 15), busy ? "Archiving…" : "Archive now"),
        h("button", { class: "btn sm ghost", onclick: manageArchives }, icon("list", 15), "Manage archives")));
    if (busy) pollTimer = setTimeout(loadArchive, 1000);
  }
  const el = h("div", { class: "card" }, h("h3", { style: { marginBottom: "6px" } }, "Archive System Backups"),
    h("p", { class: "lead" }, "Moves finished backups above to storage of your choice (including the cloud), named and encrypted, so they stop using space here. This runs once a month by itself. Machine disks are never part of it -- Backup History above covers those separately."),
    archiveBody);
  loadArchive();
  return el;
}
