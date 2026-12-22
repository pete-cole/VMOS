// VM Backups & Disaster Recovery: full, incremental, differential and "new full" backups of whole machines -- compressed, encrypted under the volume
// password, and kept on whichever Storage pools, NAS or cloud connections are turned on below. A restore can overwrite a machine as it is, or create a
// new one, so a backup is also how a machine gets to a different server (restore the server's own Backup/Restore Config there first, then this).
import { h, icon, clear, toast, modal, askAdmin, ago } from "../dom.js";
import { api } from "../api.js";
import { go } from "../nav.js";
import { note, chip, field } from "./storui.js";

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
  return `${when} at ${s.time}`;
}

export function mount() {
  const el = h("div", { class: "stack dir", style: { gap: "20px" } });
  let v = null, timer = null, dead = false, busy = false, again = false, sig = "";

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
      if (force || k !== sig) { sig = k; draw(); }
    } catch (e) { if (!v) clear(el).append(note("bad", e.message)); } finally { busy = false; }
    clearTimeout(timer);
    if (again) { again = false; return load(true); }
    if (!dead) timer = setTimeout(() => load(), 5000);
  }

  function draw() {
    if (!v) return;
    const realDests = v.destinations.filter((d) => d.id !== "system");
    clear(el).append(head(),
      h("p", { class: "muted", style: { margin: 0 } }, "Back up whole machines -- compressed and encrypted -- to any of your destinations below, whenever you like. A restore can overwrite a machine as it is, or bring it back as a new one, on this server or another."),
      !v.ready ? note("warn", h("b", {}, "No backup destination is turned on yet. "), "Turn on at least one destination below before you can back up a machine.",
        !realDests.length ? h("div", { style: { marginTop: "8px" } }, h("button", { class: "btn sm", type: "button", onclick: () => go("storage") }, icon("drive", 14), "Add a pool, NAS or cloud connection on Storage first")) : null) : null,
      destCard(ctx, v), planCard(ctx, v),
      v.ready && v.plan.machines.length ? h("div", { class: "stack", style: { gap: "12px" } }, v.plan.machines.map((vid) => machineCard(ctx, v, vid))) :
        h("div", { class: "card muted" }, v.plan.machines.length ? "Turn on a destination above to start backing these machines up." : "Add a machine to the plan above to start backing it up."));
  }
  const head = () => h("div", { class: "dir-head" }, h("div", {}, h("h1", {}, "VM Backups & Disaster Recovery"),
    h("p", { class: "muted" }, "Full, incremental, differential and “new full” backups of whole machines, kept wherever you choose on Storage. Restore by overwriting a machine, or by bringing it back as a new one -- including on a different server.")));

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
      h("p", { class: "muted", style: { margin: 0 } }, h("a", { href: "#/storage" }, "No storage destinations yet -- add one on the Storage page."))); // the "system" destination always exists once initialised, so this is the never-initialised edge case
}

async function toggleDest(ctx, id, on, el) {
  const r = await ctx.changing(`${on ? "Allow" : "Stop allowing"} VM Backups on this destination.`, (pw) => api(`/api/vmbackup/destinations/${id}`, { admin_password: pw, on }));
  if (!r) { el.checked = !on; return; }
  ctx.reload();
}

// ---- the one plan -----------------------------------------------------------------------------------------------------------------------------------
function planCard(ctx, v) {
  const allowedDests = v.destinations.filter((d) => d.allowed);
  const sel = new Set(v.plan.machines);
  const boxes = v.machines.map((m) => h("label", { class: "row", style: { gap: "8px", alignItems: "center" } },
    h("input", { type: "checkbox", checked: sel.has(m.id), onchange: (e) => { e.target.checked ? sel.add(m.id) : sel.delete(m.id); } }), h("span", {}, m.name)));
  const dest = h("select", { class: "input", "aria-label": "Destination", disabled: !allowedDests.length },
    [h("option", { value: "", selected: !v.plan.destination }, "Choose a destination…"), ...allowedDests.map((d) => h("option", { value: d.id, selected: d.id === v.plan.destination }, d.name))]);
  const keep = h("input", { class: "input", type: "number", min: 1, max: 3650, value: v.plan.keep_days, style: { width: "100px" }, "aria-label": "Keep backups for, in days" });
  const steady = h("select", { class: "input", "aria-label": "Kind of backup to keep between full backups" },
    [["incremental", "Incremental (small, quick)"], ["differential", "Differential (simpler restores)"]].map(([k, t]) => h("option", { value: k, selected: k === v.plan.steady_type }, t)));

  const sch = { ...v.plan.schedule };
  const newFullDays = h("input", { class: "input", type: "number", min: 0, max: 3650, value: v.plan.new_full_days || 0, style: { width: "90px" }, "aria-label": "Start a fresh full backup automatically after this many days" });
  const schedOn = h("input", { type: "checkbox", checked: sch.on });
  const schedEvery = h("select", { class: "input", "aria-label": "How often" },
    [["day", "Every day"], ["week", "Every week"], ["month", "Every month"]].map(([k, t]) => h("option", { value: k, selected: k === sch.every }, t)));
  const schedDayWeek = h("select", { class: "input", "aria-label": "Day of the week" },
    DAYS.map((d, i) => h("option", { value: i, selected: i === (sch.every === "week" ? sch.day : 5) }, d)));
  const schedDayMonth = h("input", { class: "input", type: "number", min: 1, max: 28, value: sch.every === "month" ? sch.day : 1, style: { width: "70px" }, "aria-label": "Day of the month" });
  const schedTime = h("input", { class: "input", type: "time", value: sch.time, "aria-label": "Time" });
  const schedDesc = h("span", { class: "muted" }, describeSchedule(sch));
  const schedControls = [schedEvery, schedDayWeek, schedDayMonth, schedTime];

  const updateSchedShape = () => { schedDayWeek.style.display = schedEvery.value === "week" ? "" : "none"; schedDayMonth.style.display = schedEvery.value === "month" ? "" : "none"; };
  const refreshSched = () => {
    sch.on = schedOn.checked; sch.every = schedEvery.value; sch.time = schedTime.value;
    sch.day = +(schedEvery.value === "month" ? schedDayMonth.value : schedDayWeek.value);
    schedDesc.textContent = describeSchedule(sch);
    schedControls.forEach((c) => { c.disabled = !sch.on; });
  };
  schedOn.onchange = refreshSched;
  schedEvery.onchange = () => { updateSchedShape(); refreshSched(); };
  schedDayWeek.onchange = schedTime.onchange = refreshSched;
  schedDayMonth.oninput = refreshSched;
  updateSchedShape(); refreshSched();

  const save = async () => {
    const r = await ctx.changing("Save the VM Backups plan.", (pw) => api("/api/vmbackup/plan", {
      admin_password: pw, machines: [...sel], destination: dest.value, keep_days: +keep.value, steady_type: steady.value,
      schedule: sch, new_full_days: +newFullDays.value,
    }));
    if (r) { toast("The VM Backups plan is saved.", "ok"); ctx.reload(); }
  };
  return h("div", { class: "card stack", style: { gap: "12px" } },
    h("b", {}, "Plan: which machines, where, and for how long"),
    h("div", {}, h("div", { class: "muted", style: { marginBottom: "4px" } }, "Machines to back up"), v.machines.length ? h("div", { class: "stack", style: { gap: "4px" } }, boxes) : h("p", { class: "muted", style: { margin: 0 } }, "No machines yet.")),
    h("div", { class: "row", style: { gap: "16px", flexWrap: "wrap" } },
      field("Destination", dest, { help: "Where backups are kept. Only destinations turned on above are offered." }),
      field("Keep backups for", h("div", { class: "row", style: { gap: "6px", alignItems: "center" } }, keep, h("span", { class: "muted" }, "days")), { help: "A retention policy: whole backup chains older than this are removed automatically after every run, except the newest chain, which is always kept." }),
      field("Between full backups, keep", steady, { help: "Full backups are always kept. This is which kind fills the time between them: incremental (smaller, but a restore replays every step since the last full) or differential (bigger over time, but a restore only ever needs the full plus the latest one)." })),
    h("div", { class: "stack", style: { gap: "8px", borderTop: "1px solid var(--line, #2a323d)", paddingTop: "10px" } },
      h("label", { class: "row", style: { gap: "8px", alignItems: "center", cursor: "pointer" } }, schedOn, h("b", {}, "Back up automatically on a schedule")),
      h("div", { class: "row", style: { gap: "10px", alignItems: "center", flexWrap: "wrap" } }, schedEvery, schedDayWeek, schedDayMonth, h("span", { class: "muted" }, "at"), schedTime, schedDesc),
      field("Start a fresh full backup automatically after", h("div", { class: "row", style: { gap: "6px", alignItems: "center" } }, newFullDays, h("span", { class: "muted" }, "days (0 = never)")),
        { help: "Keeps an incremental or differential chain from growing forever unattended. Applies to both the schedule above and “Back up now” -- either one starts a fresh full on its own once the last one is this old." })),
    h("div", {}, h("button", { class: "btn primary", type: "button", onclick: save }, icon("check", 16), "Save plan")));
}

// ---- per-machine backups and restore ------------------------------------------------------------------------------------------------------------------
function machineCard(ctx, v, vid) {
  const name = (v.machines.find((m) => m.id === vid) || {}).name || vid;
  const box = h("div", { class: "stack", style: { gap: "8px" } }, h("p", { class: "muted", style: { margin: 0 } }, "Loading backups…"));
  const run = async (kind) => {
    const r = await ctx.changing(kind === "new_full" ? "Start a fresh full backup of this machine, and remove its earlier backups here." : "Back up this machine now.",
      (pw) => api(`/api/vmbackup/${vid}/run`, { admin_password: pw, kind }));
    if (r) { toast(`${TYPE_HELP[r.type] ? TYPE_HELP[r.type][0] : r.type} backup finished.`, "ok"); loadPoints(ctx, vid, box, name); }
  };
  loadPoints(ctx, vid, box, name);
  return h("div", { class: "card stack", style: { gap: "10px" } },
    h("div", { class: "row", style: { gap: "10px", alignItems: "center", flexWrap: "wrap" } }, icon("cube", 20), h("b", { style: { fontSize: "16px" } }, name), h("span", { style: { flex: 1 } }),
      h("button", { class: "btn sm", type: "button", onclick: () => run() }, icon("upload", 14), "Back up now"),
      h("button", { class: "btn sm ghost", type: "button", title: "Starts a fresh full backup and removes this machine's earlier backups here.", onclick: () => run("new_full") }, icon("refresh", 14), "New full (destroy earlier backups)")),
    box);
}

async function loadPoints(ctx, vid, box, name) {
  let r;
  try { r = await api(`/api/vmbackup/${vid}/points`); } catch (e) { clear(box).append(note("bad", e.message)); return; }
  const points = r.points.filter((p) => p.complete).slice().reverse();
  clear(box).append(points.length ? h("table", { class: "dir-table", style: { width: "100%" } },
    h("tbody", {}, points.map((p) => h("tr", {},
      h("td", {}, icon("clock", 14), " ", ago(p.time)), h("td", {}, typeChip(p.type)),
      h("td", { style: { textAlign: "right" } }, h("button", { class: "btn sm ghost", type: "button", onclick: () => restoreDialog(ctx, vid, name, p, () => loadPoints(ctx, vid, box, name)) }, icon("download", 14), "Restore…")))))) :
    h("p", { class: "muted", style: { margin: 0 } }, "No backups yet."));
}

function restoreDialog(ctx, vid, name, point, onDone) {
  const to = h("select", { class: "input", "aria-label": "Restore to" }, [["existing", `Overwrite ${name} as it is`], ["new", "Create a new machine"]].map(([k, t]) => h("option", { value: k }, t)));
  const newName = h("input", { class: "input", type: "text", maxlength: 60, value: `${name} (restored)`, "aria-label": "New machine's name", style: { display: "none" } });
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
          (pw) => api(`/api/vmbackup/${vid}/restore`, { admin_password: pw, point: point.id, to: to.value, new_name: newName.value }));
        if (!r) return false;
        toast(to.value === "new" ? "The new machine is ready." : "The machine was restored.", "ok");
        m.close(); onDone(); ctx.reload();
        return false;
      } }],
  });
  return m;
}
