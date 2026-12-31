import { h, icon, toast, modal, clear, askAdmin, confirmDialog, fmtBytes } from "../dom.js";
import { api, mode } from "../api.js";
import { S, refreshCore } from "../store.js";
import { go } from "../nav.js";
import { createMachineDialog } from "../actions.js";
import { emptyState } from "./common.js";

export function mount() {
  const preview = mode.preview;                                     // a Public Preview visitor: only offered (Windows) templates, and a quick copy of their own
  const list = h("div", { class: "grid gauto" }), running = h("div", { style: { display: "grid", gap: "10px", marginBottom: "16px" } });
  let tpls = [], jobs = [], timer = 0, gone = false;
  const seen = new Set();                                           // finished copies already announced, so each is announced once
  const how = h("ol", { class: "steps", style: { paddingLeft: "20px", display: "grid", gap: "6px" } },
    h("li", {}, "Build a machine on ", h("b", {}, "Machines → New machine"), ": install the system and the software everyone should start with. Remove anything personal. Press ", h("b", {}, "Installation finished"), " and shut it down from inside."),
    h("li", {}, "Here, press ", h("b", {}, "Copy a machine into a template"), ". The machine stays exactly as it was; the template is a sealed copy of its disk."),
    h("li", {}, "On the template, press ", h("b", {}, "Make a machine"), " and name the new machine. As many machines as you like can be made from one template."),
    h("li", {}, "The new machine is listed on ", h("b", {}, "Machines"), ". There, press ", h("b", {}, "Assign to a person…"), " to give it to someone (a domain computer is given to a domain user under Directory Services)."),
    h("li", {}, "Optional: on ", h("b", {}, "Roles"), ", choose a template as the machine to build, so each new person gets their own copy when they first sign in."));
  const el = h("div", {}, h("div", { class: "page-head" }, h("div", { style: { flex: 1 } }, h("h1", {}, "Templates"),
      h("p", {}, preview ? "A template is a ready-made machine. Pick one and get your own copy in a moment — including a Windows machine, ready to try. Your copy is switched off and deleted after your time is up." : "A template is a sealed copy of a finished machine: the operating system installed and the software ready. Copy a machine into a template, then make new, named machines from it. Each one gets a full copy of the disk. Changing a template later does not change machines that were already made.")),
    preview ? null : h("button", { class: "btn", onclick: createMachineDialog }, icon("disc", 18), "New OS machine"), preview ? null : h("button", { class: "btn primary", onclick: makeDialog }, icon("plus", 18), "Copy a machine into a template")),
    preview ? null : h("div", { class: "card", style: { marginBottom: "16px" } }, h("b", {}, "From a machine to a person"), how), running, list);

  async function visitorCreate(t) {                                 // a visitor's own machine from an offered Windows template: a background copy, with a progress card on this page (like the admin's make-a-machine)
    const name = h("input", { class: "input", maxlength: 80, placeholder: "e.g. My Windows PC", value: t.label, "aria-label": "Name your machine" });
    let m;
    const act = (busy) => [{ label: "Cancel", kind: "ghost" }, { label: busy ? "Starting…" : "Create my machine", kind: "primary", icon: "plus", disabled: busy, close: false, onclick: create }];
    async function create() {
      if (!name.value.trim()) return toast("Give your machine a name.", "error");
      m.setActions(act(true));
      try {
        await api(`/api/templates/${t.vm_id}/machine`, { name: name.value.trim() });
        m.close("ok");
        toast(`Building your machine — watch its progress below. It opens on Machines when ready, and is deleted ${S.madeMinutes} minutes after it starts.`, "ok", 9000);
        load();                                                     // show the progress card straight away, then it keeps itself up to date
      } catch (e) { toast(e.message, "error"); m.setActions(act(false)); }
    }
    m = modal({ title: `Create a machine from ${t.label}`, body: [
      h("div", { class: "field" }, h("label", {}, "Name your machine"), name),
      h("p", { class: "muted", style: { margin: 0 } }, `You get your own full copy of the ${fmtBytes(t.size)} disk. The copy runs in the background and its progress is shown on this page. It is switched off and deleted ${S.madeMinutes} minutes after it is ready.`)],
      actions: act(false) });
    setTimeout(() => name.focus(), 50);
  }

  const adminErr = (e) => toast(e.message, "error");

  async function makeDialog() {
    await refreshCore().catch(() => {});
    const ok = S.vms.filter((v) => !v.private && !v.template && !v.has_cdrom && !v.domain && !S.awake.includes(v.id) && v.state !== "suspended");
    if (!ok.length) return toast("No machine is ready to copy. It must be switched off, finished installing, not private and not a computer of the domain. Create one from New OS machine.", "info", 9000);
    const vm = h("select", { class: "input" }, ok.map((v) => h("option", { value: v.id }, `${v.name} · ${fmtBytes(v.size)}`))), label = h("input", { class: "input", maxlength: 60, "aria-label": "Template name" }), note = h("input", { class: "input", maxlength: 200, "aria-label": "Note" });
    const fill = () => { label.value = S.vms.find((v) => v.id === vm.value)?.name || ""; }; vm.onchange = fill; fill();
    const m = modal({ title: "Copy a machine into a template", kind: "admin", body: [
      h("div", { class: "field" }, h("label", {}, "Machine to copy"), vm, h("span", { class: "hint" }, "The machine is not changed. Only machines that are switched off are listed.")),
      h("div", { class: "field" }, h("label", {}, "Template name"), label), h("div", { class: "field" }, h("label", {}, "Note (optional)"), note, h("span", { class: "hint" }, "For example: Mint 22 with browser and office suite.")),
      h("div", { class: "chip warn", style: { whiteSpace: "normal", borderRadius: "14px", padding: "10px 12px" } }, icon("alert", 15), "Everything on this machine's disk goes into the template, and into every machine made from it: files, saved passwords, browser history. Remove anything personal first.")],
      actions: [{ label: "Cancel", kind: "ghost" }, { label: "Copy into a template", kind: "admin", icon: "check", close: false, onclick: async () => {
        const apw = await askAdmin("Making a template needs your admin password."); if (!apw) return;
        try { await api("/api/templates", { vm: vm.value, label: label.value, note: note.value, admin_password: apw }); m.close("ok"); toast("Copying has started. You can leave this page open or come back later.", "ok", 6000); load(); } catch (e) { adminErr(e); } } }] });
  }

  function machineDialog(t) {
    const name = h("input", { class: "input", maxlength: 80, placeholder: "For example: Front desk PC", "aria-label": "Name of the new machine" }),
      mem = h("input", { class: "input", type: "number", min: 0.25, max: 256, step: 0.25, value: +(t.mem / 1024).toFixed(2), "aria-label": "Memory in GB" }),
      cpus = h("input", { class: "input", type: "number", min: 1, max: 64, step: 1, value: t.cpus, "aria-label": "Processors" });
    const m = modal({ title: `Make a machine from ${t.label}`, kind: "admin", body: [
      h("div", { class: "field" }, h("label", {}, "Name of the new machine"), name, h("span", { class: "hint" }, "This is the name on the Machines page, where you give it to a person.")),
      h("div", { class: "row", style: { gap: "12px" } },
        h("div", { class: "field", style: { flex: 1 } }, h("label", {}, "Memory (GB)"), mem), h("div", { class: "field", style: { flex: 1 } }, h("label", {}, "Processors"), cpus)),
      h("p", { class: "muted", style: { margin: 0 } }, `It gets its own full copy of the ${fmtBytes(t.size)} disk and starts switched off. Memory and processors can be changed later in its settings.`)],
      actions: [{ label: "Cancel", kind: "ghost" }, { label: "Make machine", kind: "admin", icon: "check", close: false, onclick: async () => {
        if (!name.value.trim()) return toast("Give the new machine a name.", "error");
        const apw = await askAdmin("Making a machine needs your admin password."); if (!apw) return;
        try {
          await api(`/api/templates/${t.vm_id}/machine`, { name: name.value, mem_mb: Math.round(parseFloat(mem.value || "0") * 1024), cpus: parseInt(cpus.value || "0", 10) || 0, admin_password: apw });
          m.close("ok"); toast("Making the machine has started.", "ok", 5000); load();
        } catch (e) { adminErr(e); } } }] });
    setTimeout(() => name.focus(), 50);
  }

  async function drop(t) {
    if (!(await confirmDialog({ title: `Remove the template ${t.label}?`, message: t.copy
      ? "The template, a sealed copy kept only for making machines, is deleted. The machine it was copied from, and machines already made from it, are not touched."
      : "The machine itself stays on the Machines screen. Machines and people who already have a copy keep theirs.", confirm: "Remove template", danger: true }))) return;
    const apw = await askAdmin("Removing a template needs your admin password."); if (!apw) return;
    try { await api(`/api/templates/${t.vm_id}/delete`, { admin_password: apw }); toast("Template removed.", "ok"); await refreshCore().catch(() => {}); load(); } catch (e) { adminErr(e); }
  }

  async function dismiss(j) { try { await api(`/api/templates/jobs/${j.id}/dismiss`, {}); } catch { /* it is gone already */ } load(); }

  function jobCard(j) {
    const run = j.status === "queued" || j.status === "copying", bad = j.status === "error";
    const what = j.kind === "template" ? `Copying ${j.src_name} into the template ${j.name}` : `Making the machine ${j.name} from ${j.src_name}`;
    return h("div", { class: `card dl ${bad ? "error" : j.status === "done" ? "done" : ""}`, role: "status" },
      h("div", { class: "row", style: { flexWrap: "nowrap", gap: "10px" } }, icon(bad ? "alert" : j.status === "done" ? "check" : "disc", 20),
        h("div", { style: { flex: 1 } }, h("b", {}, run ? what : bad ? `${what}: it did not work` : j.kind === "template" ? `The template ${j.name} is ready` : `The machine ${j.name} is ready`),
          h("div", { class: "hint" }, run ? (j.status === "queued" ? "Waiting for another copy to finish." : `${j.pct || 0}% copied. This can take a few minutes for a large disk. Keep this server awake.`)
            : bad ? j.error : j.kind === "template" ? "Make a machine from it below." : "It is listed on the Machines page, switched off. Assign it to a person there.")),
        j.kind === "machine" && j.status === "done" ? h("button", { class: "btn sm primary", onclick: () => go("machines") }, "Open Machines") : null,
        !run ? h("button", { class: "btn sm", onclick: () => dismiss(j) }, "Dismiss") : null),
      run ? h("div", { class: "meter", role: "progressbar", "aria-valuemin": 0, "aria-valuemax": 100, "aria-valuenow": j.pct || 0, "aria-label": "Copy progress" }, h("i", { style: { width: `${Math.max(3, j.pct || 0)}%` } })) : null);
  }

  async function load() {
    clearTimeout(timer);
    if (document.hidden) { timer = setTimeout(load, 5000); return; }
    try { const r = await api("/api/templates"); tpls = r.templates; jobs = r.jobs || []; } catch { if (!gone) timer = setTimeout(load, 5000); return; }
    if (gone) return;
    clear(running).append(...jobs.map(jobCard));
    const fresh = jobs.filter((j) => j.status === "done" && !seen.has(j.id));
    fresh.forEach((j) => seen.add(j.id));
    if (fresh.length) refreshCore().catch(() => {});                  // a new machine is listed with the machines straight away
    clear(list);
    if (preview) {
      if (!tpls.length) list.append(h("div", { class: "card", style: { gridColumn: "1 / -1" } }, emptyState("box", "Nothing to try right now", "Ready-made machines appear here. Check back shortly.")));
      for (const t of tpls) list.append(h("div", { class: "card" },
        h("div", { class: "row", style: { flexWrap: "nowrap" } }, icon(t.offered ? "monitor" : "box", 22), h("h3", { style: { flex: 1 } }, t.offered ? t.label : "Example template"), t.busy ? h("span", { class: "chip warn" }, "Being copied") : null),
        h("div", { class: "hint" }, `${fmtBytes(t.size)} disk · ${(t.mem / 1024).toFixed(1)} GB memory · ${t.cpus} CPU${t.cpus > 1 ? "s" : ""}`),
        t.note ? h("p", { class: "muted", style: { margin: "8px 0 0" } }, t.note) : null,
        t.offered ? h("button", { class: "btn primary", style: { width: "100%", marginTop: "14px", justifyContent: "center" }, disabled: t.busy, onclick: () => visitorCreate(t) }, icon("plus", 16), `Create my machine (${S.madeMinutes} min)`)
          : h("p", { class: "hint", style: { marginTop: "12px", marginBottom: 0 } }, "Example only. Windows machines can be created here in the Public Preview.")));
      timer = setTimeout(load, jobs.some((j) => j.status === "queued" || j.status === "copying") ? 1500 : 5000);   // poll quickly while the visitor's copy runs, so the progress bar moves
      return;
    }
    if (!tpls.length) list.append(h("div", { class: "card", style: { gridColumn: "1 / -1" } }, emptyState("box", "No templates yet", "Follow the steps above, then copy your first machine into a template.", h("button", { class: "btn primary", onclick: makeDialog }, icon("plus", 18), "Copy a machine into a template"))));
    for (const t of tpls) list.append(h("div", { class: "card" }, h("div", { class: "row", style: { flexWrap: "nowrap" } }, icon("box", 22), h("h3", { style: { flex: 1 } }, t.label), t.busy ? h("span", { class: "chip warn" }, "Being copied") : null),
      h("div", { class: "hint" }, `${fmtBytes(t.size)} disk · ${(t.mem / 1024).toFixed(1)} GB memory · ${t.cpus} CPU${t.cpus > 1 ? "s" : ""}${t.copy && t.from_name ? ` · copied from ${t.from_name}` : t.copy ? "" : ` · the machine ${t.vm_name}`}`),
      t.note ? h("p", { class: "muted", style: { margin: "8px 0 0" } }, t.note) : null,
      h("div", { class: "hint", style: { marginTop: "8px" } }, h("b", {}, "Used by: "), t.roles.length ? t.roles.join(", ") : "no role yet"),
      h("button", { class: "btn primary", style: { width: "100%", marginTop: "14px", justifyContent: "center" }, onclick: () => machineDialog(t), disabled: t.busy }, icon("plus", 16), "Make a machine"),
      h("div", { class: "row", style: { marginTop: "8px", justifyContent: "flex-end" } }, h("button", { class: "btn sm", onclick: () => go("roles") }, "Roles"), h("button", { class: "btn sm danger", onclick: () => drop(t) }, "Remove template"))));
    timer = setTimeout(load, jobs.some((j) => j.status === "queued" || j.status === "copying") ? 1500 : 5000);
  }
  load();
  return { el, update() {}, destroy: () => { gone = true; clearTimeout(timer); } };
}
