import { h, icon, mark, fmtBytes, ago, HERO_MARK, BRAND_NOTE } from "../dom.js";
import { S, active } from "../store.js";
import { go } from "../nav.js";
import { thumb, emptyState } from "./common.js";
import { createMachineDialog, openMachine, suspendActive, shutdownActive } from "../actions.js";
import { startTour, tourChooser } from "../tour.js";
import { api } from "../api.js";
import { welcomeLine } from "../previewnote.js";
import { previewIntro } from "../previewintro.js";

const greeting = () => { const hr = new Date().getHours(); return hr < 5 ? "Working late" : hr < 12 ? "Good morning" : hr < 18 ? "Good afternoon" : "Good evening"; };

export function mount() {
  const el = h("div", { class: "stack", style: { gap: "22px" } });
  let sig = "", live = null;
  function draw() {
    const vm = active(), j = S.journey || {}, ov = S.overview;
    const pv = !!(S.info && S.info.preview);                                       // the Public Preview is switched on: say welcome, and offer the comments window
    const s = JSON.stringify([vm && vm.id, vm && vm.name, S.vms.map((v) => v.id + v.state), j, ov && [ov.disk_free, ov.ram_available, ov.last_backup, ov.pending_edits, ov.kvm], pv]);
    if (s === sig) return; sig = s;
    if (live) live.stop();
    const steps = [
      { k: "machine", t: "Create your first machine", d: "Install an operating system, or import one you already have.", run: createMachineDialog },
      { k: "started", t: "Start it", d: "Open the screen and use it like any computer.", run: () => (S.vms.length ? go("machines") : createMachineDialog()) },
      { k: "checked", t: "Check it for weaknesses", d: "Yado One reads what is installed, straight from its disk, and tells you what needs updating.", run: () => go("security") },
      { k: "restore_point", t: "Make a restore point", d: "A rewind button for the machine, before you try something risky.", run: () => go("restore") },
      { k: "backup", t: "Back up your vault", d: "A safe copy you can restore if the disk ever fails.", run: () => go("security") },
    ];
    const done = steps.filter((x) => j[x.k]).length, nextK = (steps.find((x) => !j[x.k]) || {}).k;
    let bay;
    if (vm) {
      live = thumb(vm, { live: true });
      bay = h("div", { class: "bay lit" }, h("div", { class: "bay-top" }, h("span", { class: "dot lit" }), `Awake · the only machine in memory`),
        h("div", { class: "thumb", style: { cursor: "pointer" }, onclick: () => go("console") }, live.img),
        h("div", { class: "bay-body" }, h("div", { style: { flex: "1 1 240px", minWidth: 0 } }, h("h2", {}, vm.name), h("div", { class: "hint" }, `${vm.cpus} CPU${vm.cpus > 1 ? "s" : ""} · ${(vm.mem / 1024).toFixed(1)} GB memory`)),
          h("button", { class: "btn primary", onclick: () => go("console") }, icon("monitor", 18), "Open screen"), h("button", { class: "btn", onclick: suspendActive }, icon("pause", 17), "Suspend"), h("button", { class: "btn ghost", onclick: shutdownActive }, icon("power", 17), "Shut down")));
    } else {
      const last = S.shared.find((v) => v.id === S.last) || S.shared[0];
      bay = h("div", { class: "bay empty" }, h("div", { class: "bay-top" }, h("span", { class: "dot" }), "Memory bay · empty"), h("div", { class: "thumb" }, h("div", { class: "empty-art", title: BRAND_NOTE, style: { position: "relative" } }, mark(HERO_MARK), h("h3", {}, S.shared.length ? "Nothing is awake" : "Welcome to Yado One"),
        h("p", {}, S.shared.length ? "Your machines are sealed in the vault. Wake one to use it." : "Let's create your first machine. It takes about a minute."),
        h("div", { class: "row", style: { justifyContent: "center", marginTop: "14px" } }, S.shared.length ? h("button", { class: "btn primary", onclick: () => openMachine(last) }, icon("play", 17), `Start ${last.name}`) : h("button", { class: "btn primary", onclick: createMachineDialog }, icon("plus", 18), "Create a machine"), S.shared.length ? h("button", { class: "btn", onclick: () => go("machines") }, "See all machines") : null))));
    }
    const path = h("div", { class: "card" }, h("div", { class: "row" }, h("h3", { style: { flex: 1 } }, "Your path"), h("span", { class: "chip " + (done === 5 ? "ok" : "ice") }, `${done} of 5 done`)), h("div", { class: "meter " + (done === 5 ? "ok" : ""), style: { margin: "12px 0 8px" } }, h("i", { style: { width: `${done * 20}%` } })),
      h("div", { class: "path" }, steps.map((x) => h("button", { class: `pstep ${j[x.k] ? "done" : x.k === nextK ? "next" : ""}`, onclick: x.run }, h("span", { class: "tick" }, icon("check", 16)), h("span", { style: { flex: 1 } }, h("b", {}, x.t), h("span", { class: "d" }, x.d)), icon("right", 16, "faint")))),
      h("div", { class: "row", style: { marginTop: "8px" } }, h("button", { class: "btn sm ghost", onclick: () => startTour() }, icon("spark", 16), "Take the 2-minute tour"), h("button", { class: "btn sm ghost", onclick: tourChooser }, "More tours")));
    const tiles = ov ? h("div", { class: "grid g3", style: { gridTemplateColumns: "repeat(auto-fit,minmax(210px,1fr))" } },
      tile("drive", "Storage", fmtBytes(ov.disk_free) + " free", h("div", { class: "meter " + (ov.disk_free / ov.disk_total < 0.1 ? "warn" : "") }, h("i", { style: { width: `${100 - (ov.disk_free / ov.disk_total) * 100}%` } }))),
      tile("cpu", "Memory", `${fmtBytes(ov.ram_available)} free`, h("div", { class: "meter" }, h("i", { style: { width: `${100 - (ov.ram_available / ov.ram_total) * 100}%` } }))),
      tile("rewind", "Last backup", ov.last_backup ? ago(ov.last_backup) : "Never", h("div", { class: "hint" }, ov.last_backup && Date.now() / 1000 - ov.last_backup < 8 * 86400 ? "Automatic backups run weekly." : "Back up from the Security page."), !ov.last_backup),
      tile("bolt", "Speed", ov.kvm ? "Fast mode" : "Slow mode", h("div", { class: "hint" }, ov.kvm ? "Hardware virtualization is on." : "No KVM: see System for how to turn on fast mode."), !ov.kvm),
      ov.pending_edits ? tile("file", "Edits waiting", `${ov.pending_edits} file${ov.pending_edits > 1 ? "s" : ""}`, h("button", { class: "btn sm", onclick: () => go("files") }, "See status"), true) : null) : null;
    const tryItems = [
      { ic: "monitor", t: "Create a Windows machine from a template", d: "A ready-made Windows machine, copied for you in moments — on the Templates page.", run: () => go("templates") },
      { ic: "disc", t: "Create your own machine", d: "Pick a system from the live list; Yado One downloads, checks and installs it.", run: createMachineDialog },
      { ic: "shield", t: "Check a machine for weaknesses", d: "Yado One reads what is installed, straight from the disk, and says what needs updating.", run: () => go("security") },
      { ic: "share", t: "Set up a network with the firewall wizard", d: "Answer what you want to share; Yado One builds the zones and rules for you.", run: () => go("share") },
      { ic: "key", t: "Explore Directory Services", d: "Your own Active Directory: users, groups and Group Policy, in an appliance VM.", run: () => go("directory") },
    ];
    const tryCard = h("div", { class: "card" }, h("div", { class: "row" }, h("h3", { style: { flex: 1 } }, "Things to try"), h("span", { class: "chip ice" }, "Try anything")),
      h("p", { class: "muted", style: { margin: "4px 0 10px" } }, "Everything here runs on real machines. Experiment freely — your machines are deleted after your time is up."),
      h("div", { class: "path" }, tryItems.map((x) => h("button", { class: "pstep", onclick: x.run }, h("span", { class: "tick" }, icon(x.ic, 16)), h("span", { style: { flex: 1 } }, h("b", {}, x.t), h("span", { class: "d" }, x.d)), icon("right", 16, "faint")))));
    el.replaceChildren(h("div", {}, pv ? h("div", { class: "pv-head" }, h("h1", {}, greeting()), welcomeLine()) : h("h1", {}, greeting()),  h("p", { class: "muted", style: { marginTop: "6px" } }, vm ? `${vm.name} is awake. Everything else is sealed and encrypted.` : S.vms.length ? "All your machines are sealed and encrypted." : pv ? "Everything here runs on real machines. Try anything you like." : "Everything you run here stays encrypted until you open it.")),
      pv ? h("div", { class: "card pv-console-note", role: "note", style: { display: "flex", gap: "10px", alignItems: "flex-start", marginBottom: "14px" } }, icon("info", 18, "faint"),
        h("div", { style: { flex: 1 } },
          h("p", { style: { margin: 0 } }, "This is a preview of the ", h("b", {}, "admin console"), ". A non-admin user would only see — and switch between — their own machine(s) from the Portal."),
          h("button", { class: "btn sm", style: { marginTop: "10px" }, onclick: () => previewIntro(true) }, icon("spark", 15), "Watch the intro again"))) : null,
      h("div", { class: "grid home-grid" }, bay, pv ? tryCard : path), pv ? null : tiles);
  }
  const tile = (ico, title, big, extra, warn) => h("div", { class: "card", style: { padding: "18px" } }, h("div", { class: "row", style: { gap: "8px", marginBottom: "8px", color: warn ? "var(--warn)" : "var(--muted)" } }, icon(ico, 17), h("span", { style: { fontWeight: 600, fontSize: "13.5px" } }, title)), h("div", { class: "big", style: { font: "650 24px var(--display)", marginBottom: "8px" } }, big), extra);
  draw();
  api("/api/system/info").then((i) => { if (S.info && !!i.preview !== !!S.info.preview) { S.info.preview = !!i.preview; draw(); } }).catch(() => {});      // it may have been switched on or off since this console was opened
  return { el, update: draw, destroy: () => live && live.stop() };
}
