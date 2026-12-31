// The Public Preview welcome splash: a short, tabbed introduction to Yado One (what it is, how it differs, what is inside),
// then an invitation to take the guided walkthrough (tour.js, the "preview" tour) or to start exploring. Skippable at any time.
import { h, icon, modal, mark } from "./dom.js";
import { startTour } from "./tour.js";

const KEY = "vmos.preview.intro";

const PAGES = [
  { id: "what", tab: "What it is", title: "One safe place for all your IT",
    lead: "“Yado” means inn — a safe place to stay. Yado One keeps your whole IT setup in one place, on your own hardware.",
    points: [
      ["cube", "Every machine is a real computer", "A complete Windows or Linux computer, running inside this one. Wake the ones you need; the rest stay sealed."],
      ["lock", "Sealed and encrypted", "Everything lives in an encrypted vault you control. A machine is unreadable until you open it — on disk, in backups, everywhere."],
      ["share", "Yours, start to finish", "It runs on your own server. No cloud account to depend on, no per-seat bill, nothing to lose if a provider changes its mind."],
    ] },
  { id: "diff", tab: "How it's different",
    title: "Ten products' worth of IT, as one",
    lead: "Most setups bolt together a hypervisor, a directory, a database host, a NAS, a firewall, backup software and a security suite. Yado One is all of it, already wired together.",
    points: [
      ["key", "Your own Active Directory, built in", "Real Active Directory (Samba) in its own appliance, always on — users, groups and Group Policy — with no separate server to stand up."],
      ["eye", "Security by behaviour, not virus lists", "SmartSecurity learns how your machines normally behave and catches ransomware and data theft by what they do — not by matching a list that is always out of date."],
      ["search", "No agents to install", "It reads machines straight from their disks — for files and for known vulnerabilities — so there is nothing to deploy inside them and nothing to keep updated."],
      ["shield", "It looks after itself", "Daily vulnerability checks with one-click patching that proves the fix, automatic backups, and a weekly outside-in scan of your own front door."],
    ] },
  { id: "inside", tab: "What's inside",
    title: "Everything from one menu",
    grid: [
      ["cube", "Machines", "Make, run and manage encrypted Windows and Linux computers."],
      ["monitor", "Screen", "The awake machine's screen, right in your browser — nothing to install."],
      ["key", "Directory Services", "Your own Active Directory: users, groups and Group Policy."],
      ["db", "Databases", "PostgreSQL, MariaDB and Redis in a managed appliance, with a wizard."],
      ["drive", "Storage", "Drives, pools, RAID, shares and cloud connections, encrypted."],
      ["share", "Firewall", "A full firewall in plain words, with a guided set-up wizard and VPN."],
      ["disc", "Backup & recovery", "Scheduled backups and restore points you can roll back to."],
      ["shield", "Vulnerability Patching", "Daily checks against public databases, patched with one click."],
      ["eye", "SmartSecurity", "Behaviour-based protection that learns your normal and quarantines threats."],
    ] },
  { id: "start", tab: "Take a look", title: "This is the admin console",
    lead: "You are looking at what an administrator sees. An everyday user would only see and switch between their own machine, from the Portal.",
    points: [
      ["clock", "Try anything", "Machines you create here are your own and switch off and delete about 30 minutes after they start. Experiment freely."],
      ["spark", "A guided walkthrough", "Want a quick tour? It highlights each area in turn and tells you what it does. You can skip it at any time and explore on your own."],
    ], cta: true },
];

export function previewIntro(force) {
  if (!force) { try { if (localStorage.getItem(KEY)) return; } catch { /* private window: show it */ } }
  let idx = 0;
  const tabs = h("div", { class: "pvi-tabs", role: "tablist" });
  const body = h("div", { class: "pvi-body" });
  const m = modal({ title: "", wide: true, body: [
    h("div", { class: "pvi-head" }, h("div", { class: "pvi-logo" }, mark(52, 4, false)), h("div", {}, h("h2", { style: { margin: 0 } }, "Welcome to Yado One"), h("p", { class: "muted", style: { margin: "2px 0 0" } }, "A two-minute introduction — skip whenever you like."))),
    tabs, body,
  ], actions: [] });

  function remember() { try { localStorage.setItem(KEY, "seen"); } catch { /* private window */ } }
  m.done.then(remember);                                                   // closing with the ✕ or Esc counts as seen too, so it does not pop back next time
  function tour() { remember(); m.close(); setTimeout(() => startTour("preview"), 240); }
  function explore() { remember(); m.close(); }

  function draw() {
    const p = PAGES[idx];
    tabs.replaceChildren(...PAGES.map((pg, k) => h("button", { class: `pvi-tab ${k === idx ? "on" : ""}`, role: "tab", "aria-selected": k === idx ? "true" : "false", onclick: () => { idx = k; draw(); } }, pg.tab)));
    const content = [h("h3", { class: "pvi-title" }, p.title)];
    if (p.lead) content.push(h("p", { class: "pvi-lead" }, p.lead));
    if (p.points) content.push(h("div", { class: "pvi-points" }, p.points.map(([ic, t, d]) => h("div", { class: "pvi-point" }, h("span", { class: "pvi-ic" }, icon(ic, 20)), h("div", {}, h("b", {}, t), h("div", { class: "hint" }, d))))));
    if (p.grid) content.push(h("div", { class: "pvi-grid" }, p.grid.map(([ic, t, d]) => h("div", { class: "pvi-cell" }, icon(ic, 18), h("div", {}, h("b", {}, t), h("div", { class: "hint" }, d))))));
    const last = idx === PAGES.length - 1;
    content.push(h("div", { class: "pvi-foot" },
      h("button", { class: "btn ghost", onclick: explore }, "Skip — explore on my own"),
      h("div", { class: "pvi-dots" }, PAGES.map((_, k) => h("i", { class: k === idx ? "on" : "", onclick: () => { idx = k; draw(); } }))),
      idx > 0 ? h("button", { class: "btn", onclick: () => { idx--; draw(); } }, "Back") : h("span", {}),
      last || p.cta ? h("button", { class: "btn primary", onclick: tour }, icon("spark", 16), "Take the guided tour")
        : h("button", { class: "btn primary", onclick: () => { idx++; draw(); } }, "Next", icon("arrow", 15))));
    body.replaceChildren(h("div", { class: "pvi-page", role: "tabpanel" }, ...content));
  }
  draw();
  return m;
}
