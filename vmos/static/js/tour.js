// Spotlight click-throughs. Each tour drives the real UI: every step navigates to the screen it is about, and may open a tab first.
import { h, icon, $, modal } from "./dom.js";
import { go, here } from "./nav.js";

const TOURS = {
  welcome: {
    key: "vmos.tour", label: "Welcome to Yado One", minutes: 2, after: "home", about: "Machines, the screen, restore points, file search and where everything is.",
    steps: [
      { route: "home", title: "Welcome to Yado One", body: "Yado means inn, a safe place to stay. Yado One is one safe place for all your IT. Each machine is a complete computer, sealed and encrypted. Only the ones you wake are open. Everything else stays locked away. This 2-minute tour shows you around." },
      { route: "home", target: [".rail", ".tabbar"], title: "Your map", body: "Everything lives in this menu: your machines, the screen of the awake one, file search, restore points, sharing and network, security and vulnerabilities, and help." },
      { route: "machines", target: ["#new-machine-btn"], title: "Create a machine", body: "A machine is a computer inside the computer. Start from an installer (an .iso file) or import a disk you already have. A guided 3-step wizard does the rest." },
      { route: "machines", target: [".resident"], title: "Windows that are lit", body: "This always shows what's awake. Several machines can be awake at once while the server has room; if it has not, Yado One says so and you turn one off first. Memory is only used by the machines that are awake." },
      { route: "console", target: [".screenbox", ".cwrap"], title: "The screen is right here", body: "The awake machine's screen appears in your browser. Click it to type. Use Suspend to freeze, or Shut down to turn it off properly." },
      { route: "restore", target: ["#take-point"], title: "Rewind anything", body: "Before you try something risky, make a restore point. Yado One keeps the four newest, and you can lock one so it's never discarded." },
      { route: "files", target: [".search"], title: "Find files without starting anything", body: "Search across every machine at once, even sealed ones. Open a file, edit it, and Yado One writes the change into that machine for you." },
      { route: "home", target: [".path"], title: "Follow your path", body: "This checklist tracks what to do next: create a machine, start it, check it for weaknesses, make a restore point, back up. Click any step to jump to it." },
      { route: "security", target: ["#lock-btn", ".page-head .btn"], title: "Lock when you step away", body: "Locking seals the vault and freezes anything awake. You'll need your volume password to open it again." },
      { route: "home", title: "You're ready", body: "Start with “Create a machine”. There are two more tours for the firewall and for security and vulnerabilities. Replay any of them from the ✨ button.", final: true },
    ],
  },
  preview: {
    key: "vmos.preview.tour", label: "Tour the console", minutes: 3, after: "home", about: "A walk through each area of the console and what it does.",
    steps: [
      { route: "home", target: [".rail", ".tabbar"], title: "This is your map", body: "Every part of Yado One lives in this menu, and we'll visit each one. Press Skip or Escape at any time to stop and explore on your own." },
      { route: "machines", target: ["#nav-machines"], title: "Machines", body: "Make and run complete Windows and Linux computers, each sealed and encrypted. Wake only the ones you need. Create one from an installer, or stamp one out from a template." },
      { route: "console", target: ["#nav-console"], title: "Screen", body: "The awake machine's screen appears right here in your browser — nothing to install. Click to type; Suspend to freeze; Shut down to switch it off." },
      { route: "directory", target: ["#nav-directory"], title: "Directory Services", body: "Your own Active Directory — real, in its own always-on appliance. Create users and groups and set real Group Policy that Windows reads. This preview's directory is a safe, made-up one." },
      { route: "templates", target: ["#nav-templates"], title: "Templates", body: "Seal a finished machine as a reusable template, then stamp out new machines from it in seconds. A ready-made Windows template is offered here for you to try." },
      { route: "files", target: ["#nav-files"], title: "Find files", body: "Search for files across every machine at once — even sealed ones, without starting them. Open a file, change it, and Yado One writes it back into the machine for you." },
      { route: "restore", target: ["#nav-restore"], title: "Restore points", body: "Before anything risky, take a restore point. Yado One keeps the newest few and lets you lock one so it's never discarded — then rewind in one click." },
      { route: "share", target: ["#nav-share"], title: "Firewall", body: "A complete firewall in plain words. The “Start here” wizard asks what you're trying to do and builds the zones, rules and VPN for you — then checks it works before anything changes." },
      { route: "databases", target: ["#nav-databases"], title: "Databases", body: "PostgreSQL, MariaDB and Redis in a managed appliance. A wizard sets one up, with maintenance, schedules and its own vulnerability watch. Walk the setup here — nothing is really built in the preview." },
      { route: "security", target: ["#nav-security"], title: "Vulnerability Patching", body: "Yado One reads every machine straight from its disk, compares it with public vulnerability databases every day, and patches with one click — then reads the machine again to prove the fix." },
      { route: "system", target: ["#nav-system"], title: "System", body: "Is the server healthy and ready? Its self-test even boots a tiny machine from your own encrypted vault to prove the whole path works end to end." },
      { route: "home", target: [".howto", "[data-howto]"], title: "Help is on every page", body: "Every page has a “How to use this page” button at the top that opens the guide for exactly that screen. Look for it whenever you want more detail." },
      { route: "home", title: "You're ready", body: "That's the tour. Explore anything you like — machines you make delete themselves after about 30 minutes. Replay this any time from the ✨ button at the top.", final: true },
    ],
  },
  network: {
    key: "vmos.tour.network", label: "Network and firewall", minutes: 3, after: "share", about: "Zones, access rules, roles that write rules, publishing, filtering, VPN and testing.",
    nudgeTitle: "New: a full firewall, with a guided start", nudge: "Say what you are trying to do and Yado One sets up the zones, rules and VPN for you. A 3-minute tour shows where each part is.",
    steps: [
      { route: "share", target: [".page-head"], title: "Your firewall", body: "This page is a full firewall in plain words. Machines live in zones. Rules say who may talk to whom. Anything you haven't allowed is blocked. This tour shows each part." },
      { route: "share", click: "#ntab-start", target: ["#ntab-start"], title: "Start here", body: "Not sure where to begin? Pick what you are trying to do, such as giving an app access to the web or a database, or letting computers outside Yado One sign in to Active Directory. Yado One asks a few plain questions, shows what it will change, checks that it works, and only then changes anything." },
      { route: "share", click: "#ntab-setups", target: ["#ntab-setups"], title: "My set-ups", body: "Everything Start here made, with a friendly way to change it, test it again, switch it off or remove it, and to change the VPN or move a machine." },
      { route: "share", click: "#ntab-outside", target: ["#ntab-outside"], title: "Outside computers", body: "Windows, Linux and Mac computers outside Yado One that need to sign in to your directory: who may, and exactly what to type on each." },
      { route: "share", click: "#ntab-overview", target: ["#ntab-overview"], title: "Overview", body: "Your zones at a glance: who is in each one, whether its machines may talk to each other, and where each zone can reach. The status line tells you when the last change was applied." },
      { route: "share", click: "#ntab-zones", target: ["#ntab-zones"], title: "Zones", body: "A zone is a separate network, like a VLAN. Machines in the same zone can talk to each other (turn that off for strict separation). A person's role decides which zone their machine joins." },
      { route: "share", click: "#ntab-rules", target: ["#ntab-rules"], title: "Access rules", body: "A grid shows which zone may reach which. Click a square to open or close a door, or write exact rules: who, to what, which service, and when. Rules that roles write for people appear here too, marked as automatic." },
      { route: "roles", target: [".page-head"], title: "Roles write rules for you", body: "Give a role a zone, say what its people may reach and whether they may use the VPN. Yado One then creates the matching rules for every person and machine in it. Add someone to the role and the rules follow. Remove them and the rules go." },
      { route: "share", click: "#ntab-publish", target: ["#ntab-publish"], title: "Publish", body: "Make a service inside a machine reachable from outside (a port forward), or share the server's Internet address with machines." },
      { route: "share", click: "#ntab-objects", target: ["#ntab-objects"], title: "Objects", body: "Reusable building blocks: addresses and groups, services (ports) and schedules. Name them once and use them in any rule." },
      { route: "share", click: "#ntab-names", target: ["#ntab-names"], title: "Addresses and names", body: "Give a machine a fixed address, give machines names others can use, and choose the servers that look up website names." },
      { route: "share", click: "#ntab-limits", target: ["#ntab-limits"], title: "Speed limits", body: "Stop one machine from using the whole line. Give a zone, a machine or a kind of traffic its share." },
      { route: "share", click: "#ntab-filter", target: ["#ntab-filter"], title: "Web filtering", body: "Block whole categories of websites by zone or person, on a schedule if you like. It works at the name lookup, so nothing needs installing in the machines." },
      { route: "share", click: "#ntab-threat", target: ["#ntab-threat"], title: "Threat blocking", body: "Automatically drop traffic to and from known-bad addresses and chosen countries, and slow down floods. The lists refresh by themselves." },
      { route: "share", click: "#ntab-vpn", target: ["#ntab-vpn"], title: "VPN", body: "Reach your machines from a phone or laptop: add a device, then scan its QR code with the WireGuard app. You can also join two sites together. Roles decide what each person's devices may reach." },
      { route: "share", click: "#ntab-test", target: ["#ntab-test"], title: "Test", body: "Ask “would this connection be allowed?” and see the exact rule that decides, before anyone runs into the problem." },
      { route: "share", click: "#ntab-history", target: ["#ntab-history"], title: "History", body: "Every change is kept. If something goes wrong, go back to any earlier version with one click. Going back is itself a change, so nothing is lost.", },
      { route: "share", click: "#ntab-overview", title: "You're set", body: "Start with Overview and Zones. Every change asks for your admin password and is checked before it is applied. Replay this tour any time from the ✨ button.", final: true },
    ],
  },
  security: {
    key: "vmos.tour.security", label: "Security and vulnerabilities", minutes: 3, after: "security", about: "The daily vulnerability check, what is installed where, one-click patching and how patches are verified.",
    nudgeTitle: "New: vulnerability checks and one-click patching", nudge: "Yado One keeps a list of what is installed on each machine, checks it every day against public vulnerability databases, and can patch for you. A 3-minute tour shows how.",
    steps: [
      { route: "security", target: [".page-head"], title: "Vulnerability Patching", body: "Software has flaws, and new ones are published every day. Yado One keeps a list of what is installed on each machine, compares it with public vulnerability databases every day, and tells you which machines are affected. This tour shows how it works." },
      { route: "security", target: [".vhead"], title: "Where you stand", body: "One look tells you the state of things: how many known weaknesses there are, how many attackers are already exploiting, how many can be patched with one click, and how many machines have been read. The red number on the menu says the same." },
      { route: "security", target: ["#v-check"], title: "Check now", body: "Reads every machine straight from its disk and asks the public sources for anything new. It changes nothing, starts nothing and interrupts nobody." },
      { route: "security", click: "#vtab-vulns", target: [".vcve", ".vbar"], title: "Vulnerabilities", body: "Every known weakness, worst first: the ones attackers are using now, then the newest, then by severity. Each says in plain words which machines have which software installed and what fixes it. Open “Details” for the full list of machines." },
      { route: "security", click: "#vtab-vulns", target: ["#v-patch-all", ".vcve .btn.primary", "#v-check"], title: "One click to patch", body: "Patch one weakness, one machine, or everything. You see exactly what will be installed first. Yado One makes a restore point, installs the updates, restarts the machine if the update needs it, and then reads the machine again to prove the weakness is gone. Only what that second reading confirms is shown as fixed." },
      { route: "security", click: "#vtab-machines", target: ["#vtab-machines", ".mcard"], title: "Machines and software", body: "How well each machine has been read, what is installed on it, and buttons to check it, patch it, or restart it. Machines that belong to one person cannot be read from here, so patch their template instead. The server Yado One runs on is listed too, with the commands to update it." },
      { route: "security", click: "#vtab-history", target: ["#vtab-history", ".card"], title: "Alerts and history", body: "Every alert that was sent, every patch with its proof, and every daily check with which sources answered. If a patch did not work, the reason is written here in plain words." },
      { route: "security", click: "#vtab-sources", target: ["#vtab-sources", ".card"], title: "Sources and alerts", body: "See which public sources are used and whether they answered, choose when the daily check runs, and be told by e-mail or a web hook when something new is found. Use the test buttons to make sure the message arrives." },
      { route: "security", click: "#vtab-log", target: ["#vtab-log", ".card"], title: "Activity log", body: "A tamper-evident record of everything that happened. Every patch, restart and setting you change is written to it. (Your two system passwords and the Lock button now live on the Developers page.)" },
      { route: "security", click: "#vtab-vulns", title: "You're set", body: "Start with “Check now”, then “Patch everything” when it offers. Nothing has to be installed in your machines: Yado One reads them from their disks. Replay this tour any time from the ✨ button.", final: true },
    ],
  },
};
let active = null;

export const tourList = (preview = false) => Object.entries(TOURS).filter(([id, t]) => t.steps.length && (preview ? id === "preview" : id !== "preview")).map(([id, t]) => ({ id, label: t.label, minutes: t.minutes, about: t.about, done: localStorage.getItem(t.key) === "done" }));
export const defineTour = (id, patch) => { Object.assign(TOURS[id], patch); };

/** A small card for the top of a page: offered once, until it is taken or put off. Returns null when it should not show. */
export function tourNudge(name) {
  const t = TOURS[name];
  if (!t || !t.steps.length || localStorage.getItem(t.key) || active) return null;
  const box = h("div", { class: "nudge", role: "note" }, icon("spark", 22, "ice"), h("div", { style: { flex: "1 1 260px", minWidth: 0 } }, h("b", {}, t.nudgeTitle), h("div", { class: "hint" }, t.nudge)),
    h("button", { class: "btn sm primary", onclick: () => { box.remove(); startTour(name); } }, "Show me, ", `${t.minutes} min`), h("button", { class: "btn sm ghost", onclick: () => { try { localStorage.setItem(t.key, "later"); } catch { /* private window */ } box.remove(); } }, "Not now"));
  return box;
}

export function tourChooser(preview = false) {
  const list = h("div", { class: "stack", style: { gap: "10px" } });
  const m = modal({ title: "Take a tour", body: [h("p", { class: "muted", style: { marginBottom: "12px" } }, "Pick one. Each takes a few minutes and walks through the real screens."), list], actions: [{ label: "Close", kind: "ghost" }] });
  for (const t of tourList(preview)) list.append(h("button", { class: "libitem", style: { textAlign: "left", cursor: "pointer", width: "100%" }, onclick: () => { m.close(); setTimeout(() => startTour(t.id), 220); } },
    icon(t.done ? "check" : "spark", 20), h("div", { style: { flex: 1 } }, h("b", {}, t.label), h("div", { class: "hint" }, `${t.about} · about ${t.minutes} min`)), icon("right", 16, "faint")));
  return m;
}

export function startTour(name = "welcome") {
  const T = TOURS[name];
  if (active || !T || !T.steps.length) return;
  const STEPS = T.steps;
  let i = 0;
  const veil = h("div", { class: "tour-veil", onclick: (e) => e.stopPropagation() }), hole = h("div", { class: "tour-hole" });
  const pop = h("div", { class: "tour-pop", role: "dialog", "aria-label": `Guided tour: ${T.label}` });
  document.body.append(veil, hole, pop);
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  const find = (sel) => { for (const s of sel || []) { const e = $(s); if (e && e.offsetParent !== null) return e; } return null; };
  // The screen under a step may still be loading: look for the target for a couple of seconds before giving up and showing the step in the middle.
  async function seek(sel) { for (let k = 0; k < 24; k++) { const t = find(sel); if (t || !sel) return t; await wait(100); } return null; }

  async function show(n) {
    i = Math.max(0, Math.min(STEPS.length - 1, n)); const s = STEPS[i], mine = i;
    if (here() !== s.route) { go(s.route); await wait(260); } else await wait(30);
    if (s.click) { const b = await seek([s.click]); if (b) b.click(); await wait(80); }
    const t = await seek(s.target);
    if (mine !== i || !active) return;                                   // the person moved on while this step was still looking
    pop.replaceChildren(h("h3", {}, s.title), h("p", {}, s.body), h("div", { class: "nav-row" }, h("div", { class: "dots" }, STEPS.map((_, k) => h("i", { class: k === i ? "on" : "" }))),
      i > 0 ? h("button", { class: "btn sm ghost", onclick: () => show(i - 1) }, "Back") : h("button", { class: "btn sm ghost", onclick: end }, "Skip"),
      s.final ? h("button", { class: "btn sm primary", onclick: () => { end(); if (T.after === "home") document.getElementById("nav-machines")?.click(); } }, "Let's go") : h("button", { class: "btn sm primary", onclick: () => show(i + 1) }, "Next", icon("arrow", 15))));
    place(t);
  }
  function place(t) {
    const W = innerWidth, H = innerHeight, pw = Math.min(360, W - 28);
    if (!t) { hole.style.cssText = `left:${W / 2}px;top:${H / 2}px;width:0;height:0;box-shadow:0 0 0 9999px rgba(4,7,16,.7);`; Object.assign(pop.style, { left: `${(W - pw) / 2}px`, top: `${Math.max(20, H / 2 - 130)}px` }); return; }
    t.scrollIntoView({ block: "nearest", inline: "nearest" });
    let r = t.getBoundingClientRect();
    // “nearest” leaves the target flush against an edge, where the top bar or the phone's tab bar covers it: bring it clear of both.
    if (r.top < 84 || r.bottom > H - 84) { t.scrollIntoView({ block: "center", inline: "nearest" }); r = t.getBoundingClientRect(); }
    const pad = 8;
    hole.style.cssText = `left:${r.left - pad}px;top:${r.top - pad}px;width:${r.width + pad * 2}px;height:${r.height + pad * 2}px;`;
    const ph = pop.offsetHeight || 190;
    let left = r.right + 18, top = r.top;
    if (left + pw > W - 14) { left = Math.min(Math.max(14, r.left), W - pw - 14); top = r.bottom + 18; }
    if (top + ph > H - 14) top = Math.max(14, r.top - ph - 18);
    Object.assign(pop.style, { left: `${left}px`, top: `${Math.max(14, top)}px` });
  }
  const key = (e) => { if (e.key === "Escape") end(); else if (e.key === "ArrowRight") show(i + 1); else if (e.key === "ArrowLeft") show(i - 1); };
  const resize = () => show(i);
  function end() { try { localStorage.setItem(T.key, "done"); } catch { /* private window */ } document.removeEventListener("keydown", key); removeEventListener("resize", resize); veil.remove(); hole.remove(); pop.remove(); active = null; go(T.after); }
  document.addEventListener("keydown", key); addEventListener("resize", resize);
  active = { end, name }; show(0);
}
