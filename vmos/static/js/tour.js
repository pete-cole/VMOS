// A spotlight click-through. It drives the real UI: each step navigates to the screen it is about.
import { h, icon, $ } from "./dom.js";
import { go, here } from "./nav.js";

const STEPS = [
  { route: "home", title: "Welcome to VMOS", body: "Think of a dark building with one lit window. Each window is a complete computer, sealed and encrypted. Only one is ever awake. Everything else stays locked away. This 2-minute tour shows you around." },
  { route: "home", target: [".rail", ".tabbar"], title: "Your map", body: "Everything lives in this menu: your machines, the screen of the awake one, file search, restore points, sharing, security and help." },
  { route: "machines", target: ["#new-machine-btn"], title: "Create a machine", body: "A machine is a computer inside the computer. Start from an installer (an .iso file) or import a disk you already have. A guided 3-step wizard does the rest." },
  { route: "machines", target: [".resident"], title: "One window lit at a time", body: "This always shows what's awake. Opening another machine freezes this one exactly where you left it, and wakes the other. Memory is only ever used by one machine." },
  { route: "console", target: [".screenbox", ".cwrap"], title: "The screen is right here", body: "The awake machine's screen appears in your browser. Click it to type. Use Suspend to freeze, or Shut down to turn it off properly." },
  { route: "restore", target: ["#take-point"], title: "Rewind anything", body: "Before you try something risky, make a restore point. VMOS keeps the four newest, and you can lock one so it's never discarded." },
  { route: "files", target: [".search"], title: "Find files without starting anything", body: "Search across every machine at once, even sealed ones. Open a file, edit it, and VMOS writes the change into that machine for you." },
  { route: "home", target: [".path"], title: "Follow your path", body: "This checklist tracks what to do next: create a machine, start it, install the helper, make a restore point, back up. Click any step to jump to it." },
  { route: "security", target: ["#lock-btn", ".page-head .btn"], title: "Lock when you step away", body: "Locking seals the vault and freezes anything awake. You'll need your volume password to open it again." },
  { route: "home", title: "You're ready", body: "Start with “Create a machine”. You can replay this tour any time from Help.", final: true },
];
let active = null;

export function startTour() {
  if (active) return;
  let i = 0;
  const veil = h("div", { class: "tour-veil", onclick: (e) => e.stopPropagation() }), hole = h("div", { class: "tour-hole" });
  const pop = h("div", { class: "tour-pop", role: "dialog", "aria-label": "Guided tour" });
  document.body.append(veil, hole, pop);
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  const find = (sel) => { for (const s of sel || []) { const e = $(s); if (e && e.offsetParent !== null) return e; } return null; };

  async function show(n) {
    i = Math.max(0, Math.min(STEPS.length - 1, n)); const s = STEPS[i];
    if (here() !== s.route) { go(s.route); await wait(260); } else await wait(30);
    const t = find(s.target);
    pop.replaceChildren(h("h3", {}, s.title), h("p", {}, s.body), h("div", { class: "nav-row" }, h("div", { class: "dots" }, STEPS.map((_, k) => h("i", { class: k === i ? "on" : "" }))),
      i > 0 ? h("button", { class: "btn sm ghost", onclick: () => show(i - 1) }, "Back") : h("button", { class: "btn sm ghost", onclick: end }, "Skip"),
      s.final ? h("button", { class: "btn sm primary", onclick: () => { end(); document.getElementById("nav-machines")?.click(); } }, "Let's go") : h("button", { class: "btn sm primary", onclick: () => show(i + 1) }, "Next", icon("arrow", 15))));
    place(t);
  }
  function place(t) {
    const W = innerWidth, H = innerHeight, pw = Math.min(360, W - 28);
    if (!t) { hole.style.cssText = `left:${W / 2}px;top:${H / 2}px;width:0;height:0;box-shadow:0 0 0 9999px rgba(4,7,16,.7);`; Object.assign(pop.style, { left: `${(W - pw) / 2}px`, top: `${Math.max(20, H / 2 - 130)}px` }); return; }
    t.scrollIntoView({ block: "nearest" });
    const r = t.getBoundingClientRect(), pad = 8;
    hole.style.cssText = `left:${r.left - pad}px;top:${r.top - pad}px;width:${r.width + pad * 2}px;height:${r.height + pad * 2}px;`;
    const ph = pop.offsetHeight || 190;
    let left = r.right + 18, top = r.top;
    if (left + pw > W - 14) { left = Math.min(Math.max(14, r.left), W - pw - 14); top = r.bottom + 18; }
    if (top + ph > H - 14) top = Math.max(14, r.top - ph - 18);
    Object.assign(pop.style, { left: `${left}px`, top: `${Math.max(14, top)}px` });
  }
  const key = (e) => { if (e.key === "Escape") end(); else if (e.key === "ArrowRight") show(i + 1); else if (e.key === "ArrowLeft") show(i - 1); };
  const resize = () => show(i);
  function end() { localStorage.setItem("vmos.tour", "done"); document.removeEventListener("keydown", key); removeEventListener("resize", resize); veil.remove(); hole.remove(); pop.remove(); active = null; go("home"); }
  document.addEventListener("keydown", key); addEventListener("resize", resize);
  active = { end }; show(0);
}
