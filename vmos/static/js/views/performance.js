import { h, clear, fmtBytes } from "../dom.js";
import { api } from "../api.js";
import { awakeVms } from "../store.js";
import { mountStorage } from "./storageuse.js";

// How hard the server is working: one square per logical processor core (yellow while it works),
// a memory graph (black, yellow grid), the list of who holds the memory and (views/storageuse.js) the disk: how full, who uses it and a clean-up button. The server samples every couple of seconds and keeps about 20 minutes.
const SPANS = [[60, "1 minute"], [300, "5 minutes"], [1200, "20 minutes"]];
const KEEP = 1200;
const POLL = 2000;
const POLL_CORES = 125;   // the processor grid alone redraws this often (1/8 second), far faster than the rest of the page
const INK = { grid: "rgba(255,194,75,.2)", frame: "rgba(255,194,75,.55)", text: "rgba(255,194,75,.8)", line: "#ffc24b" };

/** How many squares go side by side: 16 cores make 4 × 4, 8 make 4 × 2, 2 make 2 × 1. */
export function gridCols(n) {
  if (n <= 3) return Math.max(1, n);
  if (n <= 4) return 2;
  if (n <= 6) return 3;
  if (n <= 8) return 4;
  if (n <= 9) return 3;
  if (n > 16 && n % 8 === 0) return 8;
  return Math.ceil(Math.sqrt(n));
}
/** How lit a core looks: its load, lifted a little so that a core doing a little work is still seen. 0 is dark, 1 is fully yellow. */
export const glow = (pct) => Math.sqrt(Math.min(100, Math.max(0, pct || 0)) / 100);

const gcd = (a, b) => (b ? gcd(b, a % b) : a);
/** A fixed, honest rearrangement of which grid cell shows which mCore. A logical core cannot be read any finer than its own one busy
 * percent, so its mCores always carry the very same number as each other -- there is no faking a real difference between them. What this
 * changes is only where each of those identical numbers is drawn: instead of sitting together as one obvious block, they land at a fixed
 * stride around the grid (coprime with the square count, so it reaches every cell exactly once), so a core's own group reads as scattered
 * points rather than a 2×2 or 1×4 patch. The stride is fixed per core count, not reshuffled on every redraw, so a given square keeps meaning
 * the same mCore poll after poll -- otherwise the grid would be unreadable as anything other than noise. */
export function scatterOrder(n) {
  if (n < 2) return Array.from({ length: n }, (_, i) => i);
  let step = Math.round(n * 0.6180339887498949) || 1;             // golden-ratio stride: spreads consecutive indices evenly around the ring
  while (gcd(step, n) !== 1) step = (step % n) + 1;
  return Array.from({ length: n }, (_, i) => (i * step) % n);
}

const pc = (x, y) => `${((x / y) * 100).toFixed(x / y < 0.1 ? 1 : 0)}%`;
const clock = (t) => new Date(t * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const lbl = (secs) => (secs >= 60 ? `−${Math.round(secs / 60)}m` : `−${secs}s`);

export function mount() {
  let pts = [], since = 0, data = null, span = 300, hoverT = null, busy = false, timer = null, coresTimer = null, ro = null;

  // ---- processor
  const cells = [];
  const grid = h("div", { class: "cores", role: "group", "aria-label": "Processor cores" });
  const cpuHead = h("div", { class: "muted", style: { fontSize: "13.5px" } }, "Reading the processor…");
  const cpuNote = h("p", { class: "hint", style: { marginTop: "14px" } });
  // The grid of squares redraws itself far more often (every POLL_CORES) than the rest of the page: that is all this one function touches.
  function paintCoreValues(cores) {
    if (cells.length !== cores.length) {
      cells.length = 0; clear(grid);
      const order = scatterOrder(cores.length), slots = new Array(cores.length);
      cores.forEach((_, i) => { const n = h("span", { class: "pc" }); const c = h("div", { class: "core", role: "img" }, n); c._n = n; c._i = i; cells.push(c); slots[order[i]] = c; });
      slots.forEach((c) => grid.append(c));                   // appended in scattered order: cells[i] still means the i-th mCore, wherever it lands on screen
      grid.style.setProperty("--cols", gridCols(cores.length));
    }
    cores.forEach((v, i) => {
      const c = cells[i], u = glow(v);
      c.style.setProperty("--p", `${Math.round(u * 100)}%`); c.style.setProperty("--q", `${Math.max(0, Math.round(100 - u * 250))}%`); c.style.setProperty("--g", `${(u * 20).toFixed(1)}px`);
      c.classList.toggle("hot", u > 0.55); c._n.textContent = Math.round(v);
      c.setAttribute("aria-label", `mCore ${i + 1}: ${Math.round(v)}% busy`); c.title = `mCore ${i + 1}: ${Math.round(v)}% busy`;
    });
  }
  function paintCores(cpu) {
    paintCoreValues(cpu.mcores);
    const ups = awakeVms(), perCore = cpu.mcores.length / cpu.cores.length;
    clear(cpuHead).append(h("b", { style: { color: "var(--text)", fontSize: "15px" } }, `${cpu.count} logical cores`), ` · ${Math.round(cpu.busy)}% busy`, cpu.model ? h("div", { class: "hint" }, cpu.model) : null);
    clear(cpuNote).append(`Each square is one mCore, a finer unit than a whole logical core (${perCore} squares to one): yellow while its core works, dark while it waits. `
      + `A logical core cannot be measured any finer than its own one number, so its ${perCore} mCores always show that same number \u2014 scattered around the grid rather than sitting together, so no core reads as a single block. The number is how busy that core is, in percent.`,
      cpu.load.length ? ` Load average ${cpu.load.join(" · ")}.` : "", ups.length ? ` ${ups.map((v) => `“${v.name}” (up to ${v.cpus})`).join(", ")} ${ups.length === 1 ? "is" : "are"} awake.` : "");
  }

  // ---- memory
  const stats = h("div", { class: "pstats" });
  const readout = h("div", { class: "pread" }, "Reading memory…");
  const svg = new DOMParser().parseFromString('<svg xmlns="http://www.w3.org/2000/svg" class="pgraph" role="img" aria-label="Memory in use over time"></svg>', "image/svg+xml").documentElement;
  const graph = h("div", { class: "pbox" }, document.importNode(svg, true));
  const gsvg = graph.firstChild;
  const segs = h("div", { class: "seg", role: "group", "aria-label": "How far back the graph goes" }, SPANS.map(([s, t]) => h("button", { type: "button", "aria-pressed": String(s === span), "data-span": s, onclick: () => { span = s; segs.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(+b.dataset.span === span))); draw(); } }, t)));
  const uses = h("div", { class: "uses", id: "mem-uses" });

  function paintMemory(m) {
    clear(stats).append(
      h("div", {}, h("span", { class: "k" }, "Total memory"), h("b", {}, fmtBytes(m.total))),
      h("div", {}, h("span", { class: "k" }, "In use"), h("b", { class: "lit" }, fmtBytes(m.used)), h("span", { class: "d" }, pc(m.used, m.total))),
      h("div", {}, h("span", { class: "k" }, "Available"), h("b", {}, fmtBytes(m.available)), h("span", { class: "d" }, pc(m.available, m.total))),
      m.swap_total ? h("div", {}, h("span", { class: "k" }, "Swap in use"), h("b", {}, fmtBytes(m.swap_used)), h("span", { class: "d" }, `of ${fmtBytes(m.swap_total)}`)) : null);
    gsvg.setAttribute("aria-label", `Memory: ${fmtBytes(m.used)} in use of ${fmtBytes(m.total)}, ${fmtBytes(m.available)} available`);
  }

  function paintUses(d) {
    const m = d.memory, rows = d.uses;
    clear(uses).append(h("div", { class: "uhead" }, h("b", {}, "What is using the memory"), h("span", { class: "muted" }, `${fmtBytes(m.used)} in use of ${fmtBytes(m.total)}`)),
      ...rows.map((r) => {
        const sub = r.kind === "machine" ? (r.given ? `given ${fmtBytes(r.given)}` : "")
          : r.kind === "vmos" ? (r.index ? `this program · its Find files index is ${fmtBytes(r.index.db_bytes)}${r.index.overlay_prunable ? `, ${r.index.overlay_prunable} old file edits no longer needed are cleared automatically` : ""}` : "this program")
          : r.kind === "helper" ? `${r.count} started by Yado One (updates, file work)` : r.kind === "system" ? "the system itself" : r.count > 1 ? `${r.count} programs` : "";
        return h("div", { class: `urow ${r.kind}` }, h("div", { class: "who" }, h("b", {}, r.label), sub ? h("span", { class: "hint" }, sub) : null),
          h("div", { class: "ubar", "aria-hidden": "true" }, h("i", { style: { width: `${Math.max(0.6, (r.bytes / m.total) * 100).toFixed(1)}%` } })), h("div", { class: "amt" }, fmtBytes(r.bytes)), h("div", { class: "share" }, pc(r.bytes, m.total)));
      }),
      h("div", { class: "urow avail" }, h("div", { class: "who" }, h("b", {}, "Available"), h("span", { class: "hint" }, `${fmtBytes(m.free)} free, plus ${fmtBytes(Math.max(0, m.available - m.free))} of saved copies of files that is given back the moment a program needs it`)),
        h("div", { class: "ubar", "aria-hidden": "true" }, h("i", { style: { width: `${Math.max(0.6, (m.available / m.total) * 100).toFixed(1)}%` } })), h("div", { class: "amt" }, fmtBytes(m.available)), h("div", { class: "share" }, pc(m.available, m.total))));
  }

  // ---- the graph
  function draw() {
    const w = Math.max(280, Math.floor(graph.clientWidth || 640)), ht = w < 520 ? 230 : 300, total = data ? data.memory.total : 0;
    gsvg.setAttribute("viewBox", `0 0 ${w} ${ht}`); gsvg.setAttribute("width", w); gsvg.setAttribute("height", ht);
    if (!total || pts.length < 2) { gsvg.innerHTML = `<text x="${w / 2}" y="${ht / 2}" text-anchor="middle" fill="${INK.text}" font-size="13">Collecting the first readings…</text>`; return; }
    const L = 58, R = 14, T = 22, B = 26, pw = w - L - R, ph = ht - T - B, end = pts[pts.length - 1][0], t0 = end - span;
    const x = (t) => L + ((t - t0) / span) * pw, y = (b) => T + ph - Math.min(1, b / total) * ph;
    const vis = pts.filter((p) => p[0] >= t0 - 6), first = vis.findIndex((p) => p[0] >= t0), from = Math.max(0, first - 1);
    const seen = vis.slice(from);
    if (from < first && first > 0 && seen.length > 1) {                                  // the line starts exactly at the left edge, on the way from the point before it
      const a = seen[0], b = seen[1], f = (t0 - a[0]) / (b[0] - a[0]);
      seen[0] = [t0, a[1] + (b[1] - a[1]) * f, a[2] + (b[2] - a[2]) * f, a[3] + (b[3] - a[3]) * f];
    }
    let s = "";
    for (let i = 0; i <= 4; i++) { const yy = T + (ph * i) / 4; s += `<line x1="${L}" x2="${L + pw}" y1="${yy.toFixed(1)}" y2="${yy.toFixed(1)}" stroke="${i === 0 ? INK.frame : INK.grid}" stroke-width="${i === 0 ? 1.5 : 1}"/>`
      + `<text x="${L - 8}" y="${(yy + 4).toFixed(1)}" text-anchor="end" fill="${INK.text}" font-size="11">${i === 4 ? "0" : fmtBytes(Math.round((total * (4 - i)) / 4))}</text>`; }
    const step = span <= 60 ? 10 : span <= 300 ? 60 : 300;
    for (let k = 0; k * step <= span; k++) { const xx = x(end - k * step); s += `<line x1="${xx.toFixed(1)}" x2="${xx.toFixed(1)}" y1="${T}" y2="${T + ph}" stroke="${INK.grid}"/>`
      + `<text x="${xx.toFixed(1)}" y="${ht - 8}" text-anchor="${k === 0 ? "end" : "middle"}" fill="${INK.text}" font-size="11">${k === 0 ? "now" : lbl(k * step)}</text>`; }
    const px = (p) => Math.max(L, x(p[0])).toFixed(1), line = (i) => seen.map((p, n) => `${n ? "L" : "M"}${px(p)} ${y(p[i]).toFixed(1)}`).join("");
    s += `<defs><linearGradient id="pfill" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="${INK.line}" stop-opacity=".38"/><stop offset="1" stop-color="${INK.line}" stop-opacity="0"/></linearGradient></defs>`
      + `<path d="${line(2)}L${px(seen[seen.length - 1])} ${T + ph}L${px(seen[0])} ${T + ph}Z" fill="url(#pfill)"/>`
      + `<path d="${line(3)}" fill="none" stroke="${INK.line}" stroke-width="1.5" stroke-dasharray="5 4" opacity=".7"/>`
      + `<path d="${line(2)}" fill="none" stroke="${INK.line}" stroke-width="2.4" stroke-linejoin="round" style="filter:drop-shadow(0 0 3px ${INK.line})"/>`
      + `<text x="${L + 8}" y="${T + 15}" fill="${INK.line}" font-size="12" font-weight="600">Total ${fmtBytes(total)}</text>`;
    let at = seen[seen.length - 1];
    if (hoverT != null) { at = seen.reduce((a, p) => (Math.abs(p[0] - hoverT) < Math.abs(a[0] - hoverT) ? p : a), seen[0]); const xx = x(at[0]).toFixed(1);
      s += `<line x1="${xx}" x2="${xx}" y1="${T}" y2="${T + ph}" stroke="${INK.line}" stroke-width="1" opacity=".8"/><circle cx="${xx}" cy="${y(at[2]).toFixed(1)}" r="4" fill="${INK.line}"/><circle cx="${xx}" cy="${y(at[3]).toFixed(1)}" r="3.5" fill="#000" stroke="${INK.line}" stroke-width="1.5"/>`; }
    gsvg.innerHTML = s;
    clear(readout).append(h("b", {}, hoverT != null ? clock(at[0]) : "Now"), h("span", { class: "pgi" }, h("i", { class: "pgl l1" }), `In use ${fmtBytes(at[2])} (${pc(at[2], total)})`),
      h("span", { class: "pgi" }, h("i", { class: "pgl l2" }), `Available ${fmtBytes(at[3])} (${pc(at[3], total)})`), h("span", { class: "pgi" }, h("i", { class: "pgl l3" }), `Total ${fmtBytes(total)}`));
  }
  gsvg.addEventListener("pointermove", (e) => { const r = gsvg.getBoundingClientRect(), w = r.width, L = 58 * (w / (gsvg.viewBox.baseVal.width || w)), end = pts.length ? pts[pts.length - 1][0] : 0; hoverT = end - span + ((e.clientX - r.left - L) / Math.max(1, w - L - 14)) * span; draw(); });
  gsvg.addEventListener("pointerleave", () => { hoverT = null; draw(); });

  // ---- reading the server
  async function load() {
    if (busy) return; busy = true;
    try {
      const d = await api(`/api/performance?since=${since}`);
      data = d;
      for (const p of d.history) if (!pts.length || p[0] > pts[pts.length - 1][0]) pts.push(p);
      const cut = pts[pts.length - 1][0] - KEEP - 30; while (pts.length && pts[0][0] < cut) pts.shift();
      since = pts.length ? pts[pts.length - 1][0] : since;
      paintCores(d.cpu); paintMemory(d.memory); paintUses(d); draw();
    } catch { /* it tries again in a moment; a locked vault is handled by the page that signs in again */ } finally { busy = false; }
  }

  // Just the processor grid, polled far more often than the rest of the page (POLL_CORES = 1/8 second), so the squares move in near real time.
  async function loadCores() {
    if (document.hidden) return;
    try { paintCoreValues((await api("/api/performance/cores")).mcores); }
    catch { /* the slower full poll (load) carries on, and a locked vault is handled by the page that signs in again */ }
  }

  const stor = mountStorage();
  const el = h("div", { class: "stack", style: { gap: "22px" } },
    h("div", { class: "page-head" }, h("div", { style: { flex: 1 } }, h("h1", {}, "Performance"), h("p", {}, "How hard the server is working right now: which processor cores are busy, how much memory is in use and which program holds it, and how full the disk is and what is filling it."))),
    h("div", { class: "pgrid" },
      h("div", { class: "card" }, h("h3", {}, "Processor"), cpuHead, grid, cpuNote),
      h("div", { class: "card" }, h("div", { class: "row", style: { justifyContent: "space-between", flexWrap: "wrap", gap: "10px", marginBottom: "10px" } }, h("h3", { style: { margin: 0 } }, "Memory"), segs), stats, graph, readout)),
    h("div", { class: "card" }, uses),
    stor.el);
  load(); timer = setInterval(() => { if (!document.hidden) load(); }, POLL);
  coresTimer = setInterval(loadCores, POLL_CORES);
  if (window.ResizeObserver) { ro = new ResizeObserver(() => draw()); ro.observe(graph); }
  return { el, destroy() { clearInterval(timer); clearInterval(coresTimer); stor.destroy(); if (ro) ro.disconnect(); } };
}
