import { h, clear, fmtBytes, modal, confirmDialog, askAdmin, toast, icon } from "../dom.js";
import { api } from "../api.js";
import { go } from "../nav.js";
import { refreshCore, refreshExtra, refreshImages } from "../store.js";

// The Storage part of the Performance page: how big the disk is, how much is free, what is using it, and a button that clears what can go.
// The server measures (it walks the vault, which takes a moment) and keeps its answer for 15 seconds, so this page asks about as often.
const POLL = 15000;
const pc = (x, y) => (y > 0 ? `${((x / y) * 100).toFixed(x / y < 0.1 ? 1 : 0)}%` : "–");
const GROUPS = [["safe", "Safe to clear", "Leftovers nobody needs. These are ticked for you."],
  ["review", "Have a look first", "These are yours. Nothing here is ticked until you choose it."],
  ["erase", "Erases a machine for good", "A machine nobody has changed for a long time. Its disk, restore points and saved memory cannot be brought back."]];
const WHERE = { machines: "Machines", restore: "Restore", security: "Security", share: "Share", developers: "Developers" };

export function mountStorage() {
  let d = null, busy = false, timer = null, asking = false, err = "";

  const head = h("div", { class: "uhead" });
  const note = h("div", { class: "stnote" });
  const stats = h("div", { class: "pstats" });
  const bar = h("div", { class: "dbar", role: "img" }, h("i"));
  const uses = h("div", { class: "uses" });
  const mach = h("div");
  const foot = h("div", { class: "stfoot" });
  const refresh = h("button", { class: "btn ghost sm", type: "button", onclick: () => load(true) }, icon("refresh", 16), "Measure again");
  const btn = h("button", { class: "btn primary", type: "button", id: "storage-clean", disabled: true, onclick: () => openClean() }, icon("trash", 16), "Clean up system storage");

  function paint() {
    if (!d) { clear(stats).append(h("span", { class: "muted" }, err || "Measuring the disk…")); return; }
    const lvl = d.level;
    clear(head).append(h("div", {}, h("b", {}, "What is using the storage"), h("div", { class: "hint" }, `On the disk that holds ${d.path}`)), refresh);
    clear(note);
    if (lvl !== "ok") {
      note.append(h("div", { class: `note ${lvl === "critical" ? "bad" : "warn"}`, role: "status" }, icon("alert", 18),
        h("div", {}, h("b", {}, lvl === "critical" ? "The disk is almost full. " : "The disk is getting full. "),
          `Only ${fmtBytes(d.available)} is left. ` + (lvl === "critical" ? "Machines can stop and the vault can fail to save until there is room again. " : "") +
          (d.cleanup.safe_bytes ? `Clearing the leftovers below frees about ${fmtBytes(d.cleanup.safe_bytes)}.` : "Look through the list below for what can go."))));
    }
    clear(stats).append(
      h("div", {}, h("span", { class: "k" }, "Total storage"), h("b", {}, fmtBytes(d.total))),
      h("div", {}, h("span", { class: "k" }, "In use"), h("b", { class: lvl === "ok" ? "lit" : lvl === "critical" ? "bad" : "warn" }, fmtBytes(d.used)), h("span", { class: "d" }, pc(d.used, d.total))),
      h("div", {}, h("span", { class: "k" }, "Available"), h("b", {}, fmtBytes(d.available)), h("span", { class: "d" }, pc(d.available, d.total))));
    bar.className = `dbar ${lvl}`; bar.firstChild.style.width = `${Math.min(100, Math.max(0.6, (d.used / d.total) * 100)).toFixed(1)}%`;
    bar.setAttribute("aria-label", `${fmtBytes(d.used)} used of ${fmtBytes(d.total)}, ${fmtBytes(d.available)} available`);

    clear(uses).append(...d.uses.map((r) => {
      const where = WHERE[r.link];
      return h("div", { class: `urow st-${r.key} ${r.kind === "outside" ? "outside" : ""} ${r.elsewhere ? "elsewhere" : ""}`, "data-key": r.key },
        h("div", { class: "who" }, h("b", {}, r.label, r.elsewhere ? h("span", { class: "tag" }, "another disk") : null),
          h("span", { class: "hint" }, r.hint, where ? [" ", h("a", { href: `#/${r.link}`, onclick: (e) => { e.preventDefault(); go(r.link); } }, `Open ${where}`)] : null)),
        h("div", { class: "ubar", "aria-hidden": "true" }, h("i", { style: { width: `${r.elsewhere ? 0 : Math.max(0.6, (r.bytes / d.total) * 100).toFixed(1)}%` } })),
        h("div", { class: "amt" }, fmtBytes(r.bytes)), h("div", { class: "share" }, r.elsewhere ? "" : pc(r.bytes, d.total)));
    }));

    clear(mach);
    if (d.machines.length) {
      mach.append(h("details", { class: "accord stm" }, h("summary", {}, `Machines, biggest first (${d.machines.length})`),
        h("div", { class: "stmbody" }, ...d.machines.map((m) => {
          const parts = [["disk", m.disk], ["restore points", m.restore], ["install disc", m.disc], ["frozen memory", m.frozen], ["other", m.other]].filter(([, b]) => b > 0).map(([t, b]) => `${t} ${fmtBytes(b)}`).join(" · ");
          return h("div", { class: "mrow", "data-vm": m.id },
            h("div", { class: "who" }, h("b", {}, m.name), h("span", { class: "hint" }, [parts || "empty", m.idle_days >= 1 ? ` · unchanged for ${m.idle_days} day${m.idle_days === 1 ? "" : "s"}` : " · changed today"].join(""))),
            h("div", { class: "amt" }, fmtBytes(m.bytes)),
            h("div", { class: "hint why" }, m.can_erase ? "Can be erased from Machines." : m.why_not));
        }))));
    }
    const n = d.cleanup.items.length;
    clear(foot).append(btn, h("span", { class: "hint" }, n ? `${n} thing${n === 1 ? "" : "s"} can be cleared.${d.cleanup.safe_bytes ? ` About ${fmtBytes(d.cleanup.safe_bytes)} of that is leftovers that are safe to clear.` : ""} You choose what goes, and nothing is removed until you approve.`
      : "Nothing is waiting to be cleared. Backups, vault records and security lists are never cleared from here."));
    btn.disabled = false;
  }

  async function load(force = false) {
    if (busy || asking) return; busy = true;
    if (force) refresh.disabled = true;
    try { d = await api(`/api/storage${force ? "?refresh=true" : ""}`); err = ""; paint(); }
    catch (e) { if (!d) { err = e.message || "Could not measure the disk."; paint(); } }
    finally { busy = false; refresh.disabled = false; }
  }

  // ---- the clean-up dialog
  function openClean() {
    if (!d) return;
    const items = d.cleanup.items, size = new Map(items.map((i) => [i.id, i.bytes])), boxes = new Map();
    const total = h("b", { class: "lit" }), warn = h("div", { class: "err", style: { display: "none" } });
    const body = h("div", { class: "cleanlist" });
    if (!items.length) body.append(h("p", { class: "muted" }, "There is nothing to clear right now. No leftover files, no old machines, no big files in the library."),
      h("p", { class: "hint" }, "Backups, vault records and the security lists are never cleared from here. To free more space, look at the list on the Performance page, or remove machines you no longer need from Machines."));
    else {
      body.append(h("p", { class: "muted", style: { marginBottom: "6px" } }, "Pick what to clear. Your backups, your people, your settings, the activity log and the security lists are never touched."));
      for (const [risk, title, sub] of GROUPS) {
        const part = items.filter((i) => i.risk === risk); if (!part.length) continue;
        body.append(h("div", { class: `cgroup ${risk}` }, h("b", {}, title), h("div", { class: "hint" }, sub)),
          ...part.map((i) => {
            const cb = h("input", { type: "checkbox", id: `cl-${i.id}`, "data-id": i.id, checked: !!i.default, onchange: sum });
            boxes.set(i.id, cb);
            return h("label", { class: `citem ${risk}`, for: `cl-${i.id}` }, cb, h("div", { class: "who" }, h("b", {}, i.label), h("span", { class: "hint" }, i.detail)), h("div", { class: "amt" }, fmtBytes(i.bytes)));
          }));
      }
      body.append(h("div", { class: "ctotal" }, h("span", {}, "You will free about "), total), warn);
    }
    const chosen = () => [...boxes].filter(([, c]) => c.checked).map(([id]) => id);
    function sum() {
      const ids = chosen(); total.textContent = fmtBytes(ids.reduce((a, id) => a + (size.get(id) || 0), 0));
      m.setActions(actions(ids.length));
    }
    const actions = (n) => items.length
      ? [{ label: "Cancel", kind: "ghost", value: "no" }, { label: n ? `Clear ${n} thing${n === 1 ? "" : "s"}` : "Choose something to clear", kind: "primary", disabled: !n, close: false, onclick: (_, mm) => run(chosen(), mm) }]
      : [{ label: "Close", kind: "ghost", value: "no" }];
    const m = modal({ title: "Clean up system storage", body, wide: true, actions: actions(0) });
    asking = true; m.done.then(() => { asking = false; });
    if (items.length) sum();

    async function run(ids, mm) {
      if (!ids.length) return false;
      const erasing = items.filter((i) => ids.includes(i.id) && i.risk === "erase");
      if (erasing.length && !(await confirmDialog({ title: erasing.length === 1 ? "Erase this machine for good?" : `Erase ${erasing.length} machines for good?`, danger: true, confirm: "Erase for good",
        message: `${erasing.map((i) => i.label.replace(/^Erase the machine /, "")).join(", ")}: the encrypted disk, restore points and saved memory are removed from your vault and cannot be brought back.` }))) return false;
      const pw = await askAdmin(`Confirm clearing ${ids.length} thing${ids.length === 1 ? "" : "s"} from the storage (about ${total.textContent}).`);
      if (pw == null) return false;
      mm.setActions([{ label: "Clearing…", kind: "primary", disabled: true, close: false }]);
      let r;
      try { r = await api("/api/storage/clean", { ids, admin_password: pw }); }
      catch (e) { warn.style.display = ""; warn.textContent = e.message; mm.setActions(actions(chosen().length)); return false; }
      const names = new Map(items.map((i) => [i.id, i.label]));
      if (r.failed.length) toast(`Freed ${fmtBytes(r.freed)}. ${r.failed.length} could not be cleared: ${r.failed.map((f) => `${names.get(f.id) || f.id} (${f.why})`).join("; ")}`, "error", 12000);
      else toast(`Freed ${fmtBytes(r.freed)}.`, "ok");
      if (r.report) { d = r.report; }
      asking = false; mm.close("ok"); paint(); load(true);
      if (ids.some((id) => id.startsWith("machine:"))) { refreshCore().catch(() => {}); refreshExtra().catch(() => {}); }
      if (ids.some((id) => id.startsWith("image:"))) refreshImages().catch(() => {});
    }
  }

  const el = h("div", { class: "card", id: "storage-card" },
    h("div", { class: "row", style: { justifyContent: "space-between", flexWrap: "wrap", gap: "10px", marginBottom: "6px" } }, h("h3", { style: { margin: 0 } }, "Storage")),
    note, stats, bar, h("div", { style: { height: "14px" } }), head, uses, mach, foot);
  paint(); load();
  timer = setInterval(() => { if (!document.hidden) load(); }, POLL);
  return { el, destroy() { clearInterval(timer); } };
}
