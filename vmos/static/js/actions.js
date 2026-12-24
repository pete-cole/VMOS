// Flows shared by several screens.
import { api, mode, uploadFile } from "./api.js";
import { go } from "./nav.js";
import { S, refreshCore, refreshExtra, refreshImages, active } from "./store.js";
import { h, icon, toast, modal, confirmDialog, askAdmin, fmtBytes, clear, mark } from "./dom.js";
import { bus } from "./api.js";
import { osPicker } from "./osPicker.js";
import { recoveryBox } from "./views/common.js";

export const OS_NAME = { virtio: "Linux & most systems", compat: "Windows & older systems" };

export function wake(title, sub = "Unsealing its encrypted disk.") {
  const subEl = h("p", { class: "muted" }, sub);
  const el = h("div", { class: "wake", role: "alert" }, h("div", {}, h("div", { class: "wakemark" }, mark(72)), h("h2", {}, title), subEl));
  document.body.append(el);
  const t = setTimeout(() => (subEl.textContent = "Still working. Larger machines take a little longer."), 7000);
  return { remove() { clearTimeout(t); el.remove(); } };
}

export async function openMachine(vm) {
  if (S.active === vm.id) return go("console");
  const prev = active();
  const w = wake(`${vm.state === "suspended" ? "Resuming" : "Starting"} ${vm.name}…`, vm.state === "suspended" ? "Thawing it exactly where you left off." : "Unsealing its encrypted disk.");
  try {
    const r = await api(`/api/vms/${vm.id}/open`, {});
    await refreshCore(); refreshExtra().catch(() => {});
    go("console");
    if (r.network_note) toast(r.network_note, "error");
    if (r.resume_note) toast(r.resume_note, "error");
    if (r.accel_note) toast(r.accel_note, "error", 15000);
    if (prev && prev.id !== vm.id && !S.awake.includes(prev.id)) toast(`${prev.name} was frozen exactly as you left it.`, "info");          // with several awake at once nothing is frozen to make room
  } catch (e) { toast(e.message, "error"); } finally { w.remove(); }
}
/** The three power actions act on the machine given, or on the one in front. */
const pick = (vm) => (vm && vm.id ? vm : active());
const q = (vm) => (S.awake.length > 1 ? `?vm=${encodeURIComponent(vm.id)}` : "");
export async function suspendActive(vm) {
  vm = pick(vm); if (!vm) return;
  const w = wake(`Freezing ${vm.name}…`, "Saving its memory, encrypted, into your vault.");
  try { await api(`/api/workspace/suspend${q(vm)}`, {}); await refreshCore(); toast(`${vm.name} is frozen. Open it any time to continue from the same moment.`, "ok"); }
  catch (e) { toast(e.message, "error"); } finally { w.remove(); }
}
export async function shutdownActive(vm) {
  vm = pick(vm); if (!vm) return;
  if (!(await confirmDialog({ title: `Shut down ${vm.name}?`, message: "This presses the machine's power button, so it closes its programs and turns off cleanly. If it doesn't respond within 45 seconds you can force it off.", confirm: "Shut down" }))) return;
  const w = wake(`Shutting down ${vm.name}…`, "Waiting for it to power itself off.");
  try { await api(`/api/workspace/shutdown${q(vm)}`, {}); await refreshCore(); toast(`${vm.name} is off.`, "ok"); }
  catch (e) { toast(e.message, "error"); await refreshCore().catch(() => {}); } finally { w.remove(); }
}
export async function forceOff(vm) {
  vm = pick(vm); if (!vm) return;
  if (!(await confirmDialog({ title: `Force ${vm.name} off?`, message: "This is like pulling the plug. Anything unsaved inside the machine is lost, and files could be left half-written.", confirm: "Force power off", danger: true }))) return;
  try { await api(`/api/workspace/poweroff${q(vm)}`, {}); await refreshCore(); toast(`${vm.name} was powered off.`, "ok"); } catch (e) { toast(e.message, "error"); }
}
export async function withAdmin(why, fn) {
  const pw = await askAdmin(why); if (pw == null) return;
  try { return await fn(pw); } catch (e) { toast(e.message, "error"); throw e; }
}
export async function deleteMachine(vm) {
  if (!(await confirmDialog({ title: `Delete ${vm.name}?`, message: "Its encrypted disk, restore points and saved memory are erased from your vault. This cannot be undone.", confirm: "Continue", danger: true }))) return;
  try { await withAdmin(`Confirm deleting “${vm.name}”.`, async (pw) => { await api(`/api/vms/${vm.id}/delete`, { admin_password: pw }); await refreshCore(); refreshExtra(); toast(`${vm.name} was deleted.`, "ok"); }); } catch { /* shown */ }
}

/* ---------- password strength (matches the server policy) ---------- */
export const RULES = [["12 or more characters", (p) => p.length >= 12], ["An uppercase letter", (p) => /[A-Z]/.test(p)], ["A lowercase letter", (p) => /[a-z]/.test(p)], ["A number", (p) => /\d/.test(p)], ["A symbol such as ! ? # %", (p) => /[^A-Za-z0-9\s]/.test(p)]];
export const ruleScore = (p) => RULES.filter(([, f]) => f(p)).length;
export function pwField(id, label, { onInput, hintText } = {}) {
  const inp = h("input", { class: "input", id, type: "password", autocomplete: "new-password", oninput: () => { update(); onInput && onInput(inp.value); } });
  const eye = h("button", { type: "button", "aria-label": "Show password", onclick: () => { const s = inp.type === "password"; inp.type = s ? "text" : "password"; eye.replaceChildren(icon(s ? "eyeoff" : "eye", 18)); } }, icon("eye", 18));
  const bars = h("div", { class: "sbar" }, [0, 1, 2, 3, 4].map(() => h("i")));
  const rules = RULES.map(([t]) => h("div", { class: "rule" }, icon("check", 14), t));
  function update() { const p = inp.value, n = ruleScore(p); bars.className = `sbar s${n >= 5 ? 4 : n >= 4 ? 3 : 1}`; [...bars.children].forEach((b, i) => b.classList.toggle("on", i < n)); RULES.forEach(([, f], i) => rules[i].classList.toggle("ok", f(p))); }
  const el = h("div", { class: "field" }, h("label", { for: id }, label), h("div", { class: "pw" }, inp, eye), bars, hintText ? h("div", { class: "hint" }, hintText) : null, h("div", { style: { display: "grid", gap: "3px", marginTop: "4px" } }, rules));
  return { el, inp, ok: () => ruleScore(inp.value) === 5 };
}

/* ---------- upload dropzone ---------- */
const EXT = [".iso", ".img", ".raw", ".qcow2", ".vmdk", ".vhd", ".vhdx", ".vdi"];
export function dropzone({ onDone, label = "Drop an ISO or disk image here, or click to choose", slow } = {}) {
  // `slow`: { ip, incoming } from /api/images, when the caller has it on hand -- lets a stuck upload point straight at the faster path instead
  // of just sitting there. Threshold: under 1 MB/s after 8 seconds is implausible for any normal link, so it's a safe "something's wrong" signal.
  const list = h("div", { class: "up" });
  const input = h("input", { type: "file", multiple: true, accept: EXT.join(","), class: "sr", onchange: () => take(input.files) });
  const box = h("div", { class: "drop", tabindex: "0", role: "button", onclick: () => input.click(), onkeydown: (e) => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), input.click()),
    ondragover: (e) => { e.preventDefault(); box.classList.add("over"); }, ondragleave: () => box.classList.remove("over"), ondrop: (e) => { e.preventDefault(); box.classList.remove("over"); take(e.dataTransfer.files); } },
    icon("upload", 26), h("div", { style: { marginTop: "8px", fontWeight: 600 } }, label), h("div", { class: "hint" }, `Accepted: ${EXT.join("  ")}`));
  async function take(files) {
    for (const f of files) {
      const ext = f.name.slice(f.name.lastIndexOf(".")).toLowerCase();
      if (!EXT.includes(ext)) { toast(`“${f.name}” isn't an ISO or disk image.`, "error"); continue; }
      const bar = h("i", { style: { width: "0%" } }), pct = h("span", {}, "0%"), tip = h("div", { class: "hint", hidden: true });
      list.append(h("div", {}, h("div", { class: "nm" }, h("span", {}, f.name), pct), h("div", { class: "meter" }, bar), tip));
      const t0 = Date.now();
      let warned = false;
      try {
        await uploadFile(f, (p) => {
          bar.style.width = `${p * 100}%`; pct.textContent = `${Math.round(p * 100)}%`;
          const secs = (Date.now() - t0) / 1000;
          if (!warned && slow?.ip && secs > 8 && p > 0 && (p * f.size) / secs < 1_000_000) {
            warned = true;
            clear(tip).append("Moving slowly? Copying it straight into the server is usually much faster than the browser upload \u2014 see the tip below.");
            tip.hidden = false;
          }
        });
        pct.textContent = "Done"; await refreshImages(); onDone && onDone(f.name);
      } catch (e) { pct.textContent = "Failed"; toast(e.message, "error"); }
    }
    input.value = "";
  }
  return h("div", {}, box, input, list);
}

/* ---------- image library ---------- */
export async function libraryDialog() {
  await refreshImages();
  const body = h("div", { class: "stack" });
  const m = modal({ title: "Image library", wide: true, body, actions: [{ label: "Done", kind: "primary" }] });
  async function draw() {
    const info = await api("/api/images");
    clear(body).append(h("p", { class: "muted" }, "ISOs and disk images you can turn into machines. Everything here is stored on the server, in ", h("code", {}, info.folder), "."),
      info.kiosk && !info.kiosk.ready && !info.kiosk.why.startsWith("This file") ? h("div", { class: "card", style: { padding: "12px 16px" } }, h("div", { class: "row", style: { flexWrap: "nowrap", alignItems: "flex-start" } }, icon("disc", 20), h("div", {}, h("b", {}, "Yado One Kiosk Browser: not built yet"),
        h("div", { class: "hint" }, "A machine that shows one locked-down web browser with a fixed set of bookmarks, for people who only need your intranet and web apps. To build it, run this on the server (about 15 minutes) and it appears here: "), h("code", {}, info.kiosk.build)))) : null,
      info.images.length ? h("div", { class: "stack", style: { gap: "8px" } }, info.images.map((i) => h("div", { class: "libitem" }, icon(i.kind === "cd" ? "disc" : "drive", 20), h("div", { style: { flex: 1, minWidth: 0 } }, h("b", { style: { wordBreak: "break-all" } }, i.name), h("div", { class: "hint" }, `${fmtBytes(i.size)} · ${i.kind === "cd" ? "installer CD" : "disk"}`), i.note ? h("div", { class: "hint", style: { marginTop: "2px" } }, i.note) : null, i.warning ? h("div", { class: "err", style: { fontSize: "12.5px" } }, i.warning) : null),
        h("button", { class: "btn sm danger", onclick: async () => { if (await confirmDialog({ title: `Remove ${i.name}?`, message: "Machines already created from it are not affected.", confirm: "Remove", danger: true })) { await api(`/api/images/${encodeURIComponent(i.name)}`, undefined, "DELETE"); draw(); } } }, icon("trash", 16), "Remove")))) : h("p", { class: "hint" }, "Nothing here yet."),
      dropzone({ onDone: draw, slow: { ip: info.lan_ip, incoming: info.incoming } }),
      info.lan_ip
        ? h("p", { class: "hint" }, "Large files: for a much faster transfer than the browser upload above (handy if your browser's own route to this server runs through a tunnel or another slow link), copy it in from a device on the same network as the server: ",
            h("code", {}, `scp yourfile.iso your-username@${info.lan_ip}:${info.incoming}/yourfile.iso.part`), " then ",
            h("code", {}, `ssh your-username@${info.lan_ip} mv ${info.incoming}/yourfile.iso.part ${info.incoming}/yourfile.iso`),
            ". It appears here within half a minute, already owned correctly \u2014 no further steps.")
        : h("p", { class: "hint" }, `Large files: for a much faster transfer than the browser upload above, copy it into ${info.incoming} on the server (for example with scp), named <yourfile>.iso.part until the copy finishes, then renamed to <yourfile>.iso. It appears here within half a minute, already owned correctly.`));
  }
  draw();
}

/* ---------- create a machine ---------- */
const PRESETS = { light: { cpus: 1, mem: 2048, disk: 20, t: "Light", d: "Browsing, small tools, terminals" }, standard: { cpus: 2, mem: 4096, disk: 60, t: "Standard", d: "Everyday desktop use" }, heavy: { cpus: 4, mem: 8192, disk: 120, t: "Heavy", d: "Development, big apps, Windows 11-class" } };
export function createMachineDialog() {
  const ram = S.overview ? S.overview.ram_total / 1024 ** 3 : 16, maxCpu = Math.max(2, Math.min(16, S.overview?.cpus || 8));
  const first = ram < 8 ? "light" : "standard";                      // never default to a size the server can't give
  const st = { step: 0, source: null, image: null, profile: "virtio", preset: first, cpus: PRESETS[first].cpus, mem: PRESETS[first].mem, disk: PRESETS[first].disk, name: "", autoName: "", keep: false, bypass: true, os: null, osOk: false, owner: "", recovery: false, people: [], internet: true };
  (mode.preview ? Promise.resolve({ users: [mode.self] }) : api("/api/users")).then((r) => { st.people = r.users.filter((u) => !u.disabled); if (alive()) draw(true); }).catch(() => {});
  const m = modal({ title: "New machine", wide: true, body: h("div"), closable: true });
  const stepsBar = () => h("div", { class: "steps" }, ["What to run", "System type", "Power & name"].map((t, i) => h("div", { class: `s ${i === st.step ? "on" : ""} ${i < st.step ? "done" : ""}` }, h("i", {}, i < st.step ? icon("check", 13) : String(i + 1)), t)));
  const tile = (ico, title, desc, on, click) => h("button", { class: "opt", role: "radio", "aria-checked": on ? "true" : "false", onclick: click }, h("span", { class: "ico" }, icon(ico, 22)), h("span", {}, h("b", {}, title), h("span", { class: "d" }, desc)));

  const alive = () => m.el.isConnected;
  const memMax = () => Math.max(2048, Math.floor(ram * 0.75) * 1024);
  function applyPicked(o) {                      // a download choice sets sensible defaults, without overriding a name the user typed
    if (!o.entry || o.applied === o.entry.id) return;
    o.applied = o.entry.id;
    const e = o.entry, fam = o.cat?.families.find((f) => f.id === e.family);
    if (!e.custom) {
      const lead = fam && !e.version.toLowerCase().startsWith(fam.label.toLowerCase()) ? fam.label : "";      // "Windows 11", not "Windows Windows 11"
      const auto = `${lead} ${e.version} ${e.edition}`.replace(/\s+/g, " ").replace(/\s*\(.*?\)\s*/g, " ").trim().slice(0, 80);
      if (!st.name || st.name === st.autoName) st.name = auto;
      st.autoName = auto;
      Object.assign(st, { mem: Math.min(e.mem_mb || 2048, memMax()), cpus: Math.min(e.cpus || 2, maxCpu), disk: e.size_gb || 20, preset: "", profile: e.profile || (e.family === "windows" ? "compat" : "virtio") });
    }
  }
  async function draw(soft = false) {
    if (!alive()) return;
    const keepScroll = m.body.scrollTop;
    if (st.source !== "online") await refreshImages();
    const imgs = S.images.filter((i) => (st.source === "iso" ? i.kind === "cd" : i.kind === "disk"));
    let content, ok = false;
    if (st.step === 0) {
      const picker = st.source === "online" ? osPicker(st, { redraw: () => draw(), refresh: (v) => { ok = !!v; m.setActions(actions(ok)); }, alive }) : null;
      if (picker) applyPicked(st.os);
      const pick = picker ? picker.el : st.source && st.source !== "blank" ? h("div", { class: "stack", style: { marginTop: "16px", gap: "8px" } },
        h("div", { class: "lbl" }, st.source === "iso" ? "Choose an installer from your library, or add one" : "Choose a disk from your library, or add one"),
        imgs.map((i) => h("button", { class: `libitem ${st.image === i.name ? "sel" : ""}`, style: { cursor: "pointer", color: "inherit", textAlign: "left" }, onclick: () => { st.image = i.name; if (!st.name) st.name = i.name.replace(/\.[^.]+$/, "").replace(/[-_]+/g, " "); draw(); } }, icon(st.image === i.name ? "check" : i.kind === "cd" ? "disc" : "drive", 18), h("span", { style: { flex: 1, minWidth: 0 } }, i.name, i.warning ? h("div", { class: "err", style: { fontSize: "12.5px" } }, i.warning) : null), h("span", { class: "hint" }, fmtBytes(i.size)))),
        dropzone({ onDone: (n) => { st.image = n; if (!st.name) st.name = n.replace(/\.[^.]+$/, "").replace(/[-_]+/g, " "); draw(); }, label: st.source === "iso" ? "Drop an operating-system ISO here" : "Drop a .vmdk, .qcow2, .vhd, .vhdx, .vdi or .img here" })) : null;
      if (picker) { content = [h("div", { class: "row", style: { gap: "10px", marginBottom: "2px" } }, h("h3", { style: { margin: "6px 0", flex: 1 } }, "Download an operating system"),
          h("button", { class: "btn sm", onclick: () => { st.source = null; draw(); } }, "Other ways to start")), pick]; ok = picker.ok; }
      else content = [h("h3", { style: { margin: "6px 0 12px" } }, "What do you want to run?"), h("div", { class: "choice", role: "radiogroup" },
        tile("download", "Download an operating system", "Pick Ubuntu, Debian, Fedora, Rocky, Windows and more from a live list. Yado One downloads it, checks it, and deletes the installer when you're done.", st.source === "online", () => { st.source = "online"; st.image = null; draw(); }),
        tile("disc", "Install a new operating system", "You have an installer file (.iso) for Linux, Windows or similar. Yado One acts like a CD drive.", st.source === "iso", () => { st.source = "iso"; st.image = null; draw(); }),
        tile("drive", "Bring an existing machine", "You have a disk file from VMware, VirtualBox, Hyper-V or a raw image. Yado One encrypts and imports it.", st.source === "disk", () => { st.source = "disk"; st.image = null; draw(); }),
        tile("box", "Start empty", "A blank machine with no system on it. For advanced use.", st.source === "blank", () => { st.source = "blank"; st.image = null; draw(); })), pick];
      if (!picker) ok = st.source === "blank" || (st.source && st.image);
    } else if (st.step === 1) {
      content = [h("h3", { style: { margin: "6px 0 4px" } }, "What kind of system will it run?"), h("p", { class: "muted", style: { marginBottom: "12px" } }, "This chooses the virtual hardware. You can change it later in the machine's settings."), h("div", { class: "choice", role: "radiogroup" },
        tile("bolt", "Linux, BSD and most modern systems", "Fastest option. Uses paravirtual devices these systems already understand.", st.profile === "virtio", () => { st.profile = "virtio"; draw(); }),
        tile("monitor", "Windows, or something older / not sure", "Uses classic SATA disk, Intel network and standard graphics that Windows installers recognise without extra drivers. A little slower.", st.profile === "compat", () => { st.profile = "compat"; draw(); }))];
      ok = true;
    } else {
      const slider = (lbl, val, min, max, step, unit, set) => { const out = h("b", {}, unit(val)); return h("div", { class: "field" }, h("label", {}, lbl, " ", out), h("input", { class: "range", type: "range", min, max, step, value: val, "aria-label": lbl, oninput: (e) => { set(+e.target.value); out.textContent = unit(+e.target.value); warn(); } })); };
      const w = h("div", { class: "err" }); const warn = () => { w.textContent = st.mem / 1024 > (S.overview ? S.overview.ram_available / 1024 ** 3 : 99) ? `This server only has ${(S.overview.ram_available / 1024 ** 3).toFixed(1)} GB of memory free right now. The machine may be slow or fail to start.` : ""; }; warn();
      content = [h("h3", { style: { margin: "6px 0 12px" } }, "How much power, and what to call it?"), h("div", { class: "grid g3", style: { marginBottom: "16px" } }, Object.entries(PRESETS).map(([k, p]) => h("button", { class: "opt", role: "radio", "aria-checked": st.preset === k ? "true" : "false", style: { display: "block" }, onclick: () => { Object.assign(st, { preset: k, cpus: p.cpus, mem: p.mem, disk: p.disk }); draw(); } }, h("b", {}, p.t), h("span", { class: "d", style: { display: "block" } }, `${p.cpus} CPU · ${p.mem / 1024} GB memory · ${p.disk} GB disk`), h("span", { class: "d", style: { display: "block", marginTop: "4px" } }, p.d)))),
        h("div", { class: "grid g3" }, slider("CPUs", st.cpus, 1, maxCpu, 1, (v) => String(v), (v) => (st.cpus = v, st.preset = "")), slider("Memory", st.mem, 1024, Math.max(2048, Math.floor(ram * 0.75) * 1024), 512, (v) => `${(v / 1024).toFixed(1)} GB`, (v) => (st.mem = v, st.preset = "")), slider("Disk", st.disk, 5, 500, 5, (v) => `${v} GB`, (v) => (st.disk = v, st.preset = ""))), w,
        h("p", { class: "hint", style: { marginBottom: "14px" } }, "Disk space is only used as the machine fills it, so a big disk costs nothing up front."),
        st.source === "online" && st.os?.entry?.win11 ? h("label", { class: "check", style: { margin: "0 0 12px" } }, h("input", { type: "checkbox", checked: st.bypass, onchange: (e) => { st.bypass = e.target.checked; } }),
          h("span", {}, " Skip Windows 11's TPM, Secure Boot and memory checks automatically ", h("span", { class: "hint" }, "(recommended: Yado One attaches a small setup disc, and it is removed with the installer)"))) : null,
        st.source === "online" ? h("label", { class: "check", style: { margin: "0 0 14px" } }, h("input", { type: "checkbox", checked: st.keep, onchange: (e) => { st.keep = e.target.checked; } }),
          " Keep a copy of the installer in my image library ", h("span", { class: "hint" }, "(unencrypted; by default it is deleted once sealed in the vault)")) : null,
        h("div", { class: "field" }, h("label", { for: "mname" }, "Name"), h("input", { class: "input", id: "mname", value: st.name, placeholder: "e.g. Work Linux", maxlength: 80, oninput: (e) => { st.name = e.target.value; refresh(); } })),
        st.source !== "disk" ? h("div", { class: "field", role: "radiogroup", "aria-label": "Does this machine need internet access?" }, h("label", {}, "Does this machine need internet access?"),
          h("div", { class: "seg", role: "group" },
            h("button", { type: "button", "aria-pressed": String(st.internet), onclick: () => { st.internet = true; draw(true); } }, "Yes, let it use the internet"),
            h("button", { type: "button", "aria-pressed": String(!st.internet), onclick: () => { st.internet = false; draw(true); } }, "No, keep it offline")),
          h("p", { class: "hint", style: { marginTop: "6px" } }, st.internet
            ? "It goes in the Machines zone, which is allowed to use the internet. Windows needs this for updates and to sign in with a Microsoft account. What a zone allows is set under Firewall."
            : "It is made with no network at all: it cannot reach the internet, this server or other machines. Choose this for a machine that must stay isolated. You can connect it later in the machine's settings.")) : null,
        st.people.length && st.source !== "disk" ? h("div", { class: "field" }, h("label", { for: "mowner" }, "Who is it for?"),
          h("select", { class: "input", id: "mowner", onchange: (e) => { st.owner = e.target.value; if (!st.owner) st.recovery = false; draw(); } }, h("option", { value: "" }, "Shared: opened from this console, like every machine so far"), ...st.people.map((u) => h("option", { value: u.id, selected: st.owner === u.id }, `${u.name}: private, opened only by signing in at the portal`))),
          st.owner ? h("p", { class: "hint", style: { marginTop: "6px" } }, "A private machine has its own key that only this person's password can open. You, running this console, cannot open, watch or back it up while they are signed out.") : null) : null,
        st.owner ? h("label", { class: "check", style: { margin: "0 0 12px" } }, h("input", { type: "checkbox", checked: st.recovery, onchange: (e) => { st.recovery = e.target.checked; } }),
          h("span", {}, " Also make a one-time recovery code ", h("span", { class: "hint" }, "(shown once. It is the only way back in if the person forgets their password. Without one, a forgotten password means the machine is gone for good)"))) : null];
      ok = st.name.trim().length > 0;
    }
    const refresh = () => { ok = st.step < 2 ? ok : st.name.trim().length > 0; m.setActions(actions(ok)); };
    const had = m.body.contains(document.activeElement) ? document.activeElement : null;        // a repaint must not move what the person is using
    const hadId = had?.id || "", sel = had && typeof had.selectionStart === "number" ? [had.selectionStart, had.selectionEnd] : null;
    clear(m.body).append(stepsBar(), ...content);
    m.body.scrollTop = keepScroll;
    m.setActions(actions(ok));
    const arrived = st.shown !== st.step;                                                       // the Name box is only picked when the step first appears
    st.shown = st.step;
    const back = hadId && !arrived ? m.body.querySelector("#" + hadId) : null;
    if (back) { back.focus(); if (sel) try { back.setSelectionRange(sel[0], sel[1]); } catch { /* not a text box */ } }
    else if (arrived) setTimeout(() => { if (!/^(INPUT|SELECT|TEXTAREA)$/.test(document.activeElement?.tagName || "")) m.body.querySelector("#mname")?.focus(); }, 30);      // Name gets the cursor only if the person has not already gone to another box
  }
  const actions = (ok) => [st.step > 0 ? { label: "Back", kind: "ghost", close: false, onclick: () => { st.step--; draw(); } } : { label: "Cancel", kind: "ghost" },
    st.step < 2 ? { label: "Continue", kind: "primary", icon: "arrow", disabled: !ok, close: false, onclick: () => { st.step++; draw(); } } : { label: st.source === "online" ? "Download and install" : "Create machine", kind: "primary", icon: st.source === "online" ? "download" : "plus", disabled: !ok, close: false, onclick: create }];
  async function create() {
    if (st.source === "online") {
      const o = st.os, e = o.entry;
      m.setActions([{ label: "Starting…", kind: "primary", disabled: true, close: false }]);
      try {
        const body = { entry_id: e.custom ? "custom" : e.id, name: st.name.trim(), size_gb: st.disk, mem_mb: st.mem, cpus: st.cpus, profile: st.profile, keep_iso: st.keep, win11_bypass: !!(e.win11 && st.bypass), owner: st.owner || null, recovery: !!(st.owner && st.recovery), internet: st.internet };
        if (e.custom || e.guided) body.url = o.url;
        if (e.custom && o.sha) body.sha256 = o.sha;
        await api("/api/downloads", body);
        m.close("ok"); bus.dispatchEvent(new Event("downloads")); go("machines");
        toast("Download started. You can leave this page; Yado One keeps going and will tell you when it's ready.", "info", 6500);
      } catch (er) { toast(er.message, "error"); draw(); }
      return;
    }
    m.setActions([{ label: st.source === "disk" ? "Encrypting and importing…" : "Creating…", kind: "primary", disabled: true, close: false }]);
    clear(m.body).append(h("div", { style: { textAlign: "center", padding: "30px 0" } }, h("div", { class: "spin" }), h("p", { class: "muted", style: { marginTop: "12px" } }, st.source === "disk" ? "Converting the disk and encrypting every block as it is copied. Large disks can take several minutes. Keep this window open." : "Creating the encrypted disk…")));
    try {
      const base = { name: st.name.trim(), mem_mb: st.mem, cpus: st.cpus, profile: st.profile };
      const vm = st.source === "disk" ? await api("/api/vms/import", { ...base, image: st.image }) : await api("/api/vms", { ...base, size_gb: st.disk, iso_image: st.source === "iso" ? st.image : null, owner: st.owner || null, recovery: !!(st.owner && st.recovery), internet: st.internet });
      await refreshCore(); refreshExtra().catch(() => {}); m.close("ok");
      if (vm.adjusted && vm.adjusted.length) toast(`That is a Windows disc, so Yado One set the machine up for Windows: ${vm.adjusted.join(", ")}.`, "info", 14000);
      else if (vm.drivers) toast("That is a Windows disc, so Yado One also attaches the Drivers Disk and adds the drivers while Windows sets up.", "info", 9000);
      const next = modal({ title: "Your machine is ready", body: [h("div", { class: "row", style: { gap: "14px", marginBottom: "10px" } }, mark(40, 4), h("div", {}, h("b", {}, vm.name), h("div", { class: "hint" }, `${vm.cpus} CPU${vm.cpus > 1 ? "s" : ""} · ${(vm.mem / 1024).toFixed(1)} GB memory · ${OS_NAME[vm.profile]}`))),
        vm.recovery_code ? recoveryBox(vm.recovery_code) : null,
        st.owner ? h("p", { class: "muted", style: { marginTop: "10px" } }, "It is private: the person signs in at the portal to start it. You cannot open it from here.") : h("p", { class: "muted" }, st.source === "iso" || st.source === "online" ? "Start it and the installer will boot from the CD. Follow the installer's steps inside the machine's screen. When it asks to restart, restart it." : "Start it to see it run.")],
        actions: st.owner ? [{ label: "I have saved it", kind: "primary" }] : [{ label: "Later", kind: "ghost" }, { label: "Start it now", kind: "primary", icon: "play", onclick: () => openMachine(vm) }] });
    } catch (e) { toast(e.message, "error"); draw(); }
  }
  draw();
}

/* ---------- machine settings ---------- */
export function machineSettingsDialog(vm) {
  const locked = S.awake.includes(vm.id) || vm.state === "suspended";
  const st = { name: vm.name, mem: vm.mem, cpus: vm.cpus, mcpus: vm.mcpus || 0, profile: vm.profile || "virtio", internet: !vm.offline, drivers: !!vm.drivers, display: vm.display || "std", disk: vm.disk || "std" };
  const ram = S.overview ? S.overview.ram_total / 1024 ** 3 : 16;
  const memOut = h("b", {}, `${(st.mem / 1024).toFixed(1)} GB`), cpuOut = h("b", {}, String(st.cpus));
  const floorTxt = (v) => (v ? `${v} mCores` : "Full (no floor set)");
  const floorOut = h("b", {}, floorTxt(st.mcpus));
  const mcoreBudget = Math.max(4, (S.overview?.cpus || 1) * 4);   // the server's whole mCore budget (see cpuquota.MCORES_PER_CORE): any machine's own
  let floorInput;                                                 // floor can be dialled all the way up to it, whatever that one machine's own CPUs is set to
  const pick = (box, key, val, e) => { st[key] = val; [...box.children].forEach((b) => b.setAttribute("aria-pressed", String(b === e.currentTarget))); };
  const seg = h("div", { class: "seg", role: "group" }, Object.entries(OS_NAME).map(([k, t]) => h("button", { type: "button", "aria-pressed": String(st.profile === k), disabled: locked, onclick: (e) => pick(seg, "profile", k, e) }, t)));
  const net = h("div", { class: "seg", role: "group" }, [[true, "Connected"], [false, "No network at all"]].map(([k, t]) => h("button", { type: "button", "aria-pressed": String(st.internet === k), disabled: locked, onclick: (e) => pick(net, "internet", k, e) }, t)));
  const disp = h("div", { class: "seg", role: "group" }, [["std", "Standard"], ["virtio", "Improved (screen size can be changed)"]].map(([k, t]) => h("button", { type: "button", "aria-pressed": String(st.display === k), disabled: locked, onclick: (e) => pick(disp, "display", k, e) }, t)));
  const dsk = h("div", { class: "seg", role: "group" }, [["std", "Compatible (SATA)"], ["virtio", "Faster (virtio-blk)"]].map(([k, t]) => h("button", { type: "button", "aria-pressed": String(st.disk === k), disabled: locked, onclick: (e) => pick(dsk, "disk", k, e) }, t)));
  const drvText = h("span", { class: "hint" }), drvGet = h("button", { class: "btn sm", type: "button", style: { display: "none" }, onclick: async () => { try { await api("/api/drivers/download", {}); } catch (e) { toast(e.message, "error"); } drvLook(); } }, "Download now");
  const drvBox = h("input", { type: "checkbox", id: "sdrv", checked: st.drivers, disabled: locked, onchange: (e) => { st.drivers = e.target.checked; } });
  let timer = 0;
  async function drvLook() {
    clearTimeout(timer);
    if (!m.el.isConnected) return;
    try {
      const d = await api("/api/drivers");
      const pct = d.total ? ` ${Math.floor((100 * d.got) / d.total)}%` : "";
      const inst = d.installer || {};
      drvText.textContent = d.state === "ready" ? (inst.state === "ready" ? `On this server (${fmtBytes(inst.size)}), shared by every Windows machine.${d.sha256 ? ` Fingerprint (SHA-256) of the downloaded drivers: ${d.sha256.slice(0, 16)}…` : ""}`
          : inst.state === "building" ? "Putting together the one-click installer disc…" : inst.state === "error" ? `Downloaded, but the installer disc could not be built: ${inst.error}` : "Downloaded.")
        : d.state === "downloading" ? `Downloading…${pct}` : d.state === "verifying" ? "Checking the download…"
        : d.state === "error" ? `Could not download it: ${d.error}${d.folder ? ` You can also copy a file named virtio-win.iso into ${d.folder} on the server.` : ""}` : "Not on this server yet. It is a one-time download of about 0.7 GB.";
      drvGet.style.display = d.state === "idle" || d.state === "error" ? "" : "none";
      if (d.state === "downloading" || d.state === "verifying" || inst.state === "building") timer = setTimeout(drvLook, 2000);
    } catch { /* the page is closing or the server is busy: say nothing */ }
  }
  const m = modal({ title: "Machine settings", body: [locked ? h("p", { class: "chip warn", style: { marginBottom: "14px", whiteSpace: "normal" } }, icon("lock", 14), vm.state === "suspended" ? "This machine is frozen. Resume it, shut it down, then change hardware settings. You can still rename it." : "Shut the machine down to change its hardware settings. You can still rename it.") : null,
    h("div", { class: "field" }, h("label", { for: "sn" }, "Name"), h("input", { class: "input", id: "sn", value: st.name, maxlength: 80, oninput: (e) => (st.name = e.target.value) })),
    h("div", { class: "field" }, h("label", {}, "Memory ", memOut), h("input", { class: "range", type: "range", min: 1024, max: Math.max(2048, Math.floor(ram * 0.75) * 1024), step: 512, value: st.mem, disabled: locked, oninput: (e) => { st.mem = +e.target.value; memOut.textContent = `${(st.mem / 1024).toFixed(1)} GB`; } })),
    h("div", { class: "field" }, h("label", {}, "CPUs ", cpuOut), h("input", { class: "range", type: "range", min: 1, max: Math.max(2, Math.min(16, S.overview?.cpus || 8)), step: 1, value: st.cpus, disabled: locked, oninput: (e) => {
      st.cpus = +e.target.value; cpuOut.textContent = st.cpus;
    } })),
    h("div", { class: "field" }, h("label", {}, "Guaranteed CPU floor ", floorOut),
      (floorInput = h("input", { class: "range", type: "range", min: 0, max: mcoreBudget, step: 1, value: st.mcpus, disabled: locked, oninput: (e) => { st.mcpus = +e.target.value; floorOut.textContent = floorTxt(st.mcpus); } })),
      h("p", { class: "hint", style: { marginTop: "6px" } }, "mCores are a finer unit than a whole CPU (2 mCores to one): this machine's own guaranteed share of real processor time whenever the server is busy with several machines at once. It is never a ceiling \u2014 when the rest of the server is quiet, this machine can still use all of it. "
        + `Left at \u201cFull\u201d, it gets the usual, un-throttled share its CPU count already implies. The floor can be dialled all the way up to ${mcoreBudget} mCores \u2014 this server's whole budget \u2014 whatever this machine's own CPU count is set to above: set it that high to guarantee this one machine the entire server over every other machine whenever they compete, or dial it down to guarantee OTHER machines more instead.`)),
    h("div", { class: "field" }, h("label", {}, "Hardware type"), seg),
    h("div", { class: "field" }, h("label", {}, "Network"), net, h("p", { class: "hint", style: { marginTop: "6px" } }, "Connected machines use the zone shown under Firewall. A machine with no network at all cannot reach the internet, this server or other machines.")),
    h("div", { class: "field" }, h("label", {}, "Display"), disp, h("p", { class: "hint", style: { marginTop: "6px" } }, "Standard works everywhere but keeps Windows at one screen size. Improved lets Windows change it (Settings, System, Display) and follow the size of this window, once the Windows drivers are inside Windows. If the screen stays black after switching, set it back to Standard.")),
    h("div", { class: "field" }, h("label", {}, "Disk"), dsk, h("p", { class: "hint", style: { marginTop: "6px" } }, "Compatible (SATA) is what Windows installers can always use without extra drivers. Faster switches this machine's own disk to the virtio-blk device, leaving its network card as it is. ", h("b", {}, "For a Windows that is already installed, switching this straight to Faster can blue-screen it (\u201cINACCESSIBLE_BOOT_DEVICE\u201d)."), " First take a restore point. Then attach the Drivers Disk from its card and run Install.bat once (it stages every driver, viostor included, and tries to set it to load at boot \u2014 check %SystemRoot%\\Temp\\vmos-drivers.log for a viostor line once it is done). For extra safety, also attach a small temporary volume (Storage, Volumes) and start Windows once with it attached so Windows installs the driver for a real device, then detach it. Set Disk to Faster here, save, then start the machine. If it does not come up, roll back to the restore point.")),
    h("div", { class: "field" }, h("label", { class: "check", for: "sdrv", style: { display: "flex", gap: "8px", alignItems: "center" } }, drvBox, "Drivers Disk (an extra CD drive, installs itself)"), h("div", { class: "row", style: { gap: "10px", marginTop: "4px" } }, drvText, drvGet),
      h("p", { class: "hint", style: { marginTop: "6px" } }, "New Windows machines get it automatically and Yado One adds the drivers while Windows sets up. For a Windows that is already installed, this is the same disc you can attach from the machine's own card: start the machine, then open the disc and run Install.bat (Windows usually offers to do this itself)."))],
    actions: [{ label: "Cancel", kind: "ghost" }, { label: "Save", kind: "primary", close: false, onclick: async () => {
      try { await api(`/api/vms/${vm.id}`, locked ? { name: st.name } : { name: st.name, mem_mb: st.mem, cpus: st.cpus, mcpus: st.mcpus, profile: st.profile, internet: st.internet, drivers: st.drivers, display: st.display, disk: st.disk }, "PATCH"); await refreshCore(); toast("Saved", "ok"); m.close("ok"); } catch (e) { toast(e.message, "error"); } } }] });
  drvLook();
}

/* An installed Windows with its drivers added: switch to the display that lets it change the screen size. */
export function improvedDisplayDialog(vm) {
  confirmDialog({ title: "Use the improved display?", confirm: "Yes, switch the display",
    message: `${vm.name} will start with a display that lets Windows change the screen size (Settings, System, Display). It needs the Windows drivers that Yado One added while Windows was being set up. ` +
      (S.awake.includes(vm.id) ? "Shut it down first (from inside Windows, or use Power off), then try again. " : "") + "If the screen stays black the next time it starts, open the machine's settings and set Display back to Standard." }).then(async (yes) => {
    if (!yes) return;
    try { await api(`/api/vms/${vm.id}`, { display: "virtio" }, "PATCH"); await refreshCore(); toast("Done. The improved display is used the next time the machine starts.", "ok", 7000); } catch (e) { toast(e.message, "error"); }
  });
}

/* Start Here for a Windows machine: attach the combined, self-installing Drivers Disk (one disc, one place), then say what to do with it. Needs the machine off, like any other
hardware change, so this is the opposite of displayHelperDialog's old assumption (that one needed the machine already running). */
export function addDriversDiskDialog(vm) {
  const up = S.awake.includes(vm.id);
  const steps = (list) => h("ol", { style: { margin: "6px 0 0 20px", display: "grid", gap: "6px" } }, list.map((t) => h("li", {}, t)));
  const attach = async (e, m) => {
    try {
      await api(`/api/vms/${vm.id}`, { drivers: true }, "PATCH");
      await refreshCore();
      toast(`Attached. Start ${vm.name} to use it.`, "ok", 7000);
      clear(m.body).append(h("p", {}, `The Drivers Disk is attached to ${vm.name}. In Windows:`), steps([
        "Start the machine.",
        "Windows offers to open the disc — choose “Run INSTALL.BAT”. If it does not offer, open This PC and double-click Install.bat on the drive named VMOS_DRIVERS yourself.",
        "Answer Yes if Windows asks for permission.",
        "It stages every driver (display, storage, network), then ejects the disc and restarts Windows on its own.",
      ]));
      m.setActions([{ label: "Done", kind: "primary" }]);
    } catch (err) { toast(err.message, "error", 9000); }
    return false;
  };
  const m = modal({ title: "Add Drivers Disk", body: [
    h("p", { class: "muted" }, `This attaches one disc to ${vm.name} with every Windows driver (display, storage, network) and a one-click installer. Nothing is downloaded into Windows ahead of time; Windows checks the signature on every driver itself.`),
    up ? h("div", { class: "chip warn", style: { whiteSpace: "normal", borderRadius: "14px", padding: "8px 12px", margin: "8px 0", display: "block" } }, "First: ", steps([`Shut ${vm.name} down (from inside Windows, or use Power off).`])) : null],
  actions: [{ label: "Close", kind: "ghost" }, { label: "Add Drivers Disk", kind: "primary", close: false, disabled: up, onclick: attach }] });
  return m;
}

/* ---------- install disc ---------- */
export function installDoneDialog(vm) {
  confirmDialog({ title: "Remove the install disc?", confirm: "Yes, installation is finished",
    message: `Only do this once ${vm.name} has finished installing and starts from its own disk. ` +
      (S.awake.includes(vm.id) ? "Shut it down from inside (or use Power off) and Yado One removes the disc and deletes its sealed copy the moment it stops." : "Yado One will remove the disc and delete its sealed copy from the vault right now.") }).then(async (yes) => {
    if (!yes) return;
    try {
      const r = await api(`/api/vms/${vm.id}/install-done`, {});
      await refreshCore();
      toast(r.ejected ? "Install disc removed. The installer is gone from your vault." : r.pending ? "OK. The disc will be removed when the machine powers off." : "There was no install disc.", "info", 6000);
    } catch (e) { toast(e.message, "error"); }
  });
}
