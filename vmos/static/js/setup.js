// First-run wizard: welcome -> system check -> two passwords -> live self-test -> ready.
import { h, icon, mark, clear, toast, BRAND_NOTE } from "./dom.js";
import { api } from "./api.js";
import { pwField, RULES } from "./actions.js";
import { checkCard, loadChecks, selfTestPanel } from "./views/system.js";

function building() {
  const cols = 5, rows = 6, w = 34, g = 12, W = cols * (w + g) + g, H = rows * (w + g) + g;
  let rects = "";
  for (let r = 0; r < rows; r++) for (let c = 0; c < cols; c++) rects += `<rect x="${g + c * (w + g)}" y="${g + r * (w + g)}" width="${w}" height="${w}" rx="7" ${r === 3 && c === 2 ? 'class="lit-win"' : 'fill="var(--surface2)" stroke="var(--line)"'}/>`;
  const svg = new DOMParser().parseFromString(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="A building of dark windows with one lit"><style>.lit-win{fill:var(--lit);filter:drop-shadow(0 0 16px var(--lit));animation:glow 3s ease-in-out infinite}</style>${rects}</svg>`, "image/svg+xml").documentElement;
  return document.importNode(svg, true);
}

export function mountSetup(root, info, { done }) {
  const STEPS = ["Welcome", "Check", "Passwords", "Test", "Ready"];
  let step = 0, checks = null, vault = false;
  const pane = h("div", { class: "pane" });
  const art = h("div", { class: "art" }, h("div", { style: { textAlign: "center", maxWidth: "380px" } }, building(), h("h2", { style: { marginTop: "26px" } }, "One lit window at a time"), h("p", { class: "muted", style: { marginTop: "8px" } }, "Every machine you run is sealed and encrypted. Only the one you're using is awake.")));
  clear(root).append(h("div", { class: "stage" }, art, pane));
  const bar = () => h("div", { class: "steps", "aria-label": "Setup progress" }, STEPS.map((t, i) => h("div", { class: `s ${i === step ? "on" : ""} ${i < step ? "done" : ""}`, "aria-current": i === step ? "step" : null }, h("i", {}, i < step ? icon("check", 13) : String(i + 1)), t)));
  const show = (...kids) => { clear(pane).append(h("div", { class: "row", title: BRAND_NOTE, style: { marginBottom: "22px", gap: "10px" } }, mark(30, 4), h("b", { style: { font: "650 20px var(--display)" } }, "Yado")), bar(), ...kids); window.scrollTo(0, 0); };

  function welcome() {
    step = 0;
    show(h("h1", {}, "Let's set up your private vault"), h("p", { class: "muted", style: { margin: "8px 0 24px", fontSize: "17px" } }, "It takes about three minutes. You'll check this server, choose two passwords, and watch a tiny test machine boot from your new vault."),
      h("div", { class: "stack", style: { gap: "14px", marginBottom: "28px" } }, [["lock", "Everything is encrypted", "Machines, memory and backups are unreadable without your password."], ["key", "Two different passwords", "One opens your data. One approves risky changes."], ["monitor", "Runs in your browser", "No extra software. You'll see your machines' screens right here."]].map(([i, t, d]) => h("div", { class: "tile" }, h("span", { style: { color: "var(--ice)" } }, icon(i, 24)), h("div", {}, h("b", {}, t), h("div", { class: "hint" }, d))))),
      h("button", { class: "btn primary", onclick: check }, "Get started", icon("arrow", 17)));
  }
  async function check() {
    step = 1;
    const list = h("div", { class: "stack", style: { gap: "10px" } }), foot = h("div", { class: "row", style: { marginTop: "18px" } });
    show(h("h1", {}, "Checking this server"), h("p", { class: "muted", style: { margin: "8px 0 18px" } }, "Anything that needs attention shows exactly what to do."), list, foot);
    async function run() {
      clear(list).append(h("div", { class: "row muted" }, h("span", { class: "spin" }), "Checking…")); clear(foot);
      try { checks = await loadChecks(); } catch (e) { clear(list).append(h("div", { class: "err" }, e.message)); return; }
      clear(list).append(...checks.checks.sort((a, b) => ({ fail: 0, warn: 1, ok: 2 }[a.status] - { fail: 0, warn: 1, ok: 2 }[b.status])).map(checkCard));
      const bad = checks.checks.filter((c) => c.status === "fail").length, warn = checks.checks.filter((c) => c.status === "warn").length;
      foot.append(h("button", { class: "btn ghost", onclick: run }, icon("refresh", 16), "Check again"), h("span", { class: "spacer" }),
        bad ? h("span", { class: "chip bad" }, `${bad} thing${bad > 1 ? "s" : ""} to fix first`) : warn ? h("span", { class: "chip warn" }, `${warn} warning${warn > 1 ? "s" : ""}: you can continue`) : h("span", { class: "chip ok" }, "All good"),
        h("button", { class: "btn primary", disabled: !checks.ready, onclick: passwords }, "Continue", icon("arrow", 17)));
    }
    run();
  }
  function passwords() {
    step = 2;
    const code = info.setup_code_required ? h("input", { class: "input", id: "sc", autocomplete: "off", placeholder: "ABCD-2345", style: { textTransform: "uppercase", letterSpacing: ".1em", fontFamily: "var(--mono)" } }) : null;
    const v = pwField("vp1", "Volume password", { onInput: validate }), vc = h("input", { class: "input", type: "password", id: "vp2", autocomplete: "new-password", oninput: validate, "aria-label": "Repeat volume password" });
    const a = pwField("ap1", "Admin password", { onInput: validate });
    const ack = h("input", { type: "checkbox", id: "ack", onchange: validate, style: { width: "20px", height: "20px", accentColor: "var(--ice)", marginTop: "2px" } });
    const msg = h("div", { class: "err", role: "alert" }), go = h("button", { class: "btn primary", disabled: true, onclick: create }, icon("lock", 17), "Create my vault");
    function validate() {
      const same = v.inp.value && a.inp.value && (v.inp.value.toLowerCase().includes(a.inp.value.toLowerCase()) || a.inp.value.toLowerCase().includes(v.inp.value.toLowerCase()));
      const mism = vc.value && vc.value !== v.inp.value;
      msg.textContent = same ? "The two passwords must be different (and not contain each other)." : mism ? "The repeated volume password doesn't match." : "";
      go.disabled = !(v.ok() && a.ok() && !same && vc.value === v.inp.value && ack.checked && (!code || code.value.trim().length >= 8));
    }
    code && code.addEventListener("input", validate);
    async function create() {
      go.disabled = true; go.replaceChildren(h("span", { class: "spin" }), "Creating…");
      try { await api("/api/init", { volume_password: v.inp.value, admin_password: a.inp.value, setup_code: code ? code.value : "" }); vault = true; v.inp.value = vc.value = a.inp.value = ""; test(); }
      catch (e) { msg.textContent = e.message; go.disabled = false; go.replaceChildren(icon("lock", 17), "Create my vault"); }
    }
    show(h("h1", {}, "Choose your two passwords"), h("p", { class: "muted", style: { margin: "8px 0 20px" } }, "They protect different things, so they must be different. Pick ones you can remember. Nobody, including us, can recover them."),
      code ? h("div", { class: "card", style: { marginBottom: "16px" } }, h("div", { class: "field", style: { margin: 0 } }, h("label", { for: "sc" }, "Setup code"), code, h("div", { class: "hint" }, "Printed in the terminal when Yado was installed. It stops anyone else on your network from creating the vault first."))) : null,
      h("div", { class: "grid g2", style: { alignItems: "start" } },
        h("div", { class: "card" }, h("div", { class: "row", style: { gap: "8px", marginBottom: "4px" } }, icon("unlock", 20, "faint"), h("h3", {}, "Volume password")), h("p", { class: "hint", style: { marginBottom: "12px" } }, "Opens your vault every time you start Yado."), v.el, h("div", { class: "field", style: { margin: 0 } }, h("label", { for: "vp2" }, "Repeat it"), vc)),
        h("div", { class: "card", style: { borderColor: "color-mix(in srgb,var(--admin) 45%,var(--line))" } }, h("div", { class: "row", style: { gap: "8px", marginBottom: "4px" } }, icon("key", 20, "faint"), h("h3", { style: { color: "var(--admin)" } }, "Admin password")), h("p", { class: "hint", style: { marginBottom: "12px" } }, "Approves things with consequences: saving edits, deleting, sending files between machines."), a.el)),
      h("label", { class: "row", style: { gap: "12px", margin: "18px 0 8px", flexWrap: "nowrap", alignItems: "flex-start", cursor: "pointer" } }, ack, h("span", {}, "I understand there is no way to recover these passwords, and I've stored them somewhere safe.")), msg,
      h("div", { class: "row", style: { marginTop: "14px" } }, h("button", { class: "btn ghost", onclick: check }, "Back"), h("span", { class: "spacer" }), go));
    validate();
  }
  function test() {
    step = 3;
    let result = null; const foot = h("div", { class: "row", style: { marginTop: "18px" } });
    const panel = selfTestPanel({ autoStart: true, onDone: (job) => { result = job; clear(foot).append(h("span", { class: "spacer" }), job.ok ? null : h("span", { class: "hint", style: { alignSelf: "center" } }, "You can continue and fix this later under System."), h("button", { class: job.ok ? "btn primary" : "btn", onclick: ready }, job.ok ? "Continue" : "Continue anyway", icon("arrow", 17))); } });
    show(h("h1", {}, "Your vault is created. Now let's prove it works"), h("p", { class: "muted", style: { margin: "8px 0 18px" } }, "Yado is booting a tiny test machine from your new encrypted vault, then freezing and resuming it. This is a real run, not a simulation."), panel.el, foot);
  }
  function ready() {
    step = 4;
    show(h("div", { style: { textAlign: "center", padding: "20px 0" } }, mark(80, 4), h("h1", { style: { margin: "18px 0 8px" } }, "Your vault is ready"), h("p", { class: "muted", style: { marginBottom: "26px", fontSize: "17px" } }, "Next: create your first machine. A short tour can show you around first."),
      h("div", { class: "row", style: { justifyContent: "center" } }, h("button", { class: "btn primary", onclick: () => done(true) }, icon("spark", 17), "Show me around"), h("button", { class: "btn", onclick: () => done(false) }, "Go to my dashboard"))));
  }
  welcome();
}
