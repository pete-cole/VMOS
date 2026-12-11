import { h, icon, toast, modal, clear } from "../dom.js";
import { api } from "../api.js";
import { S, active } from "../store.js";
import { go } from "../nav.js";
import { emptyState, stateInfo } from "./common.js";
import { attachPaste } from "../clip.js";
import { loadViewer, stageWriter, watchStall, facts } from "../screenload.js";
import { fullScreen } from "../fullscreen.js";
import { attachDrop } from "../drop.js";
import { attachSoftKeys, wantsSoftKeys } from "../softkeys.js";
import { openMachine, suspendActive, shutdownActive, forceOff, helperDialog } from "../actions.js";

export function mount() {
  const el = h("div", { class: "cwrap" });
  let rfb = null, current = null, fit = true, token = 0, paste = null, full = null, soft = null, drop = null;

  let up = false, stopWatch = null;
  function teardown() { token++; if (drop) { drop.destroy(); drop = null; } if (soft) { soft.destroy(); soft = null; } if (full) { full.destroy(); full = null; } if (stopWatch) { stopWatch(); stopWatch = null; } if (paste) { paste.destroy(); paste = null; } if (rfb) { try { rfb.disconnect(); } catch { /* already closed */ } } rfb = null; up = false; }

  function empty() {
    teardown(); current = null;
    el.replaceChildren(h("div", { class: "card", style: { margin: "auto", maxWidth: "620px", width: "100%" } }, emptyState("monitor", "No machine is awake", S.shared.length ? "Pick one to wake. Its screen appears right here in your browser." : "Create a machine first, then its screen appears here.",
      ...(S.shared.length ? S.shared.slice(0, 4).map((v) => h("button", { class: "btn primary", onclick: () => openMachine(v) }, icon("play", 16), `${v.state === "suspended" ? "Resume" : "Start"} ${v.name}`)) : [h("button", { class: "btn primary", onclick: () => go("machines") }, "Go to Machines")]))));
  }

  async function connect(vm) {
    teardown(); current = vm.id; const my = token;
    const cover = h("div", { class: "cover" }, h("div", {}, h("div", { class: "spin" }), h("p", { style: { marginTop: "12px" } }, "Connecting to the screen…")));
    const say = stageWriter(cover); let stage = "starting";
    const screen = h("div", { "aria-label": `${vm.name} screen` });
    const box = h("div", { class: "screenbox" }, screen, cover);
    full = fullScreen(box, { extra: () => (wantsSoftKeys() ? [h("button", { class: "btn sm", onclick: () => soft && soft.toggle() }, icon("keyboard", 16), "Keyboard")] : []) });
    const helper = h("span", { class: "chip" });
    drop = attachDrop({ host: box, getRfb: () => (rfb && up ? rfb : null), base: "/api" });
    paste = attachPaste({ host: box, getRfb: () => (rfb && up ? rfb : null), onFiles: (f) => drop.send(f) });
    soft = attachSoftKeys({ host: box, getRfb: () => (rfb && up ? rfb : null), paste });
    const drawHelper = () => { clear(helper).append(h("span", { class: "dot ok" }), "Helper connected"); helper.style.cursor = "pointer"; helper.title = "The optional helper inside this machine is answering"; helper.onclick = helperDialog; helper.style.display = S.agent?.connected ? "" : "none"; };
    drawHelper(); el.update = drawHelper;
    const tool = h("div", { class: "ctool" },
      h("button", { class: "btn sm", title: "Send Ctrl+Alt+Del to the machine", onclick: () => rfb && up && rfb.sendCtrlAltDel() }, icon("keyboard", 16), "Ctrl+Alt+Del"),
      h("button", { class: "btn sm", onclick: (e) => { fit = !fit; if (rfb && up) { rfb.scaleViewport = fit; rfb.clipViewport = !fit; rfb.dragViewport = !fit; } e.currentTarget.lastChild.textContent = fit ? "Fit to window" : "Actual size"; } }, icon("max", 16), "Fit to window"),
      h("button", { class: "btn sm", onclick: () => full && full.toggle() }, icon("max", 16), "Full screen"),
      soft.el,
      h("span", { class: "spacer" }), helper,
      h("button", { class: "btn sm", onclick: suspendActive }, icon("pause", 16), "Suspend"), h("button", { class: "btn sm", onclick: shutdownActive }, icon("power", 16), "Shut down"), h("button", { class: "btn sm danger", onclick: forceOff }, "Force off"));
    if (vm.private) { [...tool.children].slice(0, 4).forEach((x) => x.remove()); helper.remove(); }      // the operator can only freeze or power off a private machine
    el.replaceChildren(tool, box);
    const cov = (title, text, ...btns) => { clear(cover).append(h("div", {}, h("h3", {}, title), h("p", { style: { margin: "6px 0 14px", opacity: 0.8 } }, text), h("div", { class: "row", style: { justifyContent: "center" } }, btns))); cover.style.display = ""; };
    if (vm.private) return cov("This machine is private", `“${vm.name}” belongs to ${(vm.owners || []).join(", ") || "a person"}. Its screen is shown only to them, at the portal. You can still freeze it or switch it off with the buttons above.`);
    try {
      say("Loading the screen viewer…"); stage = "loading the screen viewer";
      const [{ default: RFB }, con] = await Promise.all([loadViewer(), api("/api/console")]);
      if (my !== token) return;
      if (!con.vm) throw new Error("The machine is no longer running.");
      say("Opening the link to the machine's display…"); stage = "opening the link to the machine's display";
      stopWatch = watchStall(25000, () => up, () => { if (my === token) cov("The screen is not answering", `It stopped while ${stage}. (${facts()})`, h("button", { class: "btn primary", onclick: () => connect(vm) }, icon("refresh", 16), "Try again")); });
      rfb = new RFB(screen, `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/api/console/ws`, { credentials: { password: con.password }, wsProtocols: ["binary"] });
      rfb.scaleViewport = true; rfb.resizeSession = false; rfb.showDotCursor = true; rfb.focusOnClick = true; rfb.qualityLevel = 7; rfb.compressionLevel = 2;
      rfb.addEventListener("connect", () => { up = true; if (stopWatch) stopWatch(); cover.style.display = "none"; rfb.focus(); });
      rfb.addEventListener("credentialsrequired", () => { stage = "signing in to the machine's display"; say("Signing in to the machine's display…"); rfb.sendCredentials({ password: con.password }); });
      rfb.addEventListener("securityfailure", (e) => cov("The screen refused the connection", e.detail.reason || "Authentication failed.", h("button", { class: "btn primary", onclick: () => connect(vm) }, "Try again")));
      rfb.addEventListener("disconnect", (e) => { up = false; if (stopWatch) stopWatch(); if (my !== token) return; cov(e.detail.clean ? "The screen was closed" : "The screen connection dropped", e.detail.clean ? "The machine may have been suspended or shut down." : `VMOS could not keep the link to the machine's display. It stopped while ${stage}. (${facts()})`, h("button", { class: "btn primary", onclick: () => connect(vm) }, icon("refresh", 16), "Reconnect"), h("button", { class: "btn", onclick: () => go("machines") }, "Back to machines")); });
    } catch (e) { cov("Can't show the screen", `${e.message} (${facts()})`, h("button", { class: "btn primary", onclick: () => connect(vm) }, "Try again")); }
  }

  function update() {
    const vm = active();
    if (!vm) { if (current !== null) empty(); else if (!el.firstChild) empty(); return; }
    if (vm.id !== current) connect(vm); else if (el.update) el.update();
  }
  update();
  return { el, update, destroy: teardown };
}
