// The admin window and the lock window (the server side is vmos/adminwin.py).
//   Admin window: type the admin password once, pick a length, and for that long admin changes are not asked for again.
//   Lock window:  for that long this console is not locked for being idle.
// Both belong to this browser sign-in only, end by themselves, and "Back to normal" ends either one at any time without a password.
import { h, icon, toast, modal, askAdmin, adminHook } from "./dom.js";
import { api, bus } from "./api.js";
import { guideUrl } from "./guide.js";
import { phonePanel } from "./phoneapprove.js";

const LABEL = { 15: "15 minutes", 30: "30 minutes", 60: "1 hour", 1440: "24 hours" };
const state = { admin: { open: false, until: 0, minutes: 0 }, lock: { open: false, until: 0, minutes: 0 }, choices: [15, 30, 60, 1440], normal: 15, phone: false, totp: false };
const watchers = new Set();
const fire = () => watchers.forEach((f) => f());
export const onWindow = (f) => { watchers.add(f); return () => watchers.delete(f); };

const live = (w) => w.open && Date.now() < w.until - 1500;                       // a little early: never count on the last second
export const adminOpen = () => live(state.admin);
export const adminUntil = () => (live(state.admin) ? state.admin.until : 0);
export const lockOpen = () => live(state.lock);
const left = (kind) => Math.max(0, Math.round((state[kind].until - Date.now()) / 1000));
/** 14:32 under an hour, 23 h 05 min above it. */
export const clockText = (s) => (s >= 3600 ? `${Math.floor(s / 3600)} h ${String(Math.floor((s % 3600) / 60)).padStart(2, "0")} min` : `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`);

function take(v) {
  for (const k of ["admin", "lock"]) state[k] = { open: !!v[k].open, minutes: v[k].minutes || 0, until: v[k].open ? Date.now() + v[k].left_s * 1000 : 0 };
  state.choices = v.choices || state.choices;
  state.normal = v.normal_minutes || 15;
  state.totp = !!v.totp;                                                       // an authenticator is set up: opening a window needs its code too
  state.phone = !!v.phone_approval;                                            // a paired phone can approve with a fingerprint (the password always still works)
  fire();
}
export async function refreshWindows() { try { take(await api("/api/window")); } catch { /* signed out, or the server is away */ } }
export async function startWindow(kind, minutes, pw) {
  await refreshWindows();                                                      // two-factor may have been switched on or off since this page opened
  if (state.totp) return codeWindow(kind, minutes, pw);
  try { take(await api("/api/window/start", { kind, minutes, admin_password: pw })); return true; } catch (e) { toast(e.message, "error"); return false; }
}
/** Two-factor is on: ask for the authenticator code, and open the window with the password already typed. A code that is refused can be typed again. Resolves to true when the window is open. */
function codeWindow(kind, minutes, pw) {
  let ok = false, busy = false;
  const inp = h("input", { class: "input", type: "text", inputmode: "numeric", autocomplete: "one-time-code", maxlength: 16, "aria-label": "Authenticator code", placeholder: "6-digit code", onkeydown: (e) => { if (e.key === "Enter") { e.preventDefault(); go(); } } });
  const msg = h("div", { class: "err", role: "alert" });
  async function go() {
    if (busy || !inp.value.trim()) return;
    busy = true; msg.textContent = "";
    try { take(await api("/api/window/start", { kind, minutes, admin_password: pw, code: inp.value.trim() })); ok = true; m.close("ok"); } catch (e) { msg.textContent = e.message; inp.select(); } finally { busy = false; }
  }
  const m = modal({ title: "Authenticator code", kind: "admin", body: [h("p", { class: "muted", style: { marginBottom: "14px" } }, "Two-factor is on. Enter the current code from your authenticator app (or a recovery code)."), inp, msg],
    actions: [{ label: "Cancel", kind: "ghost", value: "no" }, { label: "Approve", kind: "admin", icon: "key", close: false, onclick: () => { go(); return false; } }] });
  setTimeout(() => inp.focus(), 50);
  return m.done.then(() => ok);
}
/** Open a window by fingerprint on the paired phone: a small dialog with the number to pick on the phone. Resolves to true when the window is open. */
export function phoneWindow(kind, minutes) {
  return new Promise((res) => {
    let panel;
    const m = modal({ title: "Approve on your phone", kind: "admin", body: [h("p", { class: "muted", style: { marginBottom: "10px" } }, kind === "admin" ? `Open the admin window for ${LABEL[minutes]}.` : `Keep this console unlocked for ${LABEL[minutes]}.`),
      panel = phonePanel({
        start: () => api("/api/approve/window", { kind, minutes }),
        poll: (t) => api(`/api/approve/window/${t}`),
        onEnd: (r) => {
          if (r.ok) { take(r.res.window); toast(kind === "admin" ? `Admin window open for ${LABEL[minutes]}.` : `This console stays unlocked for ${LABEL[minutes]}.`, "ok", 4500); res(true); }
          else { toast(r.why, "error", 6000); res(false); }
          m.close("end");
        } })],
      actions: [{ label: "Close", kind: "ghost", value: "no" }] });
    m.done.then((v) => { if (v !== "end") panel.cancel(); });
  });
}
export async function endWindow(kind = "all") {
  try { take(await api("/api/window/end", { kind })); return true; } catch (e) { toast(e.message, "error"); return false; }
}

// While a window is open the clocks tick; when its time is up here, everything that shows it is told.
setInterval(() => {
  let ended = false;
  for (const k of ["admin", "lock"]) if (state[k].open && Date.now() >= state[k].until) { state[k] = { open: false, until: 0, minutes: 0 }; ended = true; }
  if (ended || state.admin.open || state.lock.open) fire();
}, 1000);
bus.addEventListener("windowended", refreshWindows);                              // the server says the window is gone: do not trust the local clock
bus.addEventListener("locked", () => { state.admin = { open: false, until: 0, minutes: 0 }; state.lock = { open: false, until: 0, minutes: 0 }; fire(); });

adminHook.open = adminOpen;
adminHook.start = (minutes, pw) => startWindow("admin", minutes, pw).then((ok) => { if (ok) toast(`Admin changes will not ask for the password for ${LABEL[minutes]}.`, "ok", 5000); return ok; });
adminHook.choices = state.choices.map((m) => [m, LABEL[m]]);
adminHook.phoneOk = () => state.phone;
adminHook.phone = (minutes) => phoneWindow("admin", minutes);

/** The key button in the top bar. It says when a window is open and how long is left, and opens the dialog. */
export function windowButton() {
  const label = h("span", { class: "wl" });
  const b = h("button", { class: "btn sm winbtn", id: "win-btn", "aria-label": "Admin and lock windows", title: "Admin and lock windows: stop being asked for the admin password for a while, or keep this console unlocked longer", onclick: openWindows }, icon("key", 16), label);
  const paint = () => {
    const a = adminOpen(), l = lockOpen();
    b.classList.toggle("on", a || l);
    label.textContent = a ? `Admin open · ${clockText(left("admin"))}` : l ? `Unlocked · ${clockText(left("lock"))}` : "Admin";
    b.setAttribute("aria-label", a ? `Admin window open, ${clockText(left("admin"))} left` : l ? `Lock window open, ${clockText(left("lock"))} left` : "Admin and lock windows");
  };
  const off = onWindow(paint);
  const watch = setInterval(() => { if (!b.isConnected) { clearInterval(watch); off(); } }, 3000);
  take({ admin: { open: false }, lock: { open: false } });                    // a fresh sign-in starts from normal until the server says otherwise
  refreshWindows();
  return b;
}

/** The dialog: one card for each window, with the length to pick, the way in (the admin password) and the way back (Back to normal). */
export function openWindows() {
  const pick = { admin: 15, lock: 15 };
  const body = h("div", { class: "stack", style: { gap: "16px" } });
  let shown = "";
  const timeSpan = (kind) => h("b", { "data-left": kind }, clockText(left(kind)));
  const card = (kind) => {
    const on = live(state[kind]);
    const isAdmin = kind === "admin";
    const head = isAdmin ? "Admin changes" : "Keep this console unlocked";
    const normal = isAdmin ? "Normal: every admin change asks for the admin password." : `Normal: this console locks after ${state.normal} minutes without use.`;
    const sel = h("select", { class: "input", "aria-label": isAdmin ? "How long to leave admin changes open" : "How long to keep this console unlocked", onchange: () => { pick[kind] = +sel.value; } }, state.choices.map((m) => h("option", { value: String(m), selected: m === pick[kind] }, LABEL[m])));
    const start = h("button", { class: "btn admin", onclick: async () => {
      const mins = pick[kind];
      const pw = await askAdmin(isAdmin ? `Open the admin window for ${LABEL[mins]}. Type the admin password once.` : `Keeping this console unlocked for ${LABEL[mins]} needs the admin password.`, { force: isAdmin, choose: false });
      if (pw == null) return;
      if (await startWindow(kind, mins, pw)) toast(isAdmin ? `Admin window open for ${LABEL[mins]}.` : `This console stays unlocked for ${LABEL[mins]}.`, "ok", 4500);
    } }, icon("key", 16), isAdmin ? "Open admin window" : "Keep unlocked");
    const phone = state.phone && !on ? h("button", { class: "btn", type: "button", onclick: () => phoneWindow(kind, pick[kind]) }, icon("phone", 16), "Approve on my phone") : null;
    return h("section", { class: `card winCard ${on ? "open" : ""}`, "aria-label": head },
      h("div", { class: "row", style: { marginBottom: "6px" } }, h("h3", { style: { flex: 1 } }, head), on ? h("span", { class: "chip admin" }, icon("key", 13), "Open") : h("span", { class: "chip faint" }, "Normal")),
      on ? h("p", {}, isAdmin ? ["Open for ", timeSpan(kind), " more. Admin changes from this console do not ask for the password."] : ["Open for ", timeSpan(kind), " more. This console stays unlocked even if you walk away."])
         : h("p", { class: "muted" }, normal),
      on ? h("div", { class: "row", style: { marginTop: "12px" } }, h("button", { class: "btn", onclick: async () => { if (await endWindow(kind)) toast("Back to normal.", "ok", 3000); } }, icon("lock", 16), "Back to normal"))
         : h("div", { class: "row", style: { marginTop: "12px", flexWrap: "nowrap" } }, h("div", { style: { flex: 1, minWidth: 0 } }, sel), start, phone));
  };
  const render = () => {
    const sig = `${live(state.admin)}${live(state.lock)}${state.normal}${state.phone}`;
    if (sig === shown) { body.querySelectorAll("[data-left]").forEach((el) => { el.textContent = clockText(left(el.dataset.left)); }); return; }
    shown = sig;
    body.replaceChildren(
      h("p", { class: "muted" }, "Type the admin password once, pick how long, and Yado One stops asking until the time is up. Back to normal is always one press, and never needs the password."),
      card("admin"), card("lock"),
      h("p", { class: "hint" }, "A window covers only this browser sign-in. It ends by itself when the time is up, when the system is locked and when the server restarts. Changing a password always asks, even in a window. Everything done in a window is still written to the activity log."));
  };
  const m = modal({ title: "Admin and lock windows", body, wide: true, kind: "admin",
    actions: [{ label: "How this works", kind: "ghost", close: false, onclick: () => { window.open(guideUrl("windows"), "_blank", "noopener"); return false; } }, { label: "Done", kind: "primary" }] });
  const off = onWindow(render);
  m.done.then(off);
  refreshWindows().then(render);
  render();
}
