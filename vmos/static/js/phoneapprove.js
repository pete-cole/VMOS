// Fingerprint approval on a paired phone (server side: vmos/approvals.py, vmos/approveapi.py).
// The waiting panel is shared by the sign-in page and the admin window dialog: it asks the server to send the request, shows the number the phone will ask for, counts down, and
// follows the request until the phone answers. Nothing here is a secret: the number is only there for the person to compare with the one on the phone.
import { h, icon } from "./dom.js";
import { api } from "./api.js";

/**
 * start():  asks for the request, answers {token, code, phones, expires_in}
 * poll(t):  the state of it: {state: waiting|done|denied|expired|failed|cancelled, why, reached, hint, expires_in, ...}
 * onEnd(r): {ok: true, res} when the phone approved and the server did what was asked, else {ok: false, why}
 */
export function phonePanel({ start, poll, onEnd }) {
  const code = h("div", { class: "pcode", "aria-live": "polite", "aria-label": "Number to pick on the phone" }, "··");
  const msg = h("p", { class: "muted", role: "status" }, "Asking your phone…");
  const left = h("span", { class: "hint" }, "");
  const stop = h("button", { class: "btn", type: "button" }, "Cancel");
  const el = h("div", { class: "phonewait", role: "group", "aria-label": "Waiting for your phone" },
    h("div", { class: "pcodewrap" }, h("span", { class: "hint" }, "Pick this number on your phone"), code),
    msg, h("div", { class: "row", style: { justifyContent: "space-between" } }, stop, left));
  let token = "", timer = 0, over = false, errs = 0;
  const end = (r) => { if (over) return; over = true; clearInterval(timer); onEnd(r); };
  const cancel = async () => {
    if (token) { try { await api(`/api/approve/${token}/cancel`, {}); } catch { /* it ends by itself */ } }
    end({ ok: false, why: "Cancelled." });
  };
  stop.addEventListener("click", cancel);
  const look = async () => {
    if (over || !token) return;
    let r;
    try { r = await poll(token); errs = 0; } catch (e) {
      if (e && (e.status === 404 || e.status === 409 || e.status === 401 || e.status === 403)) return end({ ok: false, why: e.message });
      if (++errs > 6) return end({ ok: false, why: "Lost touch with Yado One." });
      return;
    }
    if (r.state === "waiting") {
      left.textContent = r.expires_in ? `${r.expires_in}s left` : "";
      msg.textContent = r.hint || (r.reached ? "Request sent. On your phone tap the Yado One notification, pick the number above and touch the fingerprint sensor." : "Asking your phone…");
      return;
    }
    end(r.state === "done" ? { ok: true, res: r } : { ok: false, why: r.why || "The phone did not approve it." });
  };
  (async () => {
    let s;
    try { s = await start(); } catch (e) { return end({ ok: false, why: e.message }); }
    token = s.token; code.textContent = s.code;
    msg.textContent = s.phones && s.phones.length ? `Asking ${s.phones.join(", ")}…` : "Asking your phone…";
    left.textContent = `${s.expires_in}s left`;
    timer = setInterval(look, 1000);
    look();
  })();
  el.cancel = cancel;
  return el;
}

/** The sign-in page: below the password field, "Unlock with my phone" and the panel that takes its place while it waits. */
export function unlockWithPhone({ done, auto = false }) {
  const note = h("p", { class: "hint", role: "status" });
  const box = h("div", { class: "phoneunlock" });
  const btn = h("button", { class: "btn block", type: "button" }, icon("phone", 18), "Unlock with my phone");
  const idle = () => { box.replaceChildren(btn, note); btn.disabled = false; };
  const go = () => {
    btn.disabled = true; note.textContent = "";
    box.replaceChildren(phonePanel({
      start: () => api("/api/approve/unlock", {}),
      poll: (t) => api(`/api/approve/unlock/${t}`),
      onEnd: (r) => { if (r.ok) { box.replaceChildren(h("p", { class: "ok", role: "status" }, "Approved. Opening Yado One…")); done(); } else { idle(); note.textContent = `${r.why} You can still type the volume password.`; } },
    }));
  };
  btn.addEventListener("click", go);
  if (auto) go(); else idle();                                   // auto: inside the Yado One app, ask the phone straight away so there is no web button to tap
  return box;
}

/** The Developers page gate: "Approve on my phone" under the password, and the panel that takes its place while it waits. `done` runs when the phone has opened the page; `show(text)` puts a sentence under the password field. */
export function devWithPhone({ done, show, route = "dev", page = "Developers page" }) {
  const box = h("div", { class: "phoneunlock" });
  const btn = h("button", { class: "btn block", type: "button" }, icon("phone", 18), "Approve on my phone");
  const idle = () => { box.replaceChildren(btn); btn.disabled = false; };
  btn.addEventListener("click", () => {
    btn.disabled = true; show("");
    box.replaceChildren(phonePanel({
      start: () => api(`/api/approve/${route}`, {}),
      poll: (t) => api(`/api/approve/${route}/${t}`),
      onEnd: (r) => { if (r.ok) { box.replaceChildren(h("p", { class: "ok", role: "status" }, `Approved. Opening the ${page}…`)); done(); } else { idle(); show(`${r.why} You can still type the admin password.`); } },
    }));
  });
  idle();
  return box;
}
