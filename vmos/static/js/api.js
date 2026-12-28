export class ApiError extends Error { constructor(msg, status) { super(msg); this.status = status; } }
export const bus = new EventTarget();
/** Stands for "no password typed: use this console's open admin window". It is sent to the server as an empty password. */
export const WINDOW_PW = "\u0001admin-window";
/** Set by main.js: this console is the Public Preview's (limited: it never asks for the admin password, and shows only itself as a person to give a machine to). */
export const mode = { preview: false, self: null };

const early = new Map();                                       // address -> { at, p }: answers fetched ahead of the click, each used once
const EARLY_MS = 10000;
const saving = () => !!(navigator.connection && navigator.connection.saveData);
/** Ask for a screen's data before the person opens it. The next plain `api(url)` for the same address uses the answer instead of asking again; any change (a POST, PUT, DELETE) throws all of them away. */
export function prefetch(url) {
  if (saving()) return;
  const e = early.get(url);
  if (e && Date.now() - e.at < EARLY_MS) return;
  const p = call(url); p.catch(() => {});
  early.set(url, { at: Date.now(), p });
}
export async function api(url, body, method) {
  const m = method || (body === undefined ? "GET" : "POST");
  if (m !== "GET") early.clear();
  else {
    const e = early.get(url);
    if (e) { early.delete(url); if (Date.now() - e.at < EARLY_MS) { try { return await e.p; } catch { /* it failed ahead of time: ask again, so the person sees the real reason */ } } }
  }
  return call(url, body, method);
}
async function call(url, body, method) {
  const o = { method: method || (body === undefined ? "GET" : "POST"), headers: { "X-VMOS": "1" }, credentials: "same-origin" };
  if (body !== undefined) { o.headers["Content-Type"] = "application/json"; o.body = JSON.stringify(body, (k, v) => (k === "admin_password" && v === WINDOW_PW ? "" : v)); }
  let r;
  try { r = await fetch(url, o); } catch { throw new ApiError("Cannot reach Yado One. Is the service running?", 0); }
  let j = {}; try { j = await r.json(); } catch { /* empty body */ }
  if (!r.ok) {
    const msg = typeof j.error === "string" ? j.error : typeof j.detail === "string" ? j.detail : Array.isArray(j.detail) ? "Please check the values you entered." : r.statusText;
    if (r.status === 401 && (j.detail === "locked" || j.error === "locked")) bus.dispatchEvent(new Event("locked"));
    if (r.status === 401 && /^The admin window has ended/.test(j.error || "")) bus.dispatchEvent(new Event("windowended"));
    const err = new ApiError(msg === "locked" ? "Your session ended. Please unlock again." : msg, r.status); err.code = j.code;
    if (msg === "locked") err.locked = true;      // the "locked" event already drives the unlock screen, so callers can skip toasting this one (it stacks, one per concurrent request)
    throw err;
  }
  return j;
}

/** Streams a file to the image library with progress. */
export function uploadFile(file, onProgress) {
  return new Promise((resolve, reject) => {
    const x = new XMLHttpRequest();
    x.open("PUT", "/api/images/" + encodeURIComponent(file.name));
    x.setRequestHeader("X-VMOS", "1");
    x.upload.onprogress = (e) => e.lengthComputable && onProgress && onProgress(e.loaded / e.total);
    x.onload = () => { let j = {}; try { j = JSON.parse(x.responseText); } catch { /* */ } x.status < 300 ? resolve(j) : reject(new ApiError(j.error || j.detail || "Upload failed", x.status)); };
    x.onerror = () => reject(new ApiError("The upload was interrupted.", 0));
    x.send(file);
  });
}
