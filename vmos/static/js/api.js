export class ApiError extends Error { constructor(msg, status) { super(msg); this.status = status; } }
export const bus = new EventTarget();
/** Stands for "no password typed: use this console's open admin window". It is sent to the server as an empty password. */
export const WINDOW_PW = "\u0001admin-window";

export async function api(url, body, method) {
  const o = { method: method || (body === undefined ? "GET" : "POST"), headers: { "X-VMOS": "1" }, credentials: "same-origin" };
  if (body !== undefined) { o.headers["Content-Type"] = "application/json"; o.body = JSON.stringify(body, (k, v) => (k === "admin_password" && v === WINDOW_PW ? "" : v)); }
  let r;
  try { r = await fetch(url, o); } catch { throw new ApiError("Cannot reach VMOS. Is the service running?", 0); }
  let j = {}; try { j = await r.json(); } catch { /* empty body */ }
  if (!r.ok) {
    const msg = typeof j.error === "string" ? j.error : typeof j.detail === "string" ? j.detail : Array.isArray(j.detail) ? "Please check the values you entered." : r.statusText;
    if (r.status === 401 && (j.detail === "locked" || j.error === "locked")) bus.dispatchEvent(new Event("locked"));
    if (r.status === 401 && /^The admin window has ended/.test(j.error || "")) bus.dispatchEvent(new Event("windowended"));
    const err = new ApiError(msg === "locked" ? "Your session ended. Please unlock again." : msg, r.status); err.code = j.code;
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
