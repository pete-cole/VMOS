import { api, bus } from "./api.js";
export const S = { info: null, previewPerson: { exists: false, on: false }, vms: [], shared: [], active: null, awake: [], several: false, clock: 0, madeMinutes: 20, last: null, pending: [], journey: {}, overview: null, images: [], hasLoaded: false, vuln: null, smart: null };
const emit = () => bus.dispatchEvent(new Event("state"));
let timer = null, busy = false;

export async function refreshCore() {
  const r = await api("/api/vms");
  S.vms = r.vms; S.shared = r.vms.filter((v) => !v.private); S.active = r.active; S.awake = r.awake || (r.active ? [r.active] : []); S.several = !!r.several; S.last = r.last; if (r.now) S.clock = r.now - Date.now() / 1000; if (r.preview_minutes) S.madeMinutes = r.preview_minutes; S.previewPerson = r.preview_person || { exists: false, on: false };
  S.pending = (await api("/api/pending").catch(() => ({ items: [] }))).items;
  S.hasLoaded = true; emit();
}
export async function refreshExtra() {
  [S.journey, S.overview] = await Promise.all([api("/api/journey"), api("/api/overview")]);
  emit();
}
export async function refreshImages() { S.images = (await api("/api/images")).images; emit(); return S.images; }
export const active = () => S.vms.find((v) => v.id === S.active) || null;
/** Every machine that is awake now (several can be, while the server has room); `active()` is the one in front. */
export const awakeVms = () => S.vms.filter((v) => S.awake.includes(v.id));

/** The small summary behind the badge on the Security and Vulnerabilities menu item. Quiet when it cannot be read (not an administrator, or locked). */
export async function refreshVuln() {
  try { S.vuln = await api("/api/vuln/summary"); emit(); } catch { /* the badge simply stays as it was */ }
}
/** The open SmartSecurity alerts (the pop-up). Quiet when it cannot be read. */
export async function refreshSmart() {
  try { S.smart = await api("/api/smart/alert"); emit(); } catch { /* not an administrator, or locked */ }
}
let vtimer = null, stimer = null;
export function startPolling(ms = 3000) {
  stopPolling();
  refreshSmart(); stimer = setInterval(() => { if (!document.hidden) refreshSmart(); }, 10000);
  refreshVuln(); vtimer = setInterval(() => { if (!document.hidden) refreshVuln(); }, 30000);
  timer = setInterval(async () => {
    if (document.hidden || busy) return;
    busy = true;
    try { await refreshCore(); } catch { /* transient */ } finally { busy = false; }
  }, ms);
}
export function stopPolling() { clearInterval(timer); timer = null; clearInterval(vtimer); vtimer = null; clearInterval(stimer); stimer = null; }
