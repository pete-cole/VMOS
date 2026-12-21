/** Drops the screen's picture quality for a moment during a burst of change (opening, closing, minimizing,
 * maximizing or dragging a window repaints most of the screen at once), then puts it back once the burst
 * is over. This only ever changes what we ask the server to send -- the same quality and compression level
 * a person could set themselves -- so it needs no change to the relay or to the VNC connection itself, and
 * takes effect at once: noVNC re-sends its "send me pictures like this" request the moment either level is
 * set, with no reconnect.
 *
 * Why: the relay (vmos/api.py, RELAY_CHUNK) no longer slices a burst into dozens of artificially small
 * pieces, but a burst still has to carry close to a full screen's worth of picture data either way. Asking
 * for a rougher, more compressed picture only while that data is still arriving gets the burst off the wire
 * sooner; asking for the normal, sharper picture the rest of the time is what people see almost all the time,
 * since a burst like this is brief.
 */
export function attachBurstQuality(rfb, opts = {}) {
    const ws = rfb && rfb._sock && rfb._sock._websocket;
    if (!ws || typeof ws.addEventListener !== "function") return () => {};
    const {
        normal = [5, 6],         // [qualityLevel, compressionLevel] the rest of the time (today's tuned default)
        burst = [1, 9],          // ...while a burst is under way: least sharp, most compressed
        windowMs = 250,          // how far back we add up bytes to decide whether this is a burst
        thresholdBytes = 180000, // bytes in that window that counts as a burst (well under one single 256KB piece, well over an idle screen's updates)
        holdMs = 500,            // how long the recent rate has to stay under the threshold before we go back to normal
        checkMs = 150,           // how often we check that on our own, so a connection that goes quiet still recovers (not only on the next message)
        now = () => performance.now(),
        setInterval: setIntervalFn = (...a) => globalThis.setInterval(...a),
        clearInterval: clearIntervalFn = (...a) => globalThis.clearInterval(...a),
    } = opts;

    let samples = [];            // {t, sz} for messages still inside windowMs
    let inBurst = false, quietSince = -Infinity, dead = false;

    const setLevels = ([q, c]) => { rfb.qualityLevel = q; rfb.compressionLevel = c; };

    const recoverIfQuiet = (t) => { if (inBurst && t - quietSince >= holdMs) { inBurst = false; setLevels(normal); } };

    const onMessage = (ev) => {
        if (dead) return;
        const data = ev.data;
        const sz = data instanceof ArrayBuffer ? data.byteLength : (data && typeof data.size === "number" ? data.size : 0);
        const t = now();
        samples.push({ t, sz });
        while (samples.length && t - samples[0].t > windowMs) samples.shift();
        const sum = samples.reduce((s, m) => s + m.sz, 0);
        if (sum >= thresholdBytes) {
            quietSince = t;
            if (!inBurst) { inBurst = true; setLevels(burst); }
        } else {
            recoverIfQuiet(t);
        }
    };

    ws.addEventListener("message", onMessage);
    // A burst can stop as abruptly as it started (a window finishes moving and the screen goes still), and then no
    // more messages arrive to notice that on: this checks on its own, so quality never stays low just because
    // traffic stopped rather than slowed down.
    const timer = setIntervalFn(() => { if (!dead) recoverIfQuiet(now()); }, checkMs);
    return () => { dead = true; clearIntervalFn(timer); ws.removeEventListener("message", onMessage); if (inBurst) { inBurst = false; setLevels(normal); } };
}
