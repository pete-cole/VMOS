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
 *
 * Tried once before and rolled back: an earlier version of this (burst = [1, 9], no circuit breaker) made the
 * live screen "1,000x worse" with the screen and window resizing appearing broken, almost certainly from
 * switching levels too often or too hard -- the exact server-side mechanism was never confirmed. Two changes
 * guard against that this time, independent of which it was: the burst setting is a moderate step down
 * (3, 7) rather than the most extreme one, so a single switch cannot ask for the roughest picture QEMU can
 * produce; and a circuit breaker watches how often we actually switch -- if that happens more than
 * `maxTransitions` times inside `transitionWindowMs`, something is wrong (a real burst settles down in one or
 * two switches, not many), so this stops touching the dial at all for the rest of the connection, leaves the
 * normal setting in place, and says so once on the console for whoever looks. A fresh connection (reload, or
 * reconnect) gets a fresh, unlatched instance.
 */
export function attachBurstQuality(rfb, opts = {}) {
    const ws = rfb && rfb._sock && rfb._sock._websocket;
    if (!ws || typeof ws.addEventListener !== "function") return () => {};
    const {
        normal = [5, 6],              // [qualityLevel, compressionLevel] the rest of the time (today's tuned default)
        burst = [3, 7],                // ...while a burst is under way: a moderate step down, not the most extreme one
        windowMs = 250,                 // how far back we add up bytes to decide whether this is a burst
        thresholdBytes = 180000,        // bytes in that window that counts as a burst (well under one single 256KB piece, well over an idle screen's updates)
        holdMs = 500,                   // how long the recent rate has to stay under the threshold before we go back to normal
        checkMs = 150,                  // how often we check that on our own, so a connection that goes quiet still recovers (not only on the next message)
        maxTransitions = 6,             // more switches than this inside transitionWindowMs looks like flapping, not a settling burst
        transitionWindowMs = 4000,      // the window the circuit breaker counts switches over
        now = () => performance.now(),
        setInterval: setIntervalFn = (...a) => globalThis.setInterval(...a),
        clearInterval: clearIntervalFn = (...a) => globalThis.clearInterval(...a),
        warn = (msg) => { try { console.warn(msg); } catch { /* no console here */ } },
    } = opts;

    let samples = [];              // {t, sz} for messages still inside windowMs
    let transitions = [];          // timestamps of recent level switches, for the circuit breaker
    let inBurst = false, quietSince = -Infinity, dead = false, tripped = false;

    const setLevels = ([q, c]) => { rfb.qualityLevel = q; rfb.compressionLevel = c; };

    const noteTransition = (t) => {
        transitions.push(t);
        while (transitions.length && t - transitions[0] > transitionWindowMs) transitions.shift();
        if (transitions.length > maxTransitions) {
            tripped = true;
            inBurst = false;
            setLevels(normal);
            warn(`burstquality: switched quality ${transitions.length} times in under ${transitionWindowMs}ms -- stopping and staying at the normal setting for this connection`);
        }
    };

    const enterBurst = (t) => { inBurst = true; setLevels(burst); noteTransition(t); };
    const exitBurst = (t) => { inBurst = false; setLevels(normal); noteTransition(t); };

    const recoverIfQuiet = (t) => { if (inBurst && t - quietSince >= holdMs) exitBurst(t); };

    const onMessage = (ev) => {
        if (dead || tripped) return;
        const data = ev.data;
        const sz = data instanceof ArrayBuffer ? data.byteLength : (data && typeof data.size === "number" ? data.size : 0);
        const t = now();
        samples.push({ t, sz });
        while (samples.length && t - samples[0].t > windowMs) samples.shift();
        const sum = samples.reduce((s, m) => s + m.sz, 0);
        if (sum >= thresholdBytes) {
            quietSince = t;
            if (!inBurst) enterBurst(t);
        } else {
            recoverIfQuiet(t);
        }
    };

    ws.addEventListener("message", onMessage);
    // A burst can stop as abruptly as it started (a window finishes moving and the screen goes still), and then no
    // more messages arrive to notice that on: this checks on its own, so quality never stays low just because
    // traffic stopped rather than slowed down.
    const timer = setIntervalFn(() => { if (!dead && !tripped) recoverIfQuiet(now()); }, checkMs);
    return () => { dead = true; clearIntervalFn(timer); ws.removeEventListener("message", onMessage); if (inBurst) { inBurst = false; setLevels(normal); } };
}
