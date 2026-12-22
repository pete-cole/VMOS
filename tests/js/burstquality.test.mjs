// A plain Node check of the burst-quality logic in vmos/static/js/burstquality.js. No browser needed: the
// module touches nothing but a WebSocket-like object with addEventListener/removeEventListener, so it is
// exercised here with a fake one and a clock the test controls, run directly with `node`.
import assert from "node:assert/strict";
import { attachBurstQuality } from "../../vmos/static/js/burstquality.js";

class FakeSocket {
    constructor() { this.listeners = []; }
    addEventListener(type, fn) { if (type === "message") this.listeners.push(fn); }
    removeEventListener(type, fn) { if (type === "message") this.listeners = this.listeners.filter((f) => f !== fn); }
    send(sz) { for (const fn of this.listeners) fn({ data: new ArrayBuffer(sz) }); }
}

function makeClock(start = 0) {
    let t = start;
    return { now: () => t, advance: (ms) => { t += ms; }, get: () => t };
}

function run(name, fn) {
    try { fn(); console.log(`ok - ${name}`); }
    catch (e) { console.error(`FAIL - ${name}`); console.error(e); process.exitCode = 1; }
}

run("stays at the normal level under light, steady traffic", () => {
    const ws = new FakeSocket();
    const rfb = { _sock: { _websocket: ws }, qualityLevel: 5, compressionLevel: 6 };
    const clock = makeClock();
    attachBurstQuality(rfb, { now: clock.now, setInterval: () => 0, clearInterval: () => {} });
    for (let i = 0; i < 20; i++) { ws.send(2000); clock.advance(100); }       // 2KB every 100ms: ordinary idle-ish traffic
    assert.equal(rfb.qualityLevel, 5);
    assert.equal(rfb.compressionLevel, 6);
});

run("drops quality once a burst crosses the threshold, inside one window (a moderate step down, not the most extreme one)", () => {
    const ws = new FakeSocket();
    const rfb = { _sock: { _websocket: ws }, qualityLevel: 5, compressionLevel: 6 };
    const clock = makeClock();
    attachBurstQuality(rfb, { now: clock.now, windowMs: 250, thresholdBytes: 180000, setInterval: () => 0, clearInterval: () => {} });
    ws.send(100000); clock.advance(10);
    ws.send(100000); clock.advance(10);                                      // 200KB inside 20ms, well under the 250ms window
    assert.equal(rfb.qualityLevel, 3);
    assert.equal(rfb.compressionLevel, 7);
});

run("goes back to normal after the hold period once traffic is light again (checked on a later message)", () => {
    const ws = new FakeSocket();
    const rfb = { _sock: { _websocket: ws }, qualityLevel: 5, compressionLevel: 6 };
    const clock = makeClock();
    attachBurstQuality(rfb, { now: clock.now, windowMs: 250, thresholdBytes: 180000, holdMs: 500, setInterval: () => 0, clearInterval: () => {} });
    ws.send(200000);
    assert.equal(rfb.qualityLevel, 3);
    clock.advance(600);                                                      // past holdMs, and past windowMs too, so the burst message has aged out
    ws.send(100);                                                            // a small message is what notices the quiet, in this test (no timer)
    assert.equal(rfb.qualityLevel, 5);
    assert.equal(rfb.compressionLevel, 6);
});

run("recovers on its own even if nothing else arrives (the periodic safety check)", () => {
    const ws = new FakeSocket();
    const rfb = { _sock: { _websocket: ws }, qualityLevel: 5, compressionLevel: 6 };
    const clock = makeClock();
    let tick = null;
    attachBurstQuality(rfb, {
        now: clock.now, windowMs: 250, thresholdBytes: 180000, holdMs: 500,
        setInterval: (fn) => { tick = fn; return 1; }, clearInterval: () => {},
    });
    ws.send(200000);
    assert.equal(rfb.qualityLevel, 3);
    clock.advance(600);
    tick();                                                                  // the periodic check firing, with nothing else having arrived
    assert.equal(rfb.qualityLevel, 5);
    assert.equal(rfb.compressionLevel, 6);
});

run("detaching stops listening and, if mid-burst, restores normal at once", () => {
    const ws = new FakeSocket();
    const rfb = { _sock: { _websocket: ws }, qualityLevel: 5, compressionLevel: 6 };
    const clock = makeClock();
    const detach = attachBurstQuality(rfb, { now: clock.now, windowMs: 250, thresholdBytes: 180000, setInterval: () => 7, clearInterval: () => {} });
    ws.send(200000);
    assert.equal(rfb.qualityLevel, 3);
    detach();
    assert.equal(rfb.qualityLevel, 5);
    assert.equal(rfb.compressionLevel, 6);
    assert.equal(ws.listeners.length, 0);
    ws.send(200000);                                                        // after detaching, further traffic changes nothing
    assert.equal(rfb.qualityLevel, 5);
});

run("does nothing, without throwing, when there is no underlying websocket to watch", () => {
    const detach = attachBurstQuality({ _sock: {} });
    assert.equal(typeof detach, "function");
    detach();
});

run("one settling burst (in, then out) never trips the circuit breaker", () => {
    const ws = new FakeSocket();
    const rfb = { _sock: { _websocket: ws }, qualityLevel: 5, compressionLevel: 6 };
    const clock = makeClock();
    const warnings = [];
    attachBurstQuality(rfb, {
        now: clock.now, windowMs: 250, thresholdBytes: 180000, holdMs: 500, maxTransitions: 6, transitionWindowMs: 4000,
        setInterval: () => 0, clearInterval: () => {}, warn: (m) => warnings.push(m),
    });
    ws.send(200000);                                                        // in
    assert.equal(rfb.qualityLevel, 3);
    clock.advance(600);
    ws.send(100);                                                           // out
    assert.equal(rfb.qualityLevel, 5);
    assert.equal(warnings.length, 0);
});

run("rapid flapping between levels trips the circuit breaker: forces normal and stops touching the dial for good", () => {
    const ws = new FakeSocket();
    const rfb = { _sock: { _websocket: ws }, qualityLevel: 5, compressionLevel: 6 };
    const clock = makeClock();
    const warnings = [];
    attachBurstQuality(rfb, {
        now: clock.now, windowMs: 250, thresholdBytes: 180000, holdMs: 10, maxTransitions: 6, transitionWindowMs: 4000,
        setInterval: () => 0, clearInterval: () => {}, warn: (m) => warnings.push(m),
    });
    // Four quick in/out cycles: 8 transitions, past maxTransitions (6) -- simulates a connection that keeps
    // flapping between levels instead of settling, whatever the underlying cause. Each cycle advances the
    // clock past windowMs so the big sample genuinely ages out and a real exit (not just a no-op) happens.
    for (let i = 0; i < 4; i++) {
        ws.send(200000);                                                   // in
        clock.advance(260);                                                // past windowMs: the big sample ages out of the window
        ws.send(100);                                                      // sum now under threshold, and past holdMs since the last over-threshold message: out
    }
    assert.equal(rfb.qualityLevel, 5);                                      // tripped: left at normal
    assert.equal(rfb.compressionLevel, 6);
    assert.equal(warnings.length, 1);
    // Further heavy traffic changes nothing: the breaker stays tripped for the rest of this connection.
    clock.advance(5000);                                                    // past transitionWindowMs, so an un-tripped instance would happily switch again
    ws.send(300000);
    assert.equal(rfb.qualityLevel, 5);
    assert.equal(rfb.compressionLevel, 6);
});
