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

run("drops quality once a burst crosses the threshold, inside one window", () => {
    const ws = new FakeSocket();
    const rfb = { _sock: { _websocket: ws }, qualityLevel: 5, compressionLevel: 6 };
    const clock = makeClock();
    attachBurstQuality(rfb, { now: clock.now, windowMs: 250, thresholdBytes: 180000, setInterval: () => 0, clearInterval: () => {} });
    ws.send(100000); clock.advance(10);
    ws.send(100000); clock.advance(10);                                      // 200KB inside 20ms, well under the 250ms window
    assert.equal(rfb.qualityLevel, 1);
    assert.equal(rfb.compressionLevel, 9);
});

run("goes back to normal after the hold period once traffic is light again (checked on a later message)", () => {
    const ws = new FakeSocket();
    const rfb = { _sock: { _websocket: ws }, qualityLevel: 5, compressionLevel: 6 };
    const clock = makeClock();
    attachBurstQuality(rfb, { now: clock.now, windowMs: 250, thresholdBytes: 180000, holdMs: 500, setInterval: () => 0, clearInterval: () => {} });
    ws.send(200000);
    assert.equal(rfb.qualityLevel, 1);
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
    assert.equal(rfb.qualityLevel, 1);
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
    assert.equal(rfb.qualityLevel, 1);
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
