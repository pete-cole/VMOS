// Run by tests/test_paste.py: the part of clip.js that needs no browser. Prints one JSON object.
import { plan, typeSteps, releaseModifiers } from "../../vmos/static/js/typing.js";

const out = {};
const sym = (t) => plan(t).steps.map((s) => (s.shift ? "^" : "") + (s.code ? s.code : String.fromCodePoint(s.sym > 0xffff && s.sym < 0x1000000 ? 63 : s.sym >= 0x1000000 ? s.sym - 0x1000000 : s.sym)));
out.plain = sym("ls -la\n");
out.shift = sym("Ab!_~");
out.tab = sym("a\tb");
out.crlf = plan("a\r\nb\rc").steps.length;
out.quotes = sym("“smart” ‘x’ – — … end");
out.invisible = sym("a​b﻿c­");
out.controls = plan("a\x01\x07\x1b\x7fb").steps.length;
out.accent = plan("café");
out.emoji = plan("\u{1F600}").steps;
out.empty = plan("").steps.length;
out.nothing = plan(null).steps.length;

class Fake {
  constructor(caps) { this.ev = []; this._remoteCapsLock = caps ?? null; }
  sendKey(sym, code, down) { if (down === undefined) { this.sendKey(sym, code, true); this.sendKey(sym, code, false); } else this.ev.push([sym, code, down]); }
}
const f = new Fake();
const n = await typeSteps(f, plan("aB").steps, { speed: "normal" });
out.typed = n;
out.events = f.ev.filter((e) => ![0xffe3, 0xffe4, 0xffe9, 0xffea, 0xffe7, 0xffe8, 0xffeb, 0xffec].includes(e[0]) && !(e[0] === 0xffe2) && !(e[0] === 0xffe1 && e[2] === false && e[1] === "ShiftLeft" && f.ev.indexOf(e) < 8));
out.firstEvents = f.ev.slice(0, 10).map((e) => [e[0], e[2]]);                     // modifiers are let go before the first letter
const c = new Fake(true);
await typeSteps(c, plan("a").steps);
out.caps = c.ev.filter((e) => e[0] === 0xffe5).length;                          // Caps Lock was on: toggled off before and back on after
const s = new Fake(); const ctl = { stopped: false }; let seen = 0;
await typeSteps(s, plan("x".repeat(50)).steps, { ctl, progress: (i) => { seen = i; if (i >= 4) ctl.stopped = true; } });
out.stopAt = seen;
const slow = new Fake(); const t0 = Date.now();
await typeSteps(slow, plan("abc").steps, { speed: "slow" });
out.slowMs = Date.now() - t0;
console.log(JSON.stringify(out));
