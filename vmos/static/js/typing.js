// Turning text into key presses, and sending them to a screen at a pace the machine can keep up with. No page or browser needed, so it can be tried on its own.
export const MAX_CHARS = 100000;
export const ASK_ABOVE = 3000;
export const SPEEDS = { slow: { burst: 1, gap: 45, label: "Slow (the default -- safest for every machine)" }, normal: { burst: 2, gap: 12, label: "Fast (for a machine known to keep up)" } };
const SHIFTED = "~!@#$%^&*()_+{}|:\"<>?";
const X = { Return: 0xff0d, Tab: 0xff09, Shift: 0xffe1, Caps: 0xffe5 };
const RELEASE = [[0xffe3, "ControlLeft"], [0xffe4, "ControlRight"], [0xffe9, "AltLeft"], [0xffea, "AltRight"], [0xffe1, "ShiftLeft"], [0xffe2, "ShiftRight"],
  [0xffe7, "MetaLeft"], [0xffe8, "MetaRight"], [0xffeb, "OSLeft"], [0xffec, "OSRight"]];
// Typographic characters a keyboard does not have, written as code points so the source stays plain ASCII.
const STRAIGHTEN = new Map([
  [[0x2018, 0x2019, 0x201a, 0x201b, 0xb4, 0x2032], "'"],        // single quotes and primes
  [[0x201c, 0x201d, 0x201e, 0x201f, 0x2033], '"'],              // double quotes
  [[0x2010, 0x2011, 0x2013, 0x2014, 0x2212], "-"],              // hyphens, dashes, minus
  [[0x2026], "..."], [[0x2022], "*"],
  [[0xa0, 0x2002, 0x2003, 0x2009, 0x202f], " "],                // spaces of other widths
].flatMap(([cps, to]) => cps.map((c) => [c, to])));
// zero-width marks, direction marks, soft hyphen, byte-order mark: pasted along with text from web pages and never meant to be typed
const invisible = (cp) => (cp >= 0x200b && cp <= 0x200f) || (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069) || cp === 0x2060 || cp === 0xfeff || cp === 0xad;

/** Turn text into the key presses that type it. odd = how many characters are not on a US keyboard. */
export function plan(text) {
  const steps = [];
  let odd = 0;
  const key = (ch) => {
    const cp = ch.codePointAt(0);
    if (ch === "\n") steps.push({ sym: X.Return, code: "Enter" });
    else if (ch === "\t") steps.push({ sym: X.Tab, code: "Tab" });
    else if (cp >= 0x20 && cp <= 0x7e) steps.push({ sym: cp, shift: (cp >= 65 && cp <= 90) || SHIFTED.includes(ch) });
    else if (cp >= 0xa0 && cp <= 0xff) { steps.push({ sym: cp }); odd++; }
    else if (cp > 0xff && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff)) { steps.push({ sym: 0x1000000 + cp }); odd++; }
  };
  for (const ch of String(text ?? "").replace(/\r\n?/g, "\n")) {
    const cp = ch.codePointAt(0);
    if (invisible(cp)) continue;
    const plain = STRAIGHTEN.get(cp);
    if (plain) for (const c of plain) key(c); else key(ch);
  }
  return { steps, odd };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function tap(rfb, s) {
  if (s.shift) rfb.sendKey(X.Shift, "ShiftLeft", true);
  rfb.sendKey(s.sym, s.code || null, true);
  rfb.sendKey(s.sym, s.code || null, false);
  if (s.shift) rfb.sendKey(X.Shift, "ShiftLeft", false);
}

/** Let go of every modifier the machine may think is held (Ctrl is, when this was started by Ctrl+V). */
export function releaseModifiers(rfb) { for (const [sym, code] of RELEASE) rfb.sendKey(sym, code, false); }

/** Types the steps. Small bursts with a short gap: a machine that is busy (or slow, or being emulated) drops keys sent faster than it can read them.
 *  ctl.stopped = true ends it early. Resolves to how many were typed. */
export async function typeSteps(rfb, steps, { speed = "slow", ctl = {}, progress = () => {} } = {}) {
  const sp = SPEEDS[speed] || SPEEDS.slow;
  releaseModifiers(rfb);
  const flip = rfb._remoteCapsLock === true;                      // the machine has Caps Lock on: letters would come out the wrong way round
  if (flip) rfb.sendKey(X.Caps, "CapsLock");
  let i = 0;
  try {
    while (i < steps.length && !ctl.stopped) {
      for (let n = 0; n < sp.burst && i < steps.length; n++, i++) tap(rfb, steps[i]);
      progress(i, steps.length);
      if (i < steps.length) await sleep(sp.gap);
    }
  } finally {
    if (flip) rfb.sendKey(X.Caps, "CapsLock");
  }
  return i;
}

