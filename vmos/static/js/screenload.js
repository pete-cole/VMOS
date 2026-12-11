// Loading the screen viewer (noVNC) and noticing when it gets stuck. Some phone browser engines can stall without raising any error, which leaves "Connecting to the screen…" on
// the screen for ever. So the viewer has a time limit to load, and the connection has a time limit to answer, and the message says how far it got.
export function loadViewer(ms = 20000) {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error(`The screen viewer did not finish loading on this device (waited ${Math.round(ms / 1000)} seconds).`)), ms);
    import("/static/vendor/novnc/core/rfb.js").then((m) => { clearTimeout(t); resolve(m); }, (e) => { clearTimeout(t); reject(e); });
  });
}

/** Changes the line under the spinner while the screen is still being connected; it does nothing once an answer (or an error) has replaced the spinner. */
export function stageWriter(cover) {
  const line = cover.querySelector("p");
  return (text) => { if (line && line.isConnected && !cover.querySelector("h3")) line.textContent = text; };
}

/** Calls onStall if the screen has not come up after ms. Returns a function that cancels the wait. */
export function watchStall(ms, isUp, onStall) {
  const t = setTimeout(() => { if (!isUp()) onStall(); }, ms);
  return () => clearTimeout(t);
}

/** What this browser is, in a few words, to put next to an error so it can be reported. */
export function facts() {
  return [location.protocol.replace(":", ""), window.isSecureContext ? "secure context" : "not a secure context", "VideoDecoder" in window ? "WebCodecs present" : "no WebCodecs"].join(", ");
}
