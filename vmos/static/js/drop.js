// Sending files from your own computer into the machine that is awake: drop them on its screen, or copy files (in Explorer or Finder) and press Ctrl+V over the screen.
// With VMOS's helper in the machine the files are simply saved on its Desktop. Without it nothing has to be installed: VMOS puts the files on a disc image
// kept in memory and plugs it into the running machine as a USB CD drive, where they can be copied from.
import { h, toast } from "./dom.js";
import { api } from "./api.js";

const hex = () => Array.from(crypto.getRandomValues(new Uint8Array(12)), (b) => b.toString(16).padStart(2, "0")).join("");

function putFile(url, file, onProgress) {
  return new Promise((resolve, reject) => {
    const x = new XMLHttpRequest();
    x.open("PUT", url);
    x.setRequestHeader("X-VMOS", "1");
    x.upload.onprogress = (e) => e.lengthComputable && onProgress(e.loaded);
    x.onload = () => { let j = {}; try { j = JSON.parse(x.responseText); } catch { /* empty */ } x.status < 300 ? resolve(j) : reject(new Error(j.error || (typeof j.detail === "string" ? j.detail : "") || "The file could not be sent.")); };
    x.onerror = () => reject(new Error("The transfer was interrupted."));
    x.send(file);
  });
}

const mb = (n) => (n >= 1 << 20 ? `${(n / (1 << 20)).toFixed(n >= 100 << 20 ? 0 : 1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`);

/** host: the element that holds the screen. getRfb(): the connected screen, or null. base: "/api" for the console, "/api/portal" for a person's own page. Returns { send, destroy }. */
export function attachDrop({ host, getRfb, base = "/api" }) {
  let busy = false, over = 0;
  const zone = h("span", { class: "dropzone", hidden: true }, "Drop files here to send them into the machine");
  const label = h("span", {});
  const pill = h("aside", { class: "typing", hidden: true }, h("span", { class: "spin" }), label);
  host.append(zone, pill);

  /** Takes what a drop or a paste holds, right away (it is only readable during the event), leaving folders out. */
  function collect(dt) {
    const files = []; let folders = 0;
    const items = dt.items ? [...dt.items].filter((i) => i.kind === "file") : [];
    if (items.length) {
      for (const it of items) {
        const en = it.webkitGetAsEntry && it.webkitGetAsEntry();
        if (en && en.isDirectory) { folders++; continue; }
        const f = it.getAsFile();
        if (f) files.push(f);
      }
    } else files.push(...dt.files);
    return { files, folders };
  }

  async function send(list, folders = 0) {
    const files = [...list];
    if (folders) toast(`${folders === 1 ? "A folder was" : folders + " folders were"} left out: send a folder as a zip file.`, "info");
    if (!files.length) return;
    if (!getRfb()) { toast("The screen is not connected yet.", "error"); return; }
    if (busy) { toast("Still sending the last files.", "info"); return; }
    busy = true;
    const batch = hex(), total = files.reduce((n, f) => n + f.size, 0), names = files.map((f) => f.name || "file");
    const show = (t) => { pill.hidden = false; label.textContent = t; };
    try {
      let before = 0;
      for (const [i, f] of files.entries()) {
        show(`Sending ${files.length === 1 ? names[0] : `${files.length} files`}… 0%`);
        await putFile(`${base}/drop/${batch}?name=${encodeURIComponent(names[i])}`, f, (loaded) => show(`Sending ${files.length === 1 ? names[0] : `${files.length} files`}… ${total ? Math.min(99, Math.floor((before + loaded) * 100 / total)) : 0}%`));
        before += f.size;
      }
      show("Putting the files into the machine…");
      const r = await api(`${base}/drop/${batch}/finish`, { names });
      const n = r.files.length, what = n === 1 ? r.files[0].name : n + " files";
      if (r.via === "helper") toast(`Sent ${what} (${mb(total)}) into the machine. ${n === 1 ? "It is" : "They are"} in ${r.where}.`, "ok", 9000);
      else toast(`Sent ${what} (${mb(total)}). ${n === 1 ? "It is" : "They are"} on a new CD drive called ${r.drive} inside the machine: open it and copy ${n === 1 ? "it" : "them"} out.`
        + (r.helper === "none" ? " With VMOS's helper installed in the machine, files go straight to its Desktop instead (Help explains the helper)."
          : r.helper === "old" ? " Update VMOS's helper in the machine and files will go straight to its Desktop instead (Help explains how)."
          : r.helper === "failed" ? ` The machine's helper could not save ${n === 1 ? "it" : "them"} (${r.note}), so the CD drive was used.` : ""), "ok", 14000);
    } catch (e) {
      try { await api(`${base}/drop/${batch}`, undefined, "DELETE"); } catch { /* nothing was kept */ }
      toast(e.message, "error", 9000);
    } finally { busy = false; pill.hidden = true; }
  }

  const has = (e) => !!(e.dataTransfer && [...(e.dataTransfer.types || [])].includes("Files"));
  const onEnter = (e) => { if (!has(e)) return; e.preventDefault(); over++; zone.hidden = false; };
  const onOver = (e) => { if (!has(e)) return; e.preventDefault(); e.dataTransfer.dropEffect = "copy"; };
  const onLeave = (e) => { if (!has(e)) return; over = Math.max(0, over - 1); if (!over) zone.hidden = true; };
  const onDrop = (e) => { if (!has(e)) return; e.preventDefault(); over = 0; zone.hidden = true; const c = collect(e.dataTransfer); send(c.files, c.folders); };   // always stopped: dropping a file on a page would otherwise open it
  host.addEventListener("dragenter", onEnter);
  host.addEventListener("dragover", onOver);
  host.addEventListener("dragleave", onLeave);
  host.addEventListener("drop", onDrop);

  return {
    send,
    destroy() { for (const [n, f] of [["dragenter", onEnter], ["dragover", onOver], ["dragleave", onLeave], ["drop", onDrop]]) host.removeEventListener(n, f); zone.remove(); pill.remove(); },
  };
}
