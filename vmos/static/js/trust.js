// The Copy buttons on /trust: copy the text of the element named in data-copy.
for (const b of document.querySelectorAll("[data-copy]")) {
  b.addEventListener("click", async () => {
    const el = document.getElementById(b.dataset.copy);
    if (!el) return;
    try { await navigator.clipboard.writeText(el.textContent); b.textContent = "Copied"; }
    catch { const r = document.createRange(); r.selectNodeContents(el); const s = getSelection(); s.removeAllRanges(); s.addRange(r); b.textContent = "Selected: press Ctrl+C"; }
    setTimeout(() => { b.textContent = "Copy"; }, 2500);
  });
}
