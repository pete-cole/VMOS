// The Hot Staging Zone only: the page title says PREVIEW too, so a tab can never be mistaken for the live site.
(() => {
  const P = "PREVIEW · ";
  const fix = () => { if (!document.title.startsWith(P)) document.title = P + document.title; };
  fix();
  const t = document.querySelector("title");
  if (t) new MutationObserver(fix).observe(t, { childList: true, characterData: true, subtree: true });
})();
