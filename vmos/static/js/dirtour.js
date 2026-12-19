// The animated tour of the Directory (Active Directory) feature: set it up, connect Windows, Linux and Mac computers, and run it day to day.
// One self-contained file (no imports, its own styles) so that the same tour is shown inside the Directory page and at the top of its page in the How-To Guide.
// Every scene is a small drawing made of plain elements whose appearance is timed by CSS only; the buttons just choose the scene. With "reduce motion" switched on in the
// operating system nothing moves and nothing plays by itself: each scene shows its end picture. Mount it on any element:  mountTour(element)  or give the element data-vmos-tour.
const E = (tag, cls = "", ...kids) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  for (const k of kids) {
    if (k == null || k === false) continue;
    if (typeof k === "object" && !(k instanceof Node)) { for (const [a, v] of Object.entries(k)) n.setAttribute(a, v); } else n.append(k);
  }
  return n;
};
const at = (d, extra = "") => ({ style: `--d:${d}s;${extra}` });           // when a piece appears, in seconds
const typed = (text, d, cls = "") => E("span", `vt-type ${cls}`.trim(), { style: `--n:${text.length};--d:${d}s` }, text);
const line = (prompt, text, d, cls = "") => E("div", `vt-line ${cls}`.trim(), E("span", "vt-prompt", prompt), typed(text, d));
const out = (text, d, cls = "") => E("div", `vt-line vt-out ${cls}`.trim(), at(d), text);
const win = (title, ...kids) => E("div", "vt-win", E("div", "vt-bar", E("i"), E("i"), E("i"), E("span", "", title)), E("div", "vt-body", ...kids));
const term = (title, ...kids) => E("div", "vt-win vt-term", E("div", "vt-bar", E("i"), E("i"), E("i"), E("span", "", title)), E("div", "vt-body", ...kids));
const tick = (d) => E("span", "vt-tick", at(d), "✓");
const row = (label, d, state = "ok", note = "") => E("div", `vt-row vt-in ${state}`, at(d), E("span", "vt-mark", state === "ok" ? "✓" : state === "warn" ? "!" : "•"), E("b", "", label), note ? E("small", "", note) : null);
const toggle = (label, d) => E("div", "vt-switch vt-in", at(d), E("span", "vt-track", E("span", "vt-knob", at(d + 0.5))), E("span", "", label));
const zone = (name, d, sub = "") => E("div", "vt-box vt-in", at(d), E("b", "", name), sub ? E("small", "", sub) : null);

// ---- the scenes ---------------------------------------------------------------------------------------------------------------------------------------
const PARTS = ["Set it up", "Connect computers", "Run it"];
const SCENES = [
  { part: 0, title: "1 · Check: is this server ready?", dur: 8,
    text: "Before anything is built, Yado One checks memory, disk, the private network and the always-on directory service, and tells you in words if something needs fixing. No hardware acceleration only means slower, not broken.",
    stage: () => win("Directory · Step 1", row("The private machine network is on", 0.3), row("The always-on directory service is running", 1.2), row("Enough free memory (7 GB)", 2.1), row("Enough free disk space (48 GB)", 3.0),
      row("No hardware acceleration (KVM)", 3.9, "warn", "still works, only slower"), E("div", "vt-btn vt-in", at(5), "Next: name your domain →")) },
  { part: 0, title: "2 · Name: choose your domain name", dur: 9,
    text: "Type a name such as lab.local. A name ending in .local is fine for testing and home labs; for something you keep, use a name you own. Yado One checks it as you type. Hold the mouse over any ? for a plain explanation.",
    stage: () => win("Directory · Step 2", E("label", "vt-label", "Domain name ", E("span", "vt-help vt-pulse", at(5.2), "?")), E("div", "vt-input", typed("lab.local", 0.6, "vt-mono")),
      E("div", "vt-good vt-in", at(2.6), "✓ Looks good. The directory server will be dc1.lab.local"), E("div", "vt-bubble vt-in", at(5.4), E("b", "", "Why .local?"), " It works for testing. It is also the name Macs use for Bonjour, so Yado One adds the one setting a Mac needs.")) },
  { part: 0, title: "3 · Network: decide who may sign in", dur: 8,
    text: "The directory server sits alone in its own protected zone, with no Internet. You tick the zones whose computers will join, and only sign-in traffic can reach it.",
    stage: () => win("Directory · Step 3", E("div", "vt-net", E("div", "vt-col", zone("Machines", 0.2, "computers here can sign in"), zone("Lab network", 0.8, "computers here can sign in")),
      E("div", "vt-flow vt-in", at(1.6), E("span", "", "only sign-in traffic")), E("div", "vt-box vt-dc vt-in", at(1.2), E("b", "", "dc1"), E("small", "", "its own protected zone"), E("small", "", "no Internet"))),
      E("div", "vt-good vt-in", at(3.5), "✓ Nothing else can reach the directory server")) },
  { part: 0, title: "4 · Security: the safe settings are already on", dur: 9,
    text: "No Internet for the server, a check for new Samba flaws every few hours, automatic security updates, strong password rules, and it keeps running when Yado One locks. Open Advanced only if you have a reason.",
    stage: () => win("Directory · Step 4", toggle("The directory server has no Internet access", 0.3), toggle("Checks for new Samba flaws every 6 hours", 1.2), toggle("Installs security updates by itself", 2.1),
      toggle("Passwords need 14 or more characters", 3.0), toggle("Keeps running when Yado One is locked", 3.9)) },
  { part: 0, title: "5 · Password: the Administrator password", dur: 9,
    text: "Let Yado One make a strong one and copy it into your password manager. Yado One never stores it and never shows it again, so tick the box only when it is saved.",
    stage: () => win("Directory · Step 5", E("label", "vt-label", "Administrator password"), E("div", "vt-input vt-mono", typed("k7-Vader-lamp-92-Tundra!", 0.5)), E("div", "vt-btn small vt-in", at(2.2), "Copy"),
      E("div", "vt-check vt-in", at(3.2), E("span", "vt-box2", E("span", "vt-tick", at(4.4), "✓")), " I have saved it somewhere safe"), E("div", "vt-btn vt-in", at(5), "Next: review →")) },
  { part: 0, title: "6 · Create: one button", dur: 10,
    text: "Press Create and type your admin password once. The first build takes 10 to 25 minutes. You can close the page or lock Yado One: it carries on by itself.",
    stage: () => win("Directory · Step 6", E("div", "vt-btn big", "Create my Active Directory"), E("div", "vt-prog", E("span", "vt-fill", { style: "--w:100%;--t:6s;--d:1s" })),
      row("Setting up its private network", 1.6), row("Getting the server's system ready", 2.6), row("Creating its encrypted disk", 3.6), row("Starting the directory server", 4.6), row("Creating your domain", 5.6), row("Testing security and sign-in", 6.6)) },
  { part: 0, title: "7 · Ready: your Active Directory service is ready", dur: 9,
    text: "The page now shows exactly what to type on Windows, Linux and Mac computers, with a Copy button on every command.",
    stage: () => win("Directory", E("div", "vt-ready vt-pop", at(0.2), E("span", "vt-dot"), E("b", "", "Your Active Directory service is ready")), E("div", "vt-tabs", E("span", "vt-tab vt-hi", at(1.2), "Windows"), E("span", "vt-tab vt-hi", at(2.6), "Linux"), E("span", "vt-tab vt-hi", at(4), "Mac"), E("span", "vt-tab", "Other")),
      E("div", "vt-term-mini vt-in", at(1), "Add-Computer -DomainName \"lab.local\" …"), E("div", "vt-btn small vt-in", at(1.6), "Copy")) },

  { part: 1, title: "Windows PC or Server", dur: 10,
    text: "In PowerShell as Administrator, check that the computer can find the domain, then run Add-Computer and type the Administrator password. The computer restarts and joins. Sign in as LAB\\alice. Windows Server works the same way.",
    stage: () => term("PowerShell (Administrator)", line("PS> ", "Resolve-DnsName -Type SRV _ldap._tcp.dc._msdcs.lab.local", 0.3), out("dc1.lab.local   389   ok", 3.4), line("PS> ", "Add-Computer -DomainName \"lab.local\" -Restart", 4),
      out("Password:  ••••••••••••", 6.8), out("The computer is restarting and joining lab.local …", 7.8, "good"), E("div", "vt-login vt-in", at(8.6), "Sign in: LAB\\alice")) },
  { part: 1, title: "Linux", dur: 10,
    text: "The page gives you a ready script for Ubuntu, Debian, Fedora and RHEL. Run it with bash: it finds the domain, joins it and checks the result. A .local domain already has its extra setting inside.",
    stage: () => term("Terminal", line("$ ", "bash join-domain.sh", 0.3), out("Looking for the domain …", 2), out("lab.local: type kerberos, server dc1.lab.local", 3), out("Joining (Administrator password): ••••••••••", 4.4), out("Successfully enrolled", 6.2, "good"), out("Done: this computer is part of lab.local.", 7.4, "good")) },
  { part: 1, title: "Mac", dur: 10,
    text: "One Terminal command joins a Mac, or use System Settings → Users & Groups → Network Account Server. For a .local domain the page also gives the one setting a Mac needs. This has not been tried on a real Mac yet.",
    stage: () => term("Terminal", line("% ", "sudo mkdir -p /etc/resolver   # for .local", 0.3), line("% ", "sudo dsconfigad -add lab.local -username Administrator -force", 2.4), out("Password for Administrator:  ••••••••••", 5.8),
      out("Computer account created. Joined lab.local", 7, "good"), line("% ", "dsconfigad -show", 7.6), E("div", "vt-login vt-in", at(9), "Login window → Other… → LAB\\alice")) },

  { part: 2, title: "Run it: the dashboard", dur: 8,
    text: "After set-up the page becomes a dashboard: is it running, any alerts, how many people and computers, and the result of the last self-test.",
    stage: () => win("Directory", E("div", "vt-cards", E("div", "vt-card vt-in", at(0.2), E("small", "", "Status"), E("b", "vt-g", "● Running")), E("div", "vt-card vt-in", at(0.8), E("small", "", "Alerts"), E("b", "", "None")),
      E("div", "vt-card vt-in", at(1.4), E("small", "", "People"), E("b", "", "12")), E("div", "vt-card vt-in", at(2), E("small", "", "Computers joined"), E("b", "", "4"))), row("Self-test: 24 of 24 checks passed", 3, "ok", "an hour ago")) },
  { part: 2, title: "Run it: people and groups", dur: 9,
    text: "Add or disable people, reset passwords, make groups and add members, all on this page. Every change asks for your admin password and goes in the audit log. The usual Windows administration tools work too, from a joined Windows PC.",
    stage: () => win("Directory · Users", E("div", "vt-table", E("div", "vt-tr head", E("span", "", "Name"), E("span", "", "State"), E("span", "", "Groups")), E("div", "vt-tr", E("span", "", "Administrator"), E("span", "", "enabled"), E("span", "", "Domain Admins")),
      E("div", "vt-tr vt-in", at(1.6), E("span", "", "alice"), E("span", "vt-g", "enabled"), E("span", "vt-in", at(4.4), "Domain Users, Sales"))), E("div", "vt-btn small vt-pulse", at(0.4), "Add user"), E("div", "vt-admin vt-in", at(2.6), "🔒 Your admin password, please"), E("div", "vt-good vt-in", at(3.6), "✓ alice was added. Recorded in the audit log")) },
  { part: 2, title: "Run it: computers", dur: 8,
    text: "See which computers have joined and when they last signed in. Remove a computer you have retired so its name can be used again.",
    stage: () => win("Directory · Computers", E("div", "vt-table", E("div", "vt-tr head", E("span", "", "Computer"), E("span", "", "System"), E("span", "", "Last seen")), E("div", "vt-tr vt-in", at(0.3), E("span", "", "PC1"), E("span", "", "Windows 11"), E("span", "", "today")),
      E("div", "vt-tr vt-in", at(0.9), E("span", "", "SRV1"), E("span", "", "Windows Server 2025"), E("span", "", "today")), E("div", "vt-tr vt-in", at(1.5), E("span", "", "LAPTOP7"), E("span", "", "Ubuntu 26.04"), E("span", "", "today")),
      E("div", "vt-tr vt-in vt-old", at(2.1), E("span", "", "OLD-PC"), E("span", "", "Windows 10"), E("span", "", "91 days ago"))), E("div", "vt-btn small danger vt-pulse", at(3.2), "Remove OLD-PC")) },
  { part: 2, title: "Run it: watching for flaws", dur: 10,
    text: "Yado One checks for new Samba security flaws every few hours. If a fix exists it installs it by itself, after making a restore point, and undoes it if the tests fail. If a flaw has no fix yet, you are told in plain words, and Pause access closes the door in one click.",
    stage: () => win("Directory · Security", E("div", "vt-alert vt-in", at(0.4), E("b", "", "A security update for Samba is available"), E("small", "", "Yado One installs it by itself tonight")),
      E("div", "vt-steps", E("span", "vt-in", at(2), "Restore point ✓"), E("span", "vt-in", at(3.2), "Update ✓"), E("span", "vt-in", at(4.4), "Self-test ✓"), E("span", "vt-in vt-g", at(5.6), "Done ✓")),
      E("div", "vt-alert warn vt-in", at(6.4), E("b", "", "A flaw has no fix yet"), E("small", "", "Until it does, you can close the door:")), E("div", "vt-btn small danger vt-pulse", at(7.4), "Pause access")) },
  { part: 2, title: "Run it: restore points", dur: 8,
    text: "A restore point of the directory's data is made every day, before each update, and whenever you press the button. Restoring puts everything back exactly as it was.",
    stage: () => win("Directory · Restore points", E("div", "vt-time", E("span", "vt-in", at(0.3), "Mon"), E("span", "vt-in", at(0.8), "Tue"), E("span", "vt-in", at(1.3), "Wed"), E("span", "vt-in", at(1.8), "Thu"), E("span", "vt-in vt-hi2", at(2.3), "Before update")),
      E("div", "vt-btn small vt-in", at(3), "Make a restore point now"), E("div", "vt-btn small vt-pulse vt-in", at(4), "Restore this one"), E("div", "vt-good vt-in", at(5.4), "✓ Putting the data back, then starting the directory again")) },
  { part: 2, title: "Run it: locks, restarts and switching off", dur: 11,
    text: "Locking Yado One does not stop the directory, and neither does restarting Yado One. If the whole server is shut down, the directory powers off cleanly and starts again by itself when you first unlock Yado One. Only your admin password can switch it off.",
    stage: () => win("Always on", E("div", "vt-life", E("div", "vt-life-row vt-in", at(0.2), E("span", "", "🔒 Yado One locks"), E("span", "vt-g", "Directory keeps running ●")), E("div", "vt-life-row vt-in", at(2), E("span", "", "↻ Yado One is updated and restarts"), E("span", "vt-g", "Directory keeps running ●")),
      E("div", "vt-life-row vt-in", at(4), E("span", "", "⏻ The server is shut down"), E("span", "vt-y", "Powers off cleanly ●")), E("div", "vt-life-row vt-in", at(6), E("span", "", "🔓 You unlock Yado One"), E("span", "vt-g", "Directory starts by itself ●"))),
      E("div", "vt-admin vt-in", at(8), "To switch it off: your admin password, then the domain name")) },
];

// ---- styles (one block, added once) --------------------------------------------------------------------------------------------------------------------
const CSS = `
.vt{--vt-bg:#0e1522;--vt-fg:#e8eefc;--vt-mut:#9fb0d0;--vt-acc:#7aa2ff;--vt-ok:#3ecf8e;--vt-warn:#f3b24b;--vt-bad:#ff6b6b;--vt-line:#26324a;font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:var(--vt-fg);background:#0b1220;border:1px solid var(--vt-line);border-radius:14px;overflow:hidden;margin:14px 0;max-width:880px}
.vt *{box-sizing:border-box}
.vt-top{display:flex;flex-wrap:wrap;gap:8px;align-items:center;padding:10px 12px;border-bottom:1px solid var(--vt-line);background:#0f1829}
.vt-top b{font-size:15px}.vt-top .vt-sp{flex:1}
.vt-parts{display:flex;gap:6px;flex-wrap:wrap}
.vt button{font:inherit;color:var(--vt-fg);background:#18233a;border:1px solid var(--vt-line);border-radius:8px;padding:5px 10px;cursor:pointer}
.vt button:hover{background:#1f2d4a}.vt button:focus-visible{outline:2px solid var(--vt-acc);outline-offset:2px}
.vt button[aria-pressed=true],.vt button.on{background:#27407a;border-color:var(--vt-acc)}
.vt button[disabled]{opacity:.4;cursor:default}
.vt-stage{padding:16px;min-height:300px;background:radial-gradient(1200px 300px at 50% 0,#14213a,#0b1220)}
.vt-cap{padding:12px 16px 4px}.vt-cap h3{margin:0 0 4px;font-size:17px}.vt-cap p{margin:0;color:#cfd9f2}
.vt-nav{display:flex;gap:8px;align-items:center;padding:10px 16px 14px;flex-wrap:wrap}
.vt-dots{display:flex;gap:5px;flex:1;min-width:120px;flex-wrap:wrap}.vt-dots i{width:9px;height:9px;border-radius:50%;background:#2a3858;display:block}.vt-dots i.on{background:var(--vt-acc)}.vt-dots i.done{background:#4a6bb8}
.vt-count{color:var(--vt-mut);font-size:12px}.vt-fine{margin:0;padding:0 16px 12px;color:var(--vt-mut);font-size:12px}
.vt-win{max-width:640px;margin:0 auto;background:#111b2e;border:1px solid var(--vt-line);border-radius:10px;overflow:hidden;box-shadow:0 8px 24px rgba(0,0,0,.35)}
.vt-bar{display:flex;gap:6px;align-items:center;padding:7px 10px;background:#0d1627;border-bottom:1px solid var(--vt-line)}.vt-bar i{width:10px;height:10px;border-radius:50%;background:#33415f;display:block}.vt-bar span{margin-left:8px;color:var(--vt-mut);font-size:12px}
.vt-body{padding:14px;display:flex;flex-direction:column;gap:9px}
.vt-term .vt-body{background:#070b13;font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;min-height:210px}
.vt-line{white-space:pre-wrap;word-break:break-word}.vt-prompt{color:var(--vt-ok)}.vt-mono,.vt-type.vt-mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.vt-out{color:#b9c7e6}.vt-out.good{color:var(--vt-ok)}
.vt-in{opacity:0;animation:vt-in .55s ease var(--d,0s) both}
.vt-pop{opacity:0;animation:vt-pop .6s ease var(--d,0s) both}
.vt-type{display:inline-block;overflow:hidden;white-space:nowrap;vertical-align:bottom;max-width:100%;width:0;border-right:2px solid transparent;animation:vt-typing calc(var(--n)*.045s) steps(var(--n),end) var(--d,0s) both}
.vt-pulse{animation:vt-ring 1.6s ease-in-out var(--d,0s) infinite}
.vt-row{display:flex;gap:9px;align-items:baseline;padding:7px 10px;border:1px solid var(--vt-line);border-radius:8px;background:#0f1829}.vt-row .vt-mark{width:18px;text-align:center;color:var(--vt-ok);font-weight:700}.vt-row.warn .vt-mark{color:var(--vt-warn)}.vt-row small{color:var(--vt-mut);margin-left:auto}
.vt-btn{align-self:flex-start;background:#2a4ea8;border:1px solid #4a72d6;border-radius:8px;padding:7px 14px;font-weight:600}.vt-btn.small{padding:4px 10px;font-size:12.5px;background:#1d2b49;border-color:var(--vt-line)}.vt-btn.big{padding:10px 18px;font-size:15px}.vt-btn.danger{background:#4a2330;border-color:#7a3042}
.vt-label{color:var(--vt-mut)}.vt-help{display:inline-grid;place-items:center;width:18px;height:18px;border-radius:50%;background:#27407a;font-size:12px;font-weight:700}
.vt-input{border:1px solid #3a4c76;border-radius:8px;padding:8px 10px;background:#0b1220;min-height:38px}
.vt-good{color:var(--vt-ok)}.vt-g{color:var(--vt-ok)}.vt-y{color:var(--vt-warn)}
.vt-bubble{background:#1b2a4b;border:1px solid var(--vt-acc);border-radius:10px;padding:8px 10px;max-width:420px}
.vt-net{display:flex;align-items:center;gap:10px}.vt-col{display:flex;flex-direction:column;gap:8px;flex:1}
.vt-box{border:1px solid var(--vt-line);border-radius:10px;padding:9px 12px;background:#0f1829;display:flex;flex-direction:column}.vt-box small,.vt-card small{color:var(--vt-mut)}
.vt-dc{border-color:var(--vt-ok);flex:1}
.vt-flow{flex:0 0 120px;text-align:center;color:var(--vt-mut);font-size:12px;border-bottom:2px dashed var(--vt-acc);padding-bottom:6px;background:none}
.vt-switch{display:flex;gap:10px;align-items:center}.vt-track{width:38px;height:20px;border-radius:12px;background:#33415f;position:relative;flex:none;animation:vt-track .3s ease calc(var(--d,0s) + .5s) both}.vt-knob{position:absolute;top:2px;left:2px;width:16px;height:16px;border-radius:50%;background:#fff;animation:vt-knob .3s ease var(--d,0s) both}
.vt-check{display:flex;gap:8px;align-items:center}.vt-box2{width:20px;height:20px;border:2px solid var(--vt-acc);border-radius:5px;display:grid;place-items:center}
.vt-tick{display:inline-block;color:var(--vt-ok);font-weight:700;opacity:0;animation:vt-pop .4s ease var(--d,0s) both}
.vt-prog{height:8px;border-radius:5px;background:#1a2640;overflow:hidden}.vt-fill{display:block;height:100%;width:0;background:var(--vt-ok);animation:vt-fill var(--t,3s) linear var(--d,0s) both}
.vt-ready{display:flex;gap:10px;align-items:center;font-size:17px;padding:12px;border:1px solid var(--vt-ok);border-radius:10px;background:#0d2a22}.vt-dot{width:12px;height:12px;border-radius:50%;background:var(--vt-ok);box-shadow:0 0 12px var(--vt-ok)}
.vt-tabs{display:flex;gap:6px;flex-wrap:wrap}.vt-tab{padding:5px 10px;border-radius:8px;border:1px solid var(--vt-line);background:#0f1829}.vt-hi{animation:vt-hi 1.2s ease var(--d,0s) both}
.vt-term-mini{font:12.5px ui-monospace,Menlo,Consolas,monospace;background:#070b13;border:1px solid var(--vt-line);border-radius:8px;padding:8px 10px;color:#b9c7e6}
.vt-login{margin-top:8px;display:inline-block;padding:6px 12px;border-radius:8px;border:1px solid var(--vt-acc);background:#16264a;font-family:system-ui,sans-serif}
.vt-cards{display:grid;grid-template-columns:repeat(4,1fr);gap:8px}.vt-card{border:1px solid var(--vt-line);border-radius:10px;padding:9px;background:#0f1829;display:flex;flex-direction:column}.vt-card b{font-size:18px}
.vt-table{border:1px solid var(--vt-line);border-radius:8px;overflow:hidden}.vt-tr{display:grid;grid-template-columns:1.1fr 1fr 1.4fr;gap:8px;padding:7px 10px;border-top:1px solid var(--vt-line)}.vt-tr.head{border-top:0;background:#0d1627;color:var(--vt-mut);font-size:12px}.vt-old span{color:var(--vt-warn)}
.vt-admin{border:1px solid var(--vt-warn);border-radius:8px;padding:6px 10px;background:#2a2312;align-self:flex-start}
.vt-alert{border:1px solid var(--vt-acc);border-radius:10px;padding:9px 12px;background:#12203d;display:flex;flex-direction:column}.vt-alert.warn{border-color:var(--vt-warn);background:#2a2312}.vt-alert small{color:var(--vt-mut)}
.vt-steps{display:flex;gap:8px;flex-wrap:wrap;color:var(--vt-mut)}
.vt-time{display:flex;gap:8px;flex-wrap:wrap}.vt-time span{padding:6px 10px;border:1px solid var(--vt-line);border-radius:999px;background:#0f1829}.vt-hi2{border-color:var(--vt-acc)!important;background:#16264a!important}
.vt-life{display:flex;flex-direction:column;gap:8px}.vt-life-row{display:flex;justify-content:space-between;gap:10px;padding:8px 12px;border:1px solid var(--vt-line);border-radius:10px;background:#0f1829}
@keyframes vt-in{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
@keyframes vt-pop{0%{opacity:0;transform:scale(.7)}70%{transform:scale(1.06)}100%{opacity:1;transform:none}}
@keyframes vt-typing{from{width:0}to{width:calc(var(--n)*1ch)}}
@keyframes vt-fill{from{width:0}to{width:var(--w,100%)}}
@keyframes vt-knob{to{left:20px}}
@keyframes vt-track{to{background:var(--vt-ok)}}
@keyframes vt-ring{0%,100%{box-shadow:0 0 0 0 rgba(122,162,255,0)}50%{box-shadow:0 0 0 5px rgba(122,162,255,.45)}}
@keyframes vt-hi{0%{background:#0f1829}35%{background:#27407a;border-color:var(--vt-acc)}100%{background:#16264a;border-color:var(--vt-acc)}}
@media (max-width:620px){.vt-cards{grid-template-columns:repeat(2,1fr)}.vt-net{flex-direction:column;align-items:stretch}.vt-flow{flex-basis:auto}.vt-stage{padding:10px}.vt-tr{grid-template-columns:1fr 1fr}.vt-tr span:nth-child(3){grid-column:1/-1}}
.vt.still *,.vt.still *::before{animation:none!important}
.vt.still .vt-in,.vt.still .vt-pop,.vt.still .vt-tick{opacity:1!important;transform:none!important}.vt.still .vt-type{width:auto!important;max-width:100%}.vt.still .vt-fill{width:var(--w,100%)!important}.vt.still .vt-knob{left:20px!important}.vt.still .vt-track{background:var(--vt-ok)!important}
`;

const reduced = () => !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);

export function mountTour(root, opts = {}) {
  if (!root || root.dataset.vtMounted) return null;
  root.dataset.vtMounted = "1";
  if (!document.getElementById("vt-css")) { const s = E("style", "", { id: "vt-css" }); s.textContent = CSS; document.head.append(s); }
  const still = reduced();
  let i = Math.min(Math.max(opts.start || 0, 0), SCENES.length - 1), playing = !still && opts.autoplay !== false, timer = 0;
  const box = E("section", `vt${still ? " still" : ""}`, { role: "region", "aria-label": "Guided tour of the Directory: set it up, connect computers, run it", tabindex: "-1" });
  const partBtns = PARTS.map((p, n) => { const b = E("button", "", { type: "button" }, `${n + 1}  ${p}`); b.onclick = () => go(SCENES.findIndex((s) => s.part === n), true); return b; });
  const play = E("button", "", { type: "button" });
  const replay = E("button", "", { type: "button", title: "Play this scene again" }, "↻ Replay");
  const top = E("div", "vt-top", E("b", "", "Jump to"), E("div", "vt-parts", ...partBtns), E("span", "vt-sp"), play);
  const stage = E("div", "vt-stage", { "aria-hidden": "true" });
  const cap = E("div", "vt-cap", { "aria-live": "polite" });
  const prev = E("button", "", { type: "button" }, "← Back"), next = E("button", "", { type: "button" }, "Next →");
  const dots = E("div", "vt-dots", { "aria-hidden": "true" }, ...SCENES.map(() => E("i")));
  const count = E("span", "vt-count");
  box.append(top, stage, cap, E("div", "vt-nav", prev, next, replay, dots, count), E("p", "vt-fine", "A drawing with made-up names and numbers. What you see on your own screen will look a little different."));
  root.replaceChildren(box);

  function clock() {
    clearTimeout(timer);
    if (!playing || !box.isConnected) return;
    timer = setTimeout(() => { if (!box.isConnected) return; if (document.hidden) return clock(); if (i < SCENES.length - 1) go(i + 1); else { playing = false; draw(); } }, (SCENES[i].dur + 1.5) * 1000);
  }
  function draw() {
    const sc = SCENES[i];
    stage.replaceChildren(sc.stage());                                         // a new element each time, so every animation starts from its beginning
    cap.replaceChildren(E("h3", "", sc.title), E("p", "", sc.text));
    partBtns.forEach((b, n) => b.setAttribute("aria-pressed", String(n === sc.part)));
    [...dots.children].forEach((d, n) => { d.className = n === i ? "on" : n < i ? "done" : ""; });
    count.textContent = `Scene ${i + 1} of ${SCENES.length}`;
    prev.disabled = i === 0; next.disabled = i === SCENES.length - 1;
    play.textContent = playing ? "❚❚ Pause" : "▶ Play"; play.setAttribute("aria-pressed", String(playing));
    play.style.display = still ? "none" : "";
    clock();
  }
  function go(n, user) { i = Math.min(Math.max(n, 0), SCENES.length - 1); if (user) playing = false; draw(); }
  prev.onclick = () => go(i - 1, true);
  next.onclick = () => go(i + 1, true);
  replay.onclick = () => draw();
  play.onclick = () => { playing = !playing; if (playing && i === SCENES.length - 1) i = 0; draw(); };
  box.addEventListener("keydown", (e) => { if (e.target.tagName === "INPUT") return; if (e.key === "ArrowRight") { e.preventDefault(); go(i + 1, true); } else if (e.key === "ArrowLeft") { e.preventDefault(); go(i - 1, true); } });
  draw();
  return { go, scenes: SCENES.length, destroy() { clearTimeout(timer); playing = false; root.replaceChildren(); delete root.dataset.vtMounted; } };
}

export const TOUR_SCENES = SCENES.length;

// In the How-To Guide the tour is placed by the page itself: <div data-vmos-tour></div>
if (typeof document !== "undefined") {
  const auto = () => document.querySelectorAll("[data-vmos-tour]").forEach((el) => mountTour(el));
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", auto); else auto();
}
