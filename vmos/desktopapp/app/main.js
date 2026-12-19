'use strict';
/* Yado One for your computer. This is the Yado One website in a window of its own, with three differences from a browser tab:
   - it only ever talks to the one server it was made for, and it trusts only that server's own certificate authority (not the computer's list);
   - nothing else can be opened in it: other addresses are refused, and the page is given none of the powers a page can ask for except copy/paste and full screen;
   - it keeps nothing on disk between runs (no cookies, no cache), so closing it signs you out.
   Updates come from that server, signed (updater.js). */
const { app, BrowserWindow, Menu, session, shell, dialog, ipcMain } = require('electron');
const fs = require('fs');
const net = require('net');
const path = require('path');
const tls = require('tls');
const guard = require('./guard');
const updater = require('./updater');

app.enableSandbox();
app.commandLine.appendSwitch('disable-features', 'Translate,MediaRouter,OptimizationHints,AutofillServerCommunication');
app.commandLine.appendSwitch('disable-background-networking');
app.commandLine.appendSwitch('no-pings');
if (!app.requestSingleInstanceLock()) app.exit(0);

const START = path.join(__dirname, 'start.html');
const LOCAL = [require('url').pathToFileURL(START).href];
const ICON = path.join(__dirname, process.platform === 'win32' ? 'icon.ico' : 'icon.png');
const ALLOWED_PERMISSIONS = new Set(['fullscreen', 'clipboard-sanitized-write', 'clipboard-read']);

let cfg, verify, ses, win = null;
const state = { phase: 'connecting', origin: '', title: '', message: '', details: [], danger: false };
const prefsFile = () => path.join(app.getPath('userData'), 'prefs.json');
function readPrefs() {
  try { const p = JSON.parse(fs.readFileSync(prefsFile(), 'utf8')); return { start: p.start === 'admin' || p.start === 'portal' ? p.start : '', last: guard.originOf(p.last || '') }; } catch { return { start: '', last: '' }; }
}
function writePrefs(p) { try { fs.mkdirSync(app.getPath('userData'), { recursive: true }); fs.writeFileSync(prefsFile(), JSON.stringify(p)); } catch { /* it only remembers a choice */ } }
let prefs = { start: '', last: '' };

function push() { if (win && !win.isDestroyed() && win.webContents.getURL().startsWith('file:')) win.webContents.send('yado:state', state); }
function show(phase, extra = {}) { Object.assign(state, { phase, title: '', message: '', details: [], danger: false }, extra); }
function localPage() { show(state.phase, {}); if (win && !win.isDestroyed()) win.loadFile(START); }

/* A server is the right one only if it presents a certificate this app was made for. */
function probe(origin) {
  return new Promise((resolve) => {
    const u = new URL(origin), host = u.hostname.replace(/^\[|\]$/g, '');
    let s;
    const done = (r) => { try { s.destroy(); } catch { /* closed */ } resolve({ origin, ...r }); };
    try { s = tls.connect({ host, port: Number(u.port || 443), servername: net.isIP(host) ? undefined : host, rejectUnauthorized: false, timeout: 4000 }); } catch (e) { return resolve({ origin, ok: false, down: true, why: e.message }); }
    s.once('secureConnect', () => { const c = s.getPeerX509Certificate(); done(c ? verify(c.toString(), host) : { ok: false, why: 'The server sent no certificate.' }); });
    s.once('timeout', () => done({ ok: false, down: true, why: 'No answer.' }));
    s.once('error', (e) => done({ ok: false, down: true, why: e.code || e.message }));
  });
}

async function connect(to) {
  show('connecting'); localPage();
  const order = [...new Set([prefs.last, ...cfg.origins].filter((o) => cfg.origins.includes(o)))];
  const found = await Promise.all(order.map(probe));
  const good = found.find((r) => r.ok);
  if (good) { prefs.last = good.origin; writePrefs(prefs); return open(good.origin, to); }
  const wrong = found.find((r) => !r.down);
  if (wrong) {
    show('error', { danger: true, title: 'Not the right server', message: wrong.why + ' Yado One will not connect. If your administrator replaced the server\u2019s certificate, remove this app and install the new one from the server\u2019s sign-in page.',
      details: found.map((r) => r.origin.replace('https://', '') + ': ' + (r.ok ? 'ok' : r.why)) });
  } else {
    show('error', { title: 'Can\u2019t reach your Yado One server', message: 'Check that you are on the same network as the server, or that your VPN is on.', details: found.map((r) => r.origin.replace('https://', '') + ': ' + r.why) });
  }
  push(); if (win && !win.isDestroyed() && !win.webContents.getURL().startsWith('file:')) win.loadFile(START);
}

function open(origin, to) {
  state.origin = origin;
  const where = to || prefs.start;
  if (!where) { show('choose'); return win.loadFile(START); }
  win.loadURL(origin + (where === 'admin' ? '/admin' : '/portal'));
}

function secureOptions(extra = {}) {
  return { width: 1280, height: 820, minWidth: 420, minHeight: 360, show: false, backgroundColor: '#121212', icon: ICON, autoHideMenuBar: true, title: 'Yado One', ...extra,
    webPreferences: { partition: 'yado', preload: path.join(__dirname, 'preload.js'), contextIsolation: true, sandbox: true, nodeIntegration: false, nodeIntegrationInSubFrames: false, webSecurity: true,
      allowRunningInsecureContent: false, webviewTag: false, spellcheck: false, devTools: false, safeDialogs: true, navigateOnDragDrop: false, enableWebSQL: false } };
}

function guardContents(wc) {
  wc.on('will-attach-webview', (e) => e.preventDefault());
  const only = (e, url) => { if (!guard.allowedUrl(url, cfg.origins, LOCAL)) { e.preventDefault(); if (/^https:/i.test(url)) askExternal(url); } };
  wc.on('will-navigate', (e, url) => only(e, url));
  wc.on('will-redirect', (e, url) => only(e, url));
  wc.on('will-frame-navigate', (e) => { if (!guard.allowedUrl(e.url, cfg.origins, LOCAL)) e.preventDefault(); });
  wc.setWindowOpenHandler(({ url }) => {
    if (guard.allowedUrl(url, cfg.origins, LOCAL) && /^https:/i.test(url)) { setImmediate(() => child(url)); } else if (/^https:/i.test(url)) askExternal(url);
    return { action: 'deny' };
  });
  wc.setWebRTCIPHandlingPolicy('disable_non_proxied_udp');
}
/* A link to somewhere else opens in the person's own browser, only after they say yes, and only if it is https. */
async function askExternal(url) {
  let host = ''; try { host = new URL(url).host; } catch { return; }
  const r = await dialog.showMessageBox(win, { type: 'question', title: 'Open a link?', message: 'Open this link in your web browser?', detail: host + '\n\nYado One does not open other websites in its own window.', buttons: ['Open in browser', 'Cancel'], defaultId: 1, cancelId: 1, noLink: true });
  if (r.response === 0) shell.openExternal(url);
}
function child(url) {
  const w = new BrowserWindow(secureOptions({ width: 1000, height: 760 }));
  w.setMenu(null); w.once('ready-to-show', () => w.show()); w.loadURL(url);
}

function lock(ses_) {
  ses_.setCertificateVerifyProc((req, cb) => cb(ses_ === ses && verify(req.certificate.data, req.hostname).ok ? 0 : -2));   // -2: refused. Never -3, which would ask the computer's own list.
  ses_.setPermissionRequestHandler((wc, permission, cb, d) => cb(ses_ === ses && ALLOWED_PERMISSIONS.has(permission) && guard.allowedUrl(d.requestingUrl || '', cfg.origins, [])));
  ses_.setPermissionCheckHandler((wc, permission, origin) => ses_ === ses && ALLOWED_PERMISSIONS.has(permission) && guard.allowedUrl(origin || '', cfg.origins, []));
  ses_.setDevicePermissionHandler(() => false);
  ses_.setSpellCheckerEnabled(false);
  ses_.setSpellCheckerLanguages([]);
  ses_.setSpellCheckerDictionaryDownloadURL('https://127.0.0.1:9/');   // Chromium would fetch dictionaries from a Google address; the app talks to nothing but its server
  ses_.webRequest.onBeforeRequest({ urls: ['<all_urls>'] }, (d, cb) => cb({ cancel: !guard.allowedUrl(d.url, cfg.origins, LOCAL) && !d.url.startsWith('devtools:') }));
}

function createWindow() {
  win = new BrowserWindow(secureOptions());
  win.once('ready-to-show', () => win.show());
  win.on('closed', () => { win = null; });
  guardWindowEvents(win);
  localPage();
}
function guardWindowEvents(w) { w.webContents.on('did-fail-load', (_e, code, desc, url, main) => { if (main && code !== -3) { show('error', { title: 'Can\u2019t open this page', message: desc, details: [] }); w.loadFile(START); } }); }

function menu() {
  const go = (kind) => () => { prefs.start = kind; writePrefs(prefs); if (state.origin) open(state.origin, kind); else connect(kind); };
  const about = () => dialog.showMessageBox(win, { type: 'info', title: 'About Yado One', message: cfg.name + ' ' + (cfg.version || ''), buttons: ['OK'],
    detail: 'Made for: ' + cfg.origins.join(', ').replace(/https:\/\//g, '') + '\nTrusts only: ' + (cfg.trust.kind === 'ca' ? 'your server\u2019s own authority' : 'your server\u2019s own certificate') + '\nFingerprint: ' + cfg.trust.fp.toUpperCase().match(/../g).join(':') + '\nBuild ' + cfg.build });
  const ctx = () => ({ ses, origin: state.origin, cfg, dialog, win, app });
  Menu.setApplicationMenu(Menu.buildFromTemplate([
    { label: 'Yado One', submenu: [
      { label: 'Sign in to my machine', accelerator: 'CmdOrCtrl+Shift+P', click: go('portal') },
      { label: 'Administrator console', accelerator: 'CmdOrCtrl+Shift+A', click: go('admin') },
      { type: 'separator' }, { label: 'Check for updates\u2026', click: () => updater.check(ctx(), true) }, { label: 'About Yado One', click: about }, { type: 'separator' }, { role: 'quit' }] },
    { role: 'editMenu' },
    { label: 'View', submenu: [{ role: 'reload' }, { role: 'togglefullscreen' }, { type: 'separator' }, { role: 'zoomIn' }, { role: 'zoomOut' }, { role: 'resetZoom' }] },
    { role: 'windowMenu' },
  ]));
}

function ipcFromStart(e) { return e.senderFrame && LOCAL.includes((e.senderFrame.url || '').split(/[?#]/)[0]); }
ipcMain.handle('yado:state', (e) => (ipcFromStart(e) ? state : null));
ipcMain.handle('yado:choose', (e, kind) => { if (!ipcFromStart(e) || (kind !== 'portal' && kind !== 'admin')) return; prefs.start = kind; writePrefs(prefs); open(state.origin, kind); });
ipcMain.handle('yado:retry', (e) => { if (ipcFromStart(e)) connect(); });
ipcMain.handle('yado:quit', (e) => { if (ipcFromStart(e)) app.quit(); });

app.on('web-contents-created', (_e, wc) => guardContents(wc));
app.on('certificate-error', (e, _wc, _url, _err, _cert, cb) => { e.preventDefault(); cb(false); });
app.on('select-client-certificate', (e) => e.preventDefault());
app.on('login', (e) => e.preventDefault());
app.on('second-instance', () => { if (win) { if (win.isMinimized()) win.restore(); win.focus(); } });
app.on('window-all-closed', () => app.quit());
process.on('uncaughtException', (e) => console.error('yado:', e && e.stack || e));

app.whenReady().then(async () => {
  app.setAppUserModelId('one.yado.app');
  try { cfg = guard.parseConfig(fs.readFileSync(path.join(__dirname, 'yado-server.json'), 'utf8')); verify = guard.makeVerifier(cfg); }
  catch (e) { dialog.showErrorBox('Yado One', 'This copy of Yado One is damaged (' + e.message + ').\n\nRemove it and install it again from your Yado One server\u2019s sign-in page.'); return app.exit(1); }
  ses = session.fromPartition('yado');                 // no "persist:": kept in memory only
  lock(ses); lock(session.defaultSession);
  const ua = ses.getUserAgent().replace(/ Electron\/\S+/, '').replace(/ yado\/\S+/i, '') + ' YadoDesktop/' + (cfg.version || '1');
  ses.setUserAgent(ua);
  prefs = readPrefs();
  menu(); createWindow();
  await connect();
  updater.schedule(() => ({ ses, origin: state.origin, cfg, dialog, win, app }));
});
