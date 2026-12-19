'use strict';
/* Updates, the way the phone app gets them: the app asks its own server once in a while whether a newer build exists. The answer is signed with the key written into this app,
   so it only counts if the server that built the app said it. Nothing is installed without the person pressing the button. */
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { spawn, execFile } = require('child_process');
const guard = require('./guard');

const PLATFORM = process.platform === 'win32' ? 'win' : process.platform === 'linux' ? 'linux' : '';
const EVERY_MS = 6 * 3600 * 1000;

async function latest(ctx) {
  const r = await ctx.ses.fetch(ctx.origin + '/desktop/api/latest?platform=' + PLATFORM, { credentials: 'omit', headers: { Accept: 'application/json' } });
  if (!r.ok) throw new Error('The server answered ' + r.status + '.');
  const text = await r.text();
  if (text.length > 30000) throw new Error('The update notice is too big.');
  const n = guard.openNotice(JSON.parse(text), ctx.cfg.sign);
  if (n.platform !== PLATFORM) throw new Error('The update notice is for another system.');
  return n;
}

/* Windows: fetch the installer, check it is exactly what the notice says, run it quietly (it replaces this program for this user only, no administrator needed). */
async function fetchInstaller(ctx, n) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yado-update-'));
  const file = path.join(dir, 'Yado-One-Setup.exe');
  const r = await ctx.ses.fetch(ctx.origin + '/desktop/download/win', { credentials: 'omit' });
  if (!r.ok || !r.body) throw new Error('The server could not send the update (' + r.status + ').');
  const h = crypto.createHash('sha256');
  const out = fs.createWriteStream(file, { mode: 0o600 });
  let got = 0;
  try {
    for await (const chunk of r.body) {
      got += chunk.length;
      if (got > n.size) throw new Error('The update is bigger than the notice said.');
      h.update(chunk);
      if (!out.write(chunk)) await new Promise((res) => out.once('drain', res));
    }
    await new Promise((res, rej) => out.end((e) => (e ? rej(e) : res())));
    if (got !== n.size || h.digest('hex') !== n.sha256.toLowerCase()) throw new Error('The downloaded update does not match what the server signed. It was not installed.');
  } catch (e) {
    out.destroy(); fs.rmSync(dir, { recursive: true, force: true }); throw e;
  }
  return file;
}

async function offer(ctx, n, manual) {
  const { dialog, win } = ctx;
  const pick = await dialog.showMessageBox(win, {
    type: 'info', title: 'Yado One update', message: 'A new version of Yado One is ready' + (n.version ? ' (' + n.version + ')' : '') + '.',
    detail: (n.notes ? n.notes + '\n\n' : '') + 'It comes from your own Yado One server and is checked before it is installed. Yado One will close and open again.' + (PLATFORM === 'linux' ? '\nYou will be asked for your administrator password.' : ''),
    buttons: ['Update now', 'Later'], defaultId: 0, cancelId: 1, noLink: true,
  });
  if (pick.response !== 0) return false;
  if (PLATFORM === 'win') {
    const file = await fetchInstaller(ctx, n);
    spawn(file, ['/S', '--updated'], { detached: true, stdio: 'ignore', windowsHide: true }).unref();
    ctx.app.quit();
    return true;
  }
  // Linux: the part that needs administrator rights is a root-owned helper that reads its server from a root-owned file and checks everything itself. Nothing is passed to it.
  await new Promise((res) => execFile('/usr/bin/pkexec', ['/usr/lib/yado/yado-update'], { timeout: 20 * 60 * 1000 }, (err, _o, stderr) => {
    if (err) dialog.showMessageBox(win, { type: 'error', title: 'Yado One update', message: 'The update did not finish.', detail: String(stderr || err.message).slice(0, 600) + '\n\nYou can also run:  sudo /usr/lib/yado/yado-update' });
    else { ctx.app.relaunch(); ctx.app.exit(0); }
    res();
  }));
  return true;
}

async function check(ctx, manual) {
  if (!PLATFORM || !ctx.origin) return;
  try {
    const n = await latest(ctx);
    if (n.serial > ctx.cfg.serial) return await offer(ctx, n, manual);
    if (manual) await ctx.dialog.showMessageBox(ctx.win, { type: 'info', title: 'Yado One update', message: 'You have the latest version.', buttons: ['OK'] });
  } catch (e) {
    if (manual) await ctx.dialog.showMessageBox(ctx.win, { type: 'warning', title: 'Yado One update', message: 'Could not check for updates.', detail: String(e.message).slice(0, 400), buttons: ['OK'] });
  }
}

function schedule(ctxFn) {
  setTimeout(() => check(ctxFn(), false), 20 * 1000);
  setInterval(() => check(ctxFn(), false), EVERY_MS).unref();
}

module.exports = { check, schedule };
