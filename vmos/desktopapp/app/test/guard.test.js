'use strict';
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const g = require('../guard');

/* A small authority and a server certificate it made, with openssl, the way deploy/cert.sh does. */
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'yado-guard-'));
const sh = (...a) => execFileSync('openssl', a, { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] });
function authority(name) {
  sh('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', name + '.key', '-out', name + '.pem', '-subj', '/CN=' + name, '-days', '30',
     '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0', '-addext', 'keyUsage=critical,keyCertSign,cRLSign');
}
function leaf(name, ca, days) {
  fs.writeFileSync(path.join(dir, name + '.ext'), 'subjectAltName=DNS:ubuntu.mshome.net,IP:192.168.1.20\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n');
  sh('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', name + '.key', '-out', name + '.csr', '-subj', '/CN=ubuntu');
  sh('x509', '-req', '-in', name + '.csr', '-CA', ca + '.pem', '-CAkey', ca + '.key', '-CAcreateserial', '-out', name + '.pem', '-days', String(days), '-extfile', name + '.ext');
}
authority('ca'); authority('other'); leaf('srv', 'ca', 30); leaf('rogue', 'other', 30);
const rd = (n) => fs.readFileSync(path.join(dir, n), 'utf8');
const fp = (pem) => crypto.createHash('sha256').update(new crypto.X509Certificate(pem).raw).digest('hex');
const sign = crypto.generateKeyPairSync('ed25519');
const signRaw = sign.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64');
const cfgOf = (trust) => g.parseConfig(JSON.stringify({ v: 1, name: 'Yado One', serial: 5, build: 'b1', version: '1.0.0', servers: ['https://ubuntu.mshome.net:8443', 'https://192.168.1.20:8443'], trust, sign: signRaw }));
const caTrust = { kind: 'ca', ca: rd('ca.pem'), fp: fp(rd('ca.pem')) };

test('a certificate made by the pinned authority is accepted for the names it was made for', () => {
  const v = g.makeVerifier(cfgOf(caTrust));
  assert.ok(v(rd('srv.pem'), 'ubuntu.mshome.net').ok);
  assert.ok(v(rd('srv.pem'), '192.168.1.20').ok);
});
test('a certificate from another authority is refused, however valid it looks', () => {
  const v = g.makeVerifier(cfgOf(caTrust));
  assert.strictEqual(v(rd('rogue.pem'), 'ubuntu.mshome.net').ok, false);
});
test('a name the certificate is not for is refused', () => {
  const v = g.makeVerifier(cfgOf(caTrust));
  assert.strictEqual(v(rd('srv.pem'), 'evil.example').ok, false);
  assert.strictEqual(v(rd('srv.pem'), '10.0.0.9').ok, false);
});
test('an expired certificate is refused', () => {
  const v = g.makeVerifier(cfgOf(caTrust));
  assert.strictEqual(v(rd('srv.pem'), 'ubuntu.mshome.net', Date.now() + 90 * 864e5).ok, false);
});
test('garbage instead of a certificate is refused', () => {
  assert.strictEqual(g.makeVerifier(cfgOf(caTrust))('not a certificate', 'ubuntu.mshome.net').ok, false);
});
test('a pinned server certificate (older servers) matches only that exact certificate', () => {
  const v = g.makeVerifier(cfgOf({ kind: 'leaf', fp: fp(rd('srv.pem')) }));
  assert.ok(v(rd('srv.pem'), 'ubuntu.mshome.net').ok);
  assert.strictEqual(v(rd('rogue.pem'), 'ubuntu.mshome.net').ok, false);
});
test('the settings file must have exactly the expected shape', () => {
  const ok = { v: 1, serial: 5, servers: ['https://a.example:8443'], trust: { kind: 'leaf', fp: 'a'.repeat(64) }, sign: signRaw };
  assert.ok(g.parseConfig(JSON.stringify(ok)));
  for (const bad of [{ ...ok, v: 2 }, { ...ok, servers: [] }, { ...ok, servers: ['http://a.example'] }, { ...ok, servers: ['https://u:p@a.example'] }, { ...ok, servers: ['https://a.example/x'] },
                     { ...ok, trust: { kind: 'none' } }, { ...ok, trust: { kind: 'leaf', fp: 'zz' } }, { ...ok, sign: 'AAAA' }, { ...ok, serial: 0 }]) {
    assert.throws(() => g.parseConfig(JSON.stringify(bad)), undefined, JSON.stringify(bad).slice(0, 80));
  }
  assert.throws(() => g.parseConfig('{'));
});
test('only the server\'s own addresses (and data:, blob:, the app\'s own pages) may be loaded', () => {
  const o = ['https://ubuntu.mshome.net:8443'], local = ['file:///opt/Yado/resources/app/start.html'];
  assert.ok(g.allowedUrl('https://ubuntu.mshome.net:8443/portal', o, local));
  assert.ok(g.allowedUrl('wss://ubuntu.mshome.net:8443/api/console', o, local));
  assert.ok(g.allowedUrl('blob:https://ubuntu.mshome.net:8443/abc', o, local));
  assert.ok(g.allowedUrl('file:///opt/Yado/resources/app/start.html?x=1', o, local));
  for (const u of ['https://ubuntu.mshome.net:9443/', 'https://ubuntu.mshome.net/', 'http://ubuntu.mshome.net:8443/', 'https://evil.example/', 'file:///etc/passwd', 'ftp://x/', 'javascript:alert(1)', 'not a url']) assert.strictEqual(g.allowedUrl(u, o, local), false, u);
});
function notice(obj, key = sign.privateKey) {
  const body = Buffer.from(JSON.stringify(obj));
  return { p: body.toString('base64'), s: crypto.sign(null, body, key).toString('base64') };
}
const good = { v: 1, serial: 9, version: '1.0.1', platform: 'win', file: 'Yado-One-Setup.exe', sha256: 'b'.repeat(64), size: 1000 };
test('an update notice signed by the server is opened; anything else is refused', () => {
  assert.strictEqual(g.openNotice(notice(good), signRaw).serial, 9);
  const other = crypto.generateKeyPairSync('ed25519');
  assert.throws(() => g.openNotice(notice(good, other.privateKey), signRaw));
  const env = notice(good); env.p = Buffer.from(JSON.stringify({ ...good, sha256: 'c'.repeat(64) })).toString('base64');
  assert.throws(() => g.openNotice(env, signRaw));
  assert.throws(() => g.openNotice(notice({ ...good, size: 0 }), signRaw));
  assert.throws(() => g.openNotice({ p: 5, s: 'x' }, signRaw));
});
