'use strict';
/* The decisions the Yado One desktop app makes about trust, kept apart from Electron so they can be tested on their own (desktop/app/test/guard.test.js).

   What the app trusts is written into it by the server that built it (yado-server.json): the addresses of that one server, and either the small certificate authority
   that server made (kind "ca") or, for an older server certificate, the certificate itself (kind "leaf"). The computer's own list of trusted authorities is never asked. */
const crypto = require('crypto');
const net = require('net');

const SPKI_ED25519 = Buffer.from('302a300506032b6570032100', 'hex');
const B64 = /^[A-Za-z0-9+/]+={0,2}$/;
const HEX = /^[0-9A-Fa-f]{64}$/;

function fail(why) { return { ok: false, why }; }

/* The file the server wrote: only what has exactly the expected shape is accepted, so a damaged or hand-edited copy stops the app instead of weakening it. */
function parseConfig(raw) {
  let c;
  try { c = JSON.parse(raw); } catch { throw new Error('yado-server.json is not valid'); }
  if (!c || c.v !== 1) throw new Error('yado-server.json has an unknown version');
  if (!Array.isArray(c.servers) || !c.servers.length || c.servers.length > 12) throw new Error('yado-server.json has no server');
  const origins = c.servers.map((s) => {
    const u = new URL(s);
    if (u.protocol !== 'https:' || u.username || u.password || u.pathname !== '/' || u.search || u.hash) throw new Error('a server address must be plain https://host:port');
    return u.origin;
  });
  const t = c.trust || {};
  if (t.kind !== 'ca' && t.kind !== 'leaf') throw new Error('yado-server.json has no certificate to trust');
  if (!HEX.test(t.fp || '')) throw new Error('yado-server.json has a bad fingerprint');
  if (t.kind === 'ca') new crypto.X509Certificate(t.ca);
  if (!B64.test(c.sign || '') || Buffer.from(c.sign, 'base64').length !== 32) throw new Error('yado-server.json has a bad update key');
  if (!Number.isInteger(c.serial) || c.serial < 1) throw new Error('yado-server.json has a bad build number');
  return { name: String(c.name || 'Yado One').slice(0, 40), serial: c.serial, build: String(c.build || ''), version: String(c.version || ''), origins: [...new Set(origins)], trust: t, sign: c.sign };
}

/* Is this the certificate the app was made for, for this host name or address? `pem` is what the server presented. */
function makeVerifier(cfg) {
  const t = cfg.trust;
  const ca = t.kind === 'ca' ? new crypto.X509Certificate(t.ca) : null;
  return function verify(pem, host, now = Date.now()) {
    let leaf;
    try { leaf = new crypto.X509Certificate(pem); } catch { return fail('The server sent a certificate that could not be read.'); }
    if (now < Date.parse(leaf.validFrom) || now > Date.parse(leaf.validTo)) return fail('The server\'s certificate has expired or is not valid yet.');
    if (ca) {
      if (!leaf.checkIssued(ca) || !leaf.verify(ca.publicKey)) return fail('The server\'s certificate was not made by your Yado One server\'s own authority.');
    } else if (crypto.createHash('sha256').update(leaf.raw).digest('hex').toLowerCase() !== t.fp.toLowerCase()) {
      return fail('The server\'s certificate is not the one this app was made for.');
    }
    const named = net.isIP(host) ? leaf.checkIP(host) : leaf.checkHost(host, { subject: 'never', wildcards: true });
    if (!named) return fail('The server\'s certificate is not for the address ' + host + '.');
    return { ok: true };
  };
}

/* Every address the app may load or talk to is one of the server's own. ws and wss count as http and https. */
function originOf(url) {
  try {
    const u = new URL(url);
    const p = u.protocol === 'wss:' ? 'https:' : u.protocol === 'ws:' ? 'http:' : u.protocol;
    return p === 'https:' || p === 'http:' ? p + '//' + u.host : '';
  } catch { return ''; }
}
function allowedUrl(url, cfgOrigins, localPages) {
  let u;
  try { u = new URL(url); } catch { return false; }
  if (u.protocol === 'data:' || u.protocol === 'blob:') return true;
  if (u.protocol === 'file:') return localPages.some((p) => u.href.split(/[?#]/)[0] === p);
  return cfgOrigins.includes(originOf(url));
}

/* The signed notice about a newer build. The envelope is {p: base64 of the JSON text, s: base64 Ed25519 signature of those exact bytes}. */
function openNotice(env, signB64) {
  if (!env || typeof env.p !== 'string' || typeof env.s !== 'string' || env.p.length > 20000) throw new Error('The update notice is not in the expected form.');
  if (!B64.test(env.p) || !B64.test(env.s)) throw new Error('The update notice is not in the expected form.');
  const body = Buffer.from(env.p, 'base64');
  const key = crypto.createPublicKey({ key: Buffer.concat([SPKI_ED25519, Buffer.from(signB64, 'base64')]), format: 'der', type: 'spki' });
  if (!crypto.verify(null, body, key, Buffer.from(env.s, 'base64'))) throw new Error('The update notice was not signed by your Yado One server.');
  const n = JSON.parse(body.toString('utf8'));
  if (!n || n.v !== 1 || !Number.isInteger(n.serial) || typeof n.sha256 !== 'string' || !HEX.test(n.sha256) || !Number.isInteger(n.size) || n.size < 1) throw new Error('The update notice is incomplete.');
  return n;
}

module.exports = { parseConfig, makeVerifier, originOf, allowedUrl, openNotice };
