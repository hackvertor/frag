'use strict';

// Runs a Cloudflare quick tunnel: a temporary public https address, needing no
// account, whose requests Cloudflare forwards to a local URL.
// https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/

const os = require('node:os');
const dns = require('node:dns').promises;
const https = require('node:https');
const { spawn } = require('node:child_process');

const TIMEOUT_MS = 30000;
const INSTALL = 'https://developers.cloudflare.com/tunnel/downloads/';
// cloudflared's own API is on the same domain, and shows up in its errors.
const ADDRESS = /https:\/\/(?!api\.)[a-z0-9-]+\.trycloudflare\.com/;

// Resolves once requests to the tunnel's `url` are being forwarded to `target`.
// `exited` resolves if it later stops, whether or not stop() was called.
function openTunnel(target, { command = process.env.FRAG_CLOUDFLARED || 'cloudflared', timeoutMs = TIMEOUT_MS } = {}) {
  return new Promise((resolve, reject) => {
    // Quick tunnels don't work alongside a config file for a named tunnel.
    const child = spawn(command, ['tunnel', '--no-autoupdate', '--config', os.devNull, '--url', target],
      { stdio: ['ignore', 'ignore', 'pipe'] });
    const stop = () => { child.kill(); };
    // Don't leave it forwarding to a port something else may use later.
    process.once('exit', stop);
    const exited = new Promise(done => child.once('close', () => {
      process.removeListener('exit', stop);
      done();
    }));

    let log = '';
    const fail = message => {
      clearTimeout(timer);
      stop();
      reject(new Error(message));
    };
    const lastError = () => {
      const line = log.split('\n').filter(l => / ERR |error|failed/i.test(l)).pop();
      return line ? `: ${line.replace(/^\S+Z ERR /, '').trim()}` : '';
    };
    const timer = setTimeout(() => fail(`cloudflared did not connect within ${timeoutMs / 1000} seconds${lastError()}`), timeoutMs);

    child.once('error', e => fail(e.code === 'ENOENT'
      ? `cloudflared is not installed; get it from ${INSTALL}` : `cannot run cloudflared: ${e.message}`));
    child.once('close', () => fail(`cloudflared stopped before connecting${lastError()}`));
    child.stderr.setEncoding('utf8');
    child.stderr.on('data', function read(data) {
      log += data;
      const url = log.match(ADDRESS);
      // The address is printed before it works.
      if (!url || !/Registered tunnel connection/.test(log)) return;
      clearTimeout(timer);
      child.stderr.removeListener('data', read);
      child.stderr.resume();
      resolve({ url: url[0], stop, exited });
    });
  });
}

// GET `url` from Cloudflare's edge without looking its hostname up. The name of a
// new tunnel takes a while to appear, and asking for it too early makes
// resolvers remember that it doesn't exist.
async function statusAtEdge(url) {
  const { address, family } = await dns.lookup('trycloudflare.com');
  return new Promise((resolve, reject) => {
    const lookup = (host, options, done) =>
      (options.all ? done(null, [{ address, family }]) : done(null, address, family));
    https.get(url, { lookup, timeout: 5000 }, res => {
      res.resume();
      resolve(res.statusCode);
    }).on('timeout', function abort() { this.destroy(new Error('timed out')); }).on('error', reject);
  });
}

// Whether requests to `url` come back with `status`, i.e. really reach us.
// cloudflared says it has connected even when Cloudflare isn't routing to it.
async function isReachable(url, status, { waitMs = Number(process.env.FRAG_TUNNEL_CHECK_MS ?? 20000), get = statusAtEdge } = {}) {
  const deadline = Date.now() + waitMs;
  while (Date.now() < deadline) {
    if (await get(url).catch(() => null) === status) return true;
    await new Promise(r => setTimeout(r, Math.min(1000, Math.max(0, deadline - Date.now()))));
  }
  return false;
}

module.exports = { openTunnel, isReachable };
