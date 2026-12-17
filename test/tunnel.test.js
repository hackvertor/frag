'use strict';

// The tunnel and the questions asked at startup. A stand-in for cloudflared
// says what the real one does, so no tunnel is ever opened.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { once } = require('node:events');

const { openTunnel, isReachable } = require('../lib/tunnel');
const { parseOptions, completeOptions } = require('../lib/startup');
const { parsePayload, leak } = require('./helpers');

const ROOT = path.join(__dirname, '..');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'frag-tunnel-'));
const URL = 'https://quick-brown-fox-jumps.trycloudflare.com';
const skip = process.platform === 'win32' && 'the stand-in needs a #! line';

// Writes a fake cloudflared that runs `body` with say(), which logs like it does.
function fake(name, body) {
  const file = path.join(dir, name);
  fs.writeFileSync(file, `#!${process.execPath}
    const say = (level, text) => process.stderr.write('2026-01-01T00:00:00Z ' + level + ' ' + text + '\\n');
    require('fs').writeFileSync(__filename + '.json', JSON.stringify({ pid: process.pid, args: process.argv.slice(2) }));
    ${body}`, { mode: 0o755 });
  return file;
}
const ran = file => JSON.parse(fs.readFileSync(file + '.json', 'utf8'));
const alive = pid => { try { process.kill(pid, 0); return true; } catch { return false; } };
const gone = async pid => {
  for (let i = 0; i < 100 && alive(pid); i++) await new Promise(r => setTimeout(r, 20));
  return !alive(pid);
};

const WORKING = `
  say('INF', 'Requesting new quick Tunnel on trycloudflare.com...');
  setTimeout(() => say('INF', '|  ${URL}  |'), 20);
  setTimeout(() => say('INF', 'Registered tunnel connection connIndex=0'), 60);
  setInterval(() => {}, 1000);`;

test.after(() => fs.rmSync(dir, { recursive: true, force: true }));

test('tunnel: resolves with the address once connected, and stops', { skip }, async () => {
  const command = fake('ok', WORKING);
  const tunnel = await openTunnel('http://127.0.0.1:1234', { command });
  assert.equal(tunnel.url, URL);
  const { pid, args } = ran(command);
  assert.deepEqual(args, ['tunnel', '--no-autoupdate', '--config', os.devNull, '--url', 'http://127.0.0.1:1234']);
  tunnel.stop();
  await tunnel.exited;
  assert.ok(await gone(pid));
});

test('tunnel: failures say why', { skip }, async () => {
  await assert.rejects(openTunnel('x', { command: path.join(dir, 'missing') }), /not installed.*https:/);
  // The API's address in an error isn't the tunnel's.
  const refused = fake('refused', `say('ERR', 'failed to request quick Tunnel: Post "https://api.trycloudflare.com/tunnel": no such host'); process.exit(1);`);
  await assert.rejects(openTunnel('x', { command: refused }), /stopped before connecting: failed to request quick Tunnel/);
  const stuck = fake('stuck', `say('INF', '${URL}'); setInterval(() => {}, 1000);`);
  await assert.rejects(openTunnel('x', { command: stuck, timeoutMs: 500 }), /did not connect within 0.5 seconds/);
  assert.ok(await gone(ran(stuck).pid), 'and is stopped');
});

test('tunnel: only counts as reachable once a request gets back', async () => {
  const get = answers => async () => {
    const next = answers.shift();
    if (next instanceof Error) throw next;
    return next;
  };
  // Not there, not routed yet, then working.
  assert.equal(await isReachable('u', 204, { waitMs: 10000, get: get([new Error('no'), 530, 204]) }), true);
  assert.equal(await isReachable('u', 204, { waitMs: 50, get: async () => 530 }), false);
});

test('tunnel: startup options', () => {
  assert.deepEqual(parseOptions([]), { help: undefined, port: undefined, tunnel: undefined });
  assert.deepEqual(parseOptions(['--port', '4000', '--tunnel']), { help: undefined, port: 4000, tunnel: true });
  assert.equal(parseOptions(['--no-tunnel']).tunnel, false);
  for (const bad of [['--port', 'x'], ['--port', '70000'], ['--tunnel', '--no-tunnel'], ['--nope']]) {
    assert.throws(() => parseOptions(bad), undefined, bad.join(' '));
  }
});

test('tunnel: only asks for what is missing, warns first, and defaults to no', async () => {
  const run = async (options, answers) => {
    const said = [];
    const result = await completeOptions(options, {
      ask: async question => { said.push(question); return answers.shift(); }, print: text => said.push(text),
    });
    assert.equal(answers.length, 0);
    return { result, said: said.join('\n') };
  };
  assert.deepEqual((await run({}, ['', ''])).result, { port: 3000, tunnel: false });
  const yes = await run({}, ['nope', '99999', '4000', 'Yes']);
  assert.deepEqual(yes.result, { port: 4000, tunnel: true });
  assert.match(yes.said, /forwards to Frag on\s+this machine[\s\S]*Open a tunnel/, 'warned before being asked');
  assert.deepEqual((await run({ port: 5000 }, ['n'])).result, { port: 5000, tunnel: false });
  assert.equal((await run({ port: 5000, tunnel: true }, [])).said, '');
  assert.deepEqual(await completeOptions({}), { port: 3000, tunnel: false }, 'no terminal: nothing to ask');
});

test('tunnel: payloads use it, only the leak routes are exposed, and it closes with the server', { skip }, async () => {
  const command = fake('served', WORKING);
  const env = { ...process.env, FRAG_CLOUDFLARED: command, FRAG_SETTLE_MS: '200', FRAG_TUNNEL_CHECK_MS: '0' };
  const cli = path.join(ROOT, 'bin', 'frag.js');
  const server = spawn(process.execPath, [cli, 'serve', '--port', '0', '--bind', '127.0.0.1', '--tunnel'], { env });
  const ready = JSON.parse((await once(server.stdout, 'data'))[0]);
  assert.equal(ready.tunnel, URL);
  assert.equal(ready.tunnelReachable, false, 'the stand-in goes nowhere, and serve says so');
  const { pid, args } = ran(command);
  const inside = args[args.length - 1]; // what the tunnel forwards to
  assert.notEqual(inside, ready.url);

  const out = path.join(dir, 'p.html');
  const run = async (...rest) => {
    const child = spawn(process.execPath, [cli, ...rest, '--server', ready.url], { env });
    let text = '';
    child.stdout.on('data', d => { text += d; });
    await once(child, 'close');
    return JSON.parse(text);
  };
  assert.equal((await run('status')).tunnel, URL);
  const secret = '3f8a1c9e0b2d4f6a8c1e3b5d7f9a0c2e4b6d8f0a';
  assert.equal((await run('payload', '--selector', 'input', '--length', '40', '--out', out)).collector, URL);
  const css = fs.readFileSync(out, 'utf8');
  assert.ok(css.includes(`url(${URL}/s/00)`) && !css.includes('127.'));
  assert.equal((await run('payload', '--selector', 'input', '--length', '40', '--out', out, '--collector', 'http://x.test')).collector,
    'http://x.test', 'an explicit collector wins');

  await Promise.all(leak(parsePayload(css), secret).requests.map(async ({ path: route }) => {
    const res = await fetch(`${inside}/${route}`);
    assert.equal(res.status, 200, route);
    assert.equal(res.headers.get('cache-control'), 'no-store');
    await res.arrayBuffer();
  }));
  assert.equal((await run('token', '--wait', '20')).token, secret, 'what arrives through it is collected');

  for (const route of ['/', '/index.html', '/payload.js', '/config', '/api/token', '/api/collector', '/api/recon',
    '/api/blind/tokens', '/api/reset', '/api/blind/reset', '/graphics/frag.png', '/%zz']) {
    const res = await fetch(inside + route);
    assert.ok([400, 404].includes(res.status), `${route}: ${res.status}`);
    assert.equal(await res.text(), '', `${route} says nothing`);
  }
  for (const route of ['/api/config', '/api/blind', '/api/blind/one-shot']) {
    assert.equal((await fetch(inside + route, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' })).status, 404);
  }
  assert.equal((await run('token')).token, secret, 'and none of that reset anything');

  server.kill('SIGTERM');
  await once(server, 'exit');
  assert.ok(await gone(pid), 'the tunnel is closed with the server');
});

test('tunnel: when cloudflared dies, payloads go back to the local address', { skip }, async () => {
  const command = fake('dies', WORKING);
  const cli = path.join(ROOT, 'bin', 'frag.js');
  const server = spawn(process.execPath, [cli, 'serve', '--port', '0', '--bind', '127.0.0.1', '--tunnel'],
    { env: { ...process.env, FRAG_CLOUDFLARED: command, FRAG_TUNNEL_CHECK_MS: '0' } });
  const ready = JSON.parse((await once(server.stdout, 'data'))[0]);
  const collector = async () => (await (await fetch(ready.url + '/api/collector')).json()).tunnel;
  assert.equal(await collector(), URL);
  process.kill(ran(command).pid);
  for (let i = 0; i < 100 && await collector(); i++) await new Promise(r => setTimeout(r, 20));
  assert.equal(await collector(), null);
  server.kill();
  await once(server, 'exit');
});

test('tunnel: serve --tunnel fails rather than going without', async () => {
  const child = spawn(process.execPath, [path.join(ROOT, 'bin', 'frag.js'), 'serve', '--port', '0', '--tunnel'],
    { env: { ...process.env, FRAG_CLOUDFLARED: path.join(dir, 'missing') } });
  let err = '';
  child.stderr.on('data', d => { err += d; });
  const [code] = await once(child, 'close');
  assert.equal(code, 1);
  assert.match(JSON.parse(err).error, /no tunnel: cloudflared is not installed/);
});
