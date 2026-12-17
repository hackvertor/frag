'use strict';

// What to start the server with, from `npm start`'s arguments and, at a
// terminal, by asking for whatever they leave out.

const readline = require('node:readline/promises');
const { parseArgs } = require('node:util');

const DEFAULT_PORT = 3000;

const USAGE = `Usage: npm start -- [options]   (or: node server.js [options])

  --port N      Port to listen on (default ${DEFAULT_PORT})
  --tunnel      Open a Cloudflare quick tunnel so that pages on other networks can
                reach Frag. It forwards requests from the internet to this machine.
  --no-tunnel   Don't, and don't ask

At a terminal, Frag asks about anything not given here.`;

const TUNNEL_WARNING = `
Payloads can only send what they find to an address the target's browser can
reach. If that browser is on another network, Frag can open a Cloudflare quick
tunnel and use its address in the CSS.

  This gives your machine a temporary public address. Anyone who has it,
  including the target, can send requests that Cloudflare forwards to Frag on
  this machine, until you stop Frag. Only the requests payloads make are
  accepted: this UI and the extracted tokens are not reachable through it.
`;

function parsePort(text) {
  const port = Number(text);
  return /^\d+$/.test(text) && port <= 65535 ? port : null;
}

function parseOptions(args) {
  const { values } = parseArgs({ args, options: {
    port: { type: 'string' }, tunnel: { type: 'boolean' }, 'no-tunnel': { type: 'boolean' }, help: { type: 'boolean', short: 'h' },
  } });
  if (values.tunnel && values['no-tunnel']) throw new Error('use either --tunnel or --no-tunnel');
  const port = values.port === undefined ? undefined : parsePort(values.port);
  if (port === null) throw new Error('--port must be a whole number from 0 to 65535');
  return { help: values.help, port, tunnel: values['no-tunnel'] ? false : values.tunnel };
}

// Fill in what's missing with `ask(question)`, or with defaults without one.
async function completeOptions({ port, tunnel }, { ask, print } = {}) {
  while (port === undefined) {
    const answer = ask ? (await ask(`Port to listen on [${DEFAULT_PORT}]: `)).trim() : '';
    port = answer ? parsePort(answer) ?? undefined : DEFAULT_PORT;
    if (port === undefined) print('Enter a number from 0 to 65535.');
  }
  if (tunnel === undefined && ask) {
    print(TUNNEL_WARNING);
    tunnel = /^y(es)?$/i.test((await ask('Open a tunnel to this machine? [y/N]: ')).trim());
  }
  return { port, tunnel: Boolean(tunnel) };
}

async function askAtTerminal(options) {
  if (!process.stdin.isTTY || !process.stdout.isTTY) return completeOptions(options);
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  // Ctrl-C at a question means don't start, on every version of Node.
  rl.once('SIGINT', () => { console.log(); process.exit(130); });
  try {
    return await completeOptions(options, { ask: q => rl.question(q), print: console.log });
  } finally {
    rl.close();
  }
}

module.exports = { USAGE, DEFAULT_PORT, parseOptions, completeOptions, askAtTerminal };
