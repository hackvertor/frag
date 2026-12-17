'use strict';

// Which requests a payload can send, shared by the targeted (server.js) and
// blind (lib/blind-server.js) collectors.
//
// Routes accept any chunk-like path segment (a "/" in a chunk arrives as %2F,
// which Express decodes); these then check the decoded chunk against the active
// plan (see probePlan in public/payload.js), so only what the payload can send
// is recorded, which also bounds memory.

const { ANCHOR_LENGTH } = require('../public/payload');

// Path-to-regexp pattern for a chunk of min..max chars (each up to 3 raw
// chars when percent-encoded).
const chunkRoute = (min, max) => `[\\w+=%-]{${min},${max * 3}}`;

const inAlphabet = (chunk, alphabet, length) =>
  chunk.length === length && [...chunk].every(c => alphabet.includes(c));

const validWindow = (plan, chunk) => inAlphabet(chunk, plan.base.alphabet, plan.base.k);
const validGroup = (plan, id) => {
  const n = parseInt(id, 36);
  return n.toString(36) === id && plan.levels.some(l => n >= l.offset && n < l.offset + l.groups);
};
// One char of an anchor: its position, then the char.
const validAnchor = (plan, chunk) =>
  Number(chunk[0]) < ANCHOR_LENGTH && inAlphabet(chunk.slice(1), plan.cs.fold, 1);
// Both chars of an anchor (a URL param's possible ends and starts).
const validPair = (plan, chunk) => inAlphabet(chunk, plan.cs.fold, ANCHOR_LENGTH);

module.exports = { chunkRoute, validWindow, validGroup, validAnchor, validPair };
