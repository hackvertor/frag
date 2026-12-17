'use strict';

// Blind mode, end to end without a browser: build the real recon/extract rule
// data from public/blind.js, work out which requests it triggers on a model
// page (test/blind-helpers.js), then run the server's recon parsing and the
// unknown-length solver on them. Runs are seeded (FRAG_SEED=<n>).

const test = require('node:test');
const assert = require('node:assert/strict');

const B = require('../public/blind');
const P = require('../public/payload');
const { stitch } = require('../lib/stitch');
const { SEED, rng } = require('./helpers');
const { el, page, requests, reconHits, fieldData } = require('./blind-helpers');

const recon = doc => B.fieldsFromRecon(reconHits(requests(doc, B.reconPayload())));
const WHOLE = new Set(['input', 'meta', 'data']);

function extractOne(doc, field) {
  const payload = B.extractPayload([{ id: 0, ...field }]);
  const data = fieldData(requests(doc, payload)).get(0);
  return data ? solve(data, field) : null;
}

const solve = (data, field) => stitch(data, { ...field, whole: WHOLE.has(field.kind) });

// Random tokens and junk in a charset (base64 padding only ends a value).
const charsOf = charset => P.alphabetOf(P.charsetOf(charset)).replace(charset === 'base64' ? '=' : '', '');
const CASED = ['alnum', 'base64', 'base64url'];

const listed = (res, secret) => Boolean(res) && (res.candidates || [res.token]).includes(secret);
const single = (res, secret) => Boolean(res) && !res.candidates && res.token === secret;

// --- recon -------------------------------------------------------------------

test('recon finds wordlist fields, their hosts and their charsets', () => {
  const hex40 = rng(SEED + 100).hex(40);
  const shown = el('form', {});
  const hiddenForm = el('form', {}, { rendered: false });
  const doc = page([
    shown,
    el('input', { type: 'hidden', name: 'Csrf_Token', value: hex40 }, { form: shown }),
    el('input', { type: 'hidden', name: '_wpnonce', value: 'a1b2-x9' }, { form: shown }),
    el('input', { type: 'hidden', name: 'lang', value: 'en' }, { form: shown }),
    // Not a direct child of a form: needs the html host.
    el('input', { type: 'hidden', name: 'authenticity_token', value: 'aGVsbG8=' }),
    // Its form doesn't render, so it can't host either.
    hiddenForm,
    el('input', { type: 'hidden', name: 'nonce', value: 'deadbeef' }, { form: hiddenForm }),
    el('meta', { name: 'csrf-token', content: hex40 }),
    el('meta', { name: 'csrf-param', content: 'authenticity_token' }),
    el('meta', { name: 'viewport', content: 'width=device-width' }),
    el('meta', { name: 'nonce', content: 'two words' }),
    el('a', { href: `https://x.test/cb?state=zz&code=${hex40}&op=1` }),
    el('form', { action: `/login?TOKEN=${hex40}` }),
    el('div', { 'data-api-key': hex40 }),
    el('input', { type: 'hidden', 'data-nonce': 'ABCDEF' }),
  ]);

  const { fields, unlistedInputs } = recon(doc);
  // Grouped by kind, in wordlist order.
  assert.deepEqual(fields, [
    { kind: 'input', name: 'csrf_token', host: 'form', charset: 'hex' },
    { kind: 'input', name: 'authenticity_token', host: 'html', charset: 'base64' },
    { kind: 'input', name: 'nonce', host: 'html', charset: 'hex' },
    { kind: 'input', name: '_wpnonce', host: 'form', charset: 'base64url' },
    { kind: 'meta', name: 'csrf-token', host: 'self', charset: 'hex' },
    { kind: 'meta', name: 'csrf-param', host: 'self', charset: 'base64url' },
    { kind: 'meta', name: 'nonce', host: 'self', charset: false },
    { kind: 'form', name: 'token', host: 'self', charset: null },
    { kind: 'a', name: 'code', host: 'self', charset: null },
    { kind: 'a', name: 'state', host: 'self', charset: null },
    { kind: 'data', name: 'data-api-key', host: 'self', charset: 'hex' },
    { kind: 'data', name: 'data-nonce', host: 'html', charset: 'alnum' },
  ]);
  assert.equal(unlistedInputs, true, '"lang" is not in the wordlist');
});

test('recon tells each charset apart for inputs, meta and data attributes', () => {
  const values = {
    hex: '0123456789abcdef',
    alnum: 'aZ09bY18cX27',
    base64: 'aZ+09/bY==',
    base64url: 'aZ-09_bY',
  };
  for (const [charset, value] of Object.entries(values)) {
    const form = el('form', {});
    const doc = page([
      form,
      el('input', { type: 'hidden', name: 'csrf', value }, { form }),
      el('meta', { name: 'csrf-token', content: value }),
      el('div', { 'data-token': value }),
    ]);
    assert.deepEqual(recon(doc).fields.map(f => f.charset), [charset, charset, charset], `${charset}: ${value}`);
  }
  // Uppercase A-F makes it alphanumeric rather than lowercase hex.
  const doc = page([el('meta', { name: 'csrf-token', content: 'DEADBEEF' })]);
  assert.equal(recon(doc).fields[0].charset, 'alnum');
});

test('recon with no matching fields reports nothing', () => {
  const doc = page([el('input', { type: 'text', name: 'q', value: 'hello' }), el('a', { href: '/about' })]);
  assert.deepEqual(recon(doc), { fields: [], unlistedInputs: false });
});

test('recon only probes the chosen targets', () => {
  const payload = B.reconPayload({ targets: ['meta'] });
  assert.ok(payload.rules.length > 0);
  assert.ok(payload.rules.every(r => /^r\/m/.test(r.path)), 'only meta probes');
  assert.equal(payload.displayMeta, true);
});

test('wordlists are URL-safe and recon fits on its hosts', () => {
  for (const list of [B.INPUT_NAMES, B.META_NAMES, B.URL_PARAMS, B.DATA_ATTRS]) {
    for (const w of list) assert.match(w, /^[\w-]+$/);
    assert.equal(new Set(list).size, list.length, 'no duplicates');
  }
  for (const w of B.DATA_ATTRS) assert.ok(w.startsWith('data-'), w);
});

// --- rendering -----------------------------------------------------------------

test('rendered CSS has exactly one declaration per rule, with the expected selectors', () => {
  const reconData = B.reconPayload();
  const css = B.render(reconData, 'http://frag.test');
  assert.equal(css.match(/\{--[\w-]+:url\(/g).length, reconData.rules.length);
  assert.ok(css.startsWith('<style>head,meta{display:block}'));
  assert.ok(css.includes('html:has(input[name=csrf i]){--r-a:url(http://frag.test/r/i/csrf),}'));
  assert.ok(css.includes('form:has(>input[name=csrf i]){--r-b:url(http://frag.test/r/if/csrf),}'));
  assert.ok(css.includes('input:is([value]:not([value=""],[value*=g i],'));
  assert.ok(css.includes('html:has(&[name=csrf i]){--'));
  assert.ok(css.includes('a:is([href*="?token="i],[href*="&token="i]){'));
  assert.ok(css.includes('meta:is([name=csrf-token i][content]){--'));

  const fields = [
    { id: 0, kind: 'input', name: 'csrf', host: 'form', windowSize: 3 },
    { id: 1, kind: 'input', name: 'nonce', host: 'form', windowSize: 3 },
    { id: 2, kind: 'a', name: 'code', host: 'self', windowSize: 3 },
  ];
  const extract = B.extractPayload(fields);
  const out = B.generateBlindCSS(fields, 'http://frag.test');
  assert.equal(out.match(/\{--[\w-]+:url\(/g).length, extract.rules.length);
  assert.ok(out.includes('input:is([name=csrf i]){form:has(>&[value^="0"]){--s0_0-:url(http://frag.test/0/s/00),}'));
  // Every way of writing a param's start shares one rule, as does everything
  // that can come before its second char; single tests need no :is().
  assert.ok(out.includes('a:is([href*=code\\= i]){&:is([href*="?code=0"i],[href*="&code=0"i]){--s0_2-:url(http://frag.test/2/s/00),}'));
  assert.ok(out.includes('&:is([href*="?code=0b"i],[href*="&code=0b"i],[href*="?code=1b"i],'));
  assert.ok(out.includes('&[href*=ab\\&]{--e2-ab:url(http://frag.test/2/t/ab),}'));
  // Both form fields share one `background` on the form.
  assert.equal(out.match(/(^|\})form\{background:/g).length, 1);
  // Several big fields on one host need its pseudo-elements too.
  const big = B.generateBlindCSS(B.META_NAMES.slice(0, 4)
    .map((name, id) => ({ id, kind: 'meta', name, host: 'self', windowSize: 4 })), 'http://frag.test');
  assert.ok(big.includes('meta::before{content:"";display:inline-block;background:'));
});

test('extract URLs are namespaced by field and carry no duplicate props', () => {
  const extract = B.extractPayload([
    { id: 0, kind: 'input', name: 'csrf', host: 'html', windowSize: 3 },
    { id: 5, kind: 'data', name: 'data-token', host: 'self', windowSize: 3 },
  ]);
  for (const r of extract.rules) assert.match(r.path, /^(0|5)\/((s|e)\/[01][0-9a-f]|[0-9a-f]{3})$/);
  const windowProps = extract.rules.filter(r => /^\d+\/[0-9a-f]{3}$/.test(r.path)).map(r => r.prop);
  assert.equal(new Set(windowProps).size, windowProps.length);
});

test('one-shot rejects a combined host that exceeds its layer capacity', () => {
  const cfg = { targets: ['input'] };
  const fields = B.oneShotFields(cfg);
  const many = Array.from({ length: 6 }, (_, i) => ({ ...fields[0], id: i }));
  assert.throws(() => B.oneShotPayload(many, cfg),
    /one-shot host html needs \d+ layers \(limit 75000\)/);
});

test('non-hex extract payloads: pairs with their case, encoded slashes and valid, unique props', () => {
  const extract = B.extractPayload([
    { id: 0, kind: 'a', name: 'code', host: 'self', windowSize: 3, charset: 'base64' },
    { id: 1, kind: 'input', name: 'csrf', host: 'form', windowSize: 3, charset: 'alnum', exact: true },
  ]);
  const paths = extract.rules.map(r => r.path);
  for (const path of ['0/aB', '0/%2FA', '0/12', '0/g/0', '0/s/0%2F', '0/t/%2F%2F', '0/r/+=', '1/aB', '1/g/0', '1/e/1z']) {
    assert.ok(paths.includes(path), path);
  }
  assert.ok(!paths.some(p => /^1\/(t|r)\//.test(p)), 'whole values have one start and end');
  const seen = { 0: 0, 1: 0 };
  for (const r of extract.rules) {
    assert.match(r.prop, /^[\w-]+$/, `property name ${r.prop}`);
    assert.match(r.path, /^[01]\/([setrg]\/)?[\w+=%-]+$/);
    // Only the pairs and exact windows are case-sensitive.
    const [, id, type] = r.path.match(/^(\d)\/(?:([setrg])\/)?/);
    const caseless = type !== undefined && !(type === 'g' && id === '1');
    assert.ok(r.test.any.every(t => Boolean(t[3]) === caseless), r.path);
    if (type === 'g') seen[id] += r.test.any.length;
  }
  assert.deepEqual(seen, { 0: 39 ** 3, 1: 62 ** 3 }, 'every window is in a group');
  // Window and group props are never shared.
  const own = extract.rules.filter(r => !/\/[setr]\//.test(r.path)).map(r => r.prop);
  assert.equal(new Set(own).size, own.length);
  const css = B.render(extract, 'http://frag.test');
  assert.equal(css.match(/\{--[\w-]+:url\(/g).length, extract.rules.length);
});

// --- extraction ------------------------------------------------------------------

// Each scenario builds a page with the secret in it and the field recon would
// have reported for it. Lengths are unknown to the solver.
const WHOLE_SCENARIOS = [
  {
    name: 'hidden input, form host',
    field: { kind: 'input', name: 'csrf', host: 'form' },
    doc: (secret, r) => {
      const f = el('form', {});
      return page([
        f,
        el('input', { type: 'hidden', name: 'action', value: 'login' }, { form: f }),
        el('input', { type: 'hidden', name: 'CSRF', value: secret }, { form: f }),
        el('input', { type: 'hidden', name: 'other', value: r.hex(16) }, { form: f }),
      ]);
    },
  },
  {
    name: 'hidden input, html host',
    field: { kind: 'input', name: '_token', host: 'html' },
    doc: (secret, r) => page([
      el('input', { type: 'hidden', name: '_token', value: secret }),
      el('input', { type: 'hidden', name: 'other', value: r.hex(16) }),
    ]),
  },
  {
    name: 'meta',
    field: { kind: 'meta', name: 'csrf-token', host: 'self' },
    doc: (secret, r) => page([
      el('meta', { name: 'csrf-token', content: secret }),
      el('meta', { name: 'build', content: r.hex(12) }),
    ]),
  },
  {
    name: 'data attribute',
    field: { kind: 'data', name: 'data-nonce', host: 'self' },
    doc: (secret, r) => page([el('div', { 'data-nonce': secret, 'data-id': r.hex(8) })]),
  },
];

// 4-char windows usually give one correct answer; when the token repeats a
// substring (e.g. "fffff") the leaked windows can't tell how many times, so
// every fitting length is listed. 3-char windows keep the token listed but
// longer ones are often ambiguous, and very long ones can run out of search
// budget.
const WHOLE_EXPECT = {
  4: { lengths: [6, 64], listed: 1, single: 0.85 },
  3: { lengths: [6, 40], listed: 0.97, single: 0.3 },
};

for (const sc of WHOLE_SCENARIOS) {
  for (const k of [4, 3]) {
    test(`unknown-length extraction: ${sc.name}, ${k}-char windows`, t => {
      const r = rng(SEED + k * 1000 + WHOLE_SCENARIOS.indexOf(sc));
      const { lengths: [min, max], ...expect } = WHOLE_EXPECT[k];
      let runs = 0, listedN = 0, singleN = 0;
      for (let length = min; length <= max; length += 2) {
        const secret = r.hex(length);
        const res = extractOne(sc.doc(secret, r), { ...sc.field, windowSize: k });
        runs++;
        listedN += listed(res, secret);
        singleN += single(res, secret);
      }
      t.diagnostic(`listed ${listedN}/${runs}, single correct guess ${singleN}/${runs}`);
      assert.ok(listedN / runs >= expect.listed, `listed ${listedN}/${runs}`);
      assert.ok(singleN / runs >= expect.single, `single ${singleN}/${runs}`);
    });
  }
}

// Non-hex charsets use 3-char windows over their 36-39 lowercased chars,
// which are about as sparse as hex 4-char windows, plus case pairs.
const CHARSET_WHOLE_EXPECT = { lengths: [6, 64], step: 3, listed: 0.97, single: 0.7 };

const EXACT_WHOLE_EXPECT = { ...CHARSET_WHOLE_EXPECT, listed: 1, single: 0.75 };

for (const sc of WHOLE_SCENARIOS) {
  for (const [charset, exact] of CASED.flatMap(c => [[c, false], [c, true]])) {
    test(`unknown-length extraction: ${sc.name}, ${charset}${exact ? ', exact case' : ''}`, t => {
      const r = rng(SEED + 5000 + CASED.indexOf(charset) * 10 + WHOLE_SCENARIOS.indexOf(sc));
      const { lengths: [min, max], step, ...expect } = exact ? EXACT_WHOLE_EXPECT : CHARSET_WHOLE_EXPECT;
      let runs = 0, listedN = 0, singleN = 0;
      for (let length = min; length <= max; length += step) {
        const secret = r.chars(charsOf(charset), length);
        const res = extractOne(sc.doc(secret, r), { ...sc.field, windowSize: 3, charset, exact });
        runs++;
        listedN += listed(res, secret);
        singleN += single(res, secret);
      }
      t.diagnostic(`listed ${listedN}/${runs}, single correct guess ${singleN}/${runs}`);
      assert.ok(listedN / runs >= expect.listed, `listed ${listedN}/${runs}`);
      assert.ok(singleN / runs >= expect.single, `single ${singleN}/${runs}`);
    });
  }
}

// URL params: the token sits among other params, with random hex junk before
// and after it. Junk can genuinely make two tokens fit the data equally well
// (a chance overlap lets the token's tail swap with a junk param's), in which
// case both are listed. With 3-char windows those overlaps are common, so the
// token is usually listed among a few candidates rather than alone.
const URL_EXPECT = {
  4: { lengths: [8, 64], listed: 0.97, single: 0.6 },
  3: { lengths: [8, 24], listed: 0.75, single: 0 },
};

for (const kind of ['a', 'form']) {
  for (const k of [4, 3]) {
    test(`unknown-length extraction: ${kind} URL param with hex junk, ${k}-char windows`, t => {
      const r = rng(SEED + k * 2000 + kind.length);
      const { lengths: [min, max], ...expect } = URL_EXPECT[k];
      let runs = 0, listedN = 0, singleN = 0;
      for (let length = min; length <= max; length += 4) {
        for (let i = 0; i < 3; i++) {
          const secret = r.hex(length);
          const url = `https://example.com/m/callback/email?state=${r.hex(r.int(4, 20))}` +
            `&token=${secret}&operation=login&x=${r.hex(r.int(4, 40))}`;
          const doc = page([kind === 'a' ? el('a', { href: url }) : el('form', { action: url })]);
          const res = extractOne(doc, { kind, name: 'token', host: 'self', windowSize: k });
          runs++;
          listedN += listed(res, secret);
          singleN += single(res, secret);
        }
      }
      t.diagnostic(`listed ${listedN}/${runs}, single correct guess ${singleN}/${runs}`);
      assert.ok(listedN / runs >= expect.listed, `listed ${listedN}/${runs}`);
      assert.ok(singleN / runs >= expect.single, `single ${singleN}/${runs}`);
    });
  }
}

// With a non-hex charset most of the URL leaks too ("https", "example",
// "callback", ...), but the token is still usually listed.
// The single-guess rate varies a lot between seeds (~25-65%).
const CHARSET_URL_EXPECT = { lengths: [8, 40], listed: 0.85, single: 0.15 };

const EXACT_URL_EXPECT = { ...CHARSET_URL_EXPECT, listed: 0.93, single: 0.5 };

for (const kind of ['a', 'form']) {
  for (const [charset, exact] of CASED.flatMap(c => [[c, false], [c, true]])) {
    test(`unknown-length extraction: ${kind} URL param with ${charset} junk${exact ? ', exact case' : ''}`, t => {
      const r = rng(SEED + 6000 + CASED.indexOf(charset) * 10 + kind.length);
      const { lengths: [min, max], ...expect } = exact ? EXACT_URL_EXPECT : CHARSET_URL_EXPECT;
      const chars = n => r.chars(charsOf(charset), n);
      let runs = 0, listedN = 0, singleN = 0;
      for (let length = min; length <= max; length += 4) {
        for (let i = 0; i < 3; i++) {
          const secret = chars(length);
          const url = `https://example.com/m/callback/email?state=${chars(r.int(4, 20))}` +
            `&token=${secret}&operation=login&x=${chars(r.int(4, 40))}`;
          const doc = page([kind === 'a' ? el('a', { href: url }) : el('form', { action: url })]);
          const res = extractOne(doc, { kind, name: 'token', host: 'self', windowSize: 3, charset, exact });
          runs++;
          listedN += listed(res, secret);
          singleN += single(res, secret);
        }
      }
      t.diagnostic(`listed ${listedN}/${runs}, single correct guess ${singleN}/${runs}`);
      assert.ok(listedN / runs >= expect.listed, `listed ${listedN}/${runs}`);
      assert.ok(singleN / runs >= expect.single, `single ${singleN}/${runs}`);
    });
  }
}

test('URL param that is the last thing in the URL', () => {
  const r = rng(SEED + 3000);
  for (const length of [16, 32, 40]) {
    const secret = r.hex(length);
    const doc = page([el('a', { href: `/reset?user=7&code=${secret}` })]);
    const res = extractOne(doc, { kind: 'a', name: 'code', host: 'self', windowSize: 4 });
    assert.ok(listed(res, secret), `${secret}: ${JSON.stringify(res)}`);
  }
});

test('several fields in one payload, including two in the same form', () => {
  const r = rng(SEED + 3001);
  const secrets = [r.hex(40), r.hex(32), r.hex(40), r.hex(24)];
  const f = el('form', {});
  const doc = page([
    f,
    el('input', { type: 'hidden', name: 'csrf', value: secrets[0] }, { form: f }),
    el('input', { type: 'hidden', name: 'nonce', value: secrets[1] }, { form: f }),
    el('meta', { name: 'csrf-token', content: secrets[2] }),
    el('a', { href: `/verify?code=${secrets[3]}&next=home` }),
  ]);
  const fields = [
    { id: 0, kind: 'input', name: 'csrf', host: 'form', windowSize: 4 },
    { id: 1, kind: 'input', name: 'nonce', host: 'form', windowSize: 4 },
    { id: 2, kind: 'meta', name: 'csrf-token', host: 'self', windowSize: 4 },
    { id: 3, kind: 'a', name: 'code', host: 'self', windowSize: 4 },
  ];
  const data = fieldData(requests(doc, B.extractPayload(fields)));
  for (const field of fields) {
    const res = solve(data.get(field.id), field);
    assert.ok(listed(res, secrets[field.id]), `${field.name}: ${JSON.stringify(res)}`);
  }
});

test('a value that is not pure hex gives no token rather than a wrong one', () => {
  const doc = page([el('meta', { name: 'csrf-token', content: 'deadbeef-cafe-babe-f00d-0123456789ab' })]);
  assert.equal(extractOne(doc, { kind: 'meta', name: 'csrf-token', host: 'self', windowSize: 4 }), null);
});

test('a value outside the chosen charset gives no token rather than a wrong one', () => {
  const doc = page([el('meta', { name: 'csrf-token', content: 'aZ09+bY18/cX27' })]);
  assert.equal(extractOne(doc, { kind: 'meta', name: 'csrf-token', host: 'self', charset: 'base64url' }), null);
  assert.equal(extractOne(doc, { kind: 'meta', name: 'csrf-token', host: 'self', charset: 'base64' }).token,
    'aZ09+bY18/cX27');
});

// --- capacity ----------------------------------------------------------------------

test('fields move to a fallback host when theirs is full, and error when nothing fits', () => {
  const input = (id, options) => ({ id, kind: 'input', name: B.INPUT_NAMES[id], host: 'form', ...options });
  for (const [options, perHost] of [[{ windowSize: 4 }, 9], [{ windowSize: 3 }, 18],
    ...CASED.flatMap(charset => [[{ charset }, 6], [{ charset, exact: true }, 6]])]) {
    const fields = n => Array.from({ length: n }, (_, id) => input(id, options));
    const full = B.assignHosts(fields(2 * perHost)).fields;
    assert.deepEqual(full.map(f => f.host), [...Array(perHost).fill('form'), ...Array(perHost).fill('html')], JSON.stringify(options));
    assert.match(B.assignHosts(fields(2 * perHost + 1)).error, new RegExp(`no room for ${B.INPUT_NAMES[2 * perHost]}`));
    // Recon put it on html because its form doesn't render: never moved to form.
    assert.equal(B.assignHosts([{ ...input(0, options), host: 'html' }]).fields[0].host, 'html');
    // A full host's payload really does fit.
    assert.doesNotThrow(() => B.generateBlindCSS(full, 'http://frag.test'));
  }
  // URL params have more start and end probes.
  for (const charset of CASED) {
    const fields = B.URL_PARAMS.slice(0, 4).map((name, id) => ({ id, kind: 'a', name, host: 'self', charset }));
    assert.doesNotThrow(() => B.generateBlindCSS(B.assignHosts(fields).fields, 'http://frag.test'));
  }
});

test('fields sharing a host are all recovered, in different charsets', () => {
  const r = rng(SEED + 4001);
  const form = el('form', {});
  const fields = [['csrf', 'hex'], ['nonce', 'base64'], ['_token', 'alnum', true]].map(([name, charset, exact], id) =>
    ({ id, kind: 'input', name, host: 'form', windowSize: charset === 'hex' ? 4 : 3, charset, exact,
      secret: r.chars(charsOf(charset), 40) }));
  const doc = page([form, ...fields.map(f => el('input', { type: 'hidden', name: f.name, value: f.secret }, { form }))]);
  const assigned = B.assignHosts(fields).fields;
  assert.ok(assigned.every(f => f.host === 'form'));
  const data = fieldData(requests(doc, B.extractPayload(assigned)));
  for (const f of assigned) assert.ok(listed(solve(data.get(f.id), f), f.secret), f.name);
});

test('one-shot lanes recover any charset, long hex values included', () => {
  const r = rng(SEED + 4002);
  const cfg = { targets: ['input'] };
  const [lane] = B.oneShotFields(cfg);
  const payload = B.extractPayload([lane]);
  let singles = 0;
  const hexes = Array.from({ length: 20 }, () => ['hex', r.hex(40)]);
  for (const [valueCharset, secret] of [...hexes, ...CASED.map(c => [c, r.chars(charsOf(c), 32)])]) {
    const doc = page([el('input', { type: 'hidden', name: 'csrf', value: secret })]);
    const res = stitch(fieldData(requests(doc, payload)).get(0), { ...lane, valueCharset, whole: true });
    assert.ok(listed(res, secret), `${valueCharset} ${secret}: ${JSON.stringify(res)}`);
    if (valueCharset === 'hex') singles += single(res, secret);
  }
  // With 3-char windows alone only about a quarter had a single answer.
  assert.ok(singles >= 17, `single ${singles}/20`);
});

test('payloads too big for one stylesheet are split below Chrome\'s 2^18 rule limit', () => {
  // No selection of fields gets this big, so make up a payload that does.
  const group = { tag: 'a', attrs: [['href']] };
  const rules = Array.from({ length: 260000 }, (_, i) => {
    const test = { any: [['href', '*=', `x${i}`]] };
    return { scope: 'self', match: { ...group, ...test }, group, test, prop: P.shortName(i), path: `0/${i}` };
  });
  const css = B.render({ rules, hosts: [{ scope: 'self', match: { tag: 'a' }, props: ['a'] }] }, 'http://frag.test');
  const sheets = css.split('</style><style>');
  assert.equal(sheets.length, 2);
  for (const sheet of sheets) {
    assert.ok(sheet.match(/\{/g).length <= 250000);
    assert.equal(sheet.match(/\{/g).length, sheet.match(/\}/g).length, 'nesting closes within each sheet');
  }
  assert.ok(sheets[1].startsWith('a:is([href]){&['), 'split field reopens its selector');
  assert.equal(css.match(/\{--[\w-]+:url\(/g).length, rules.length);
});
