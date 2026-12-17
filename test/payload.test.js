'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const P = require('../public/payload');
const B = require('../public/blind');
const { parsePayload, grams, leak, ruleCount } = require('./helpers');

test('compact property names are valid, unique and separate from anchors', () => {
  const names = new Set();
  for (let i = 0; i < 8 * 16 ** 4; i++) {
    const name = P.shortName(i);
    assert.match(name, /^[a-zA-Z0-9_]+$/);
    assert.ok(!names.has(name), name);
    names.add(name);
  }
  assert.equal(P.shortName(26), 'A');
  assert.equal(P.shortName(52), '0');
  assert.equal(P.shortName(62), '_');
  assert.equal(P.shortName(63), 'aa');
  assert.equal(P.shortName(16 ** 4 - 1).length, 3);
  const reconNames = new Set(B.reconPayload().rules.map(r => r.prop));
  const extract = B.extractPayload([{ id: 0, kind: 'a', name: 'code', host: 'self', windowSize: 4 }]);
  for (const r of extract.rules) assert.ok(!reconNames.has(r.prop), `recon collision: ${r.prop}`);
});

test('attribute serialization chooses compact identifiers without changing values', () => {
  for (const value of ['abcd', 'a01f', '_token', 'csrf-token', '-token', '--token']) assert.equal(P.attributeValue(value), value);
  for (const value of ['0123', '1abc', '-1', 'a & b', '', '\u00e9', '\ud83d\udd11']) {
    assert.equal(P.attributeValue(value), JSON.stringify(value));
  }
  for (const [value, escaped] of [['ab&', 'ab\\&'], ['a+b', 'a\\+b'], ['a/b', 'a\\/b'], ['-', '\\-'], ['"', '\\"']]) {
    assert.equal(P.attributeValue(value), escaped);
  }
  assert.equal(P.attributeValue('"\\\n\r\f'), '"\\"\\\\\\a \\d \\c "');
  for (const context of ['"\\', '\n\r', 'a&']) {
    const css = P.generateCSS({ selector: 'a', attribute: 'href', tag: 'a',
      startContext: context, endContext: context, windowSize: 3 }, 'http://frag.test');
    const { data } = leak(parsePayload(css), context + 'abcdef01' + context);
    assert.deepEqual(data.starts, ['ab']);
    assert.deepEqual(data.ends, ['01']);
  }
});

test('collector shortening preserves the port and leaves other origins intact', () => {
  for (const host of ['127.0.0.1', '127.1']) {
    assert.equal(P.collectorURL(`http://${host}:3000`), 'http://127.1:3000');
  }
  assert.equal(P.collectorURL('http://127.0.0.1'), 'http://127.1');
  assert.equal(new URL(P.collectorURL('http://127.0.0.1:3000')).host, '127.0.0.1:3000');
  for (const url of ['http://localhost', 'http://localhost:3000', 'https://localhost:3000', 'https://127.0.0.1', 'http://[::1]:3000',
    'http://localhost.example:3000', 'http://1.2.3.4.example', 'http://1.2.3.4', 'https://10.0.0.5', 'https://frag.test']) {
    assert.equal(P.collectorURL(url), url);
  }
  // Any IPv4 collector gets its shortest spelling, which must be the same address.
  for (const [host, short] of [['127.0.0.10', '127.10'], ['10.0.0.5', '10.5'], ['10.0.1.5', '10.261'],
    ['192.168.1.10', '3232235786'], ['203.0.113.55', '203.28983'], ['198.51.100.7', '3325256711'], ['255.255.255.255', '4294967295']]) {
    const url = `http://${host}:3000/x`;
    assert.equal(P.collectorURL(url), `http://${short}:3000/x`);
    assert.equal(new URL(P.collectorURL(url)).href, url);
  }
  // Without its scheme a URL takes the page's.
  for (const [server, relative] of [['http://127.0.0.1:3000', '//127.1:3000'], ['https://frag.test', '//frag.test'],
    ['https://10.0.0.5', '//10.0.0.5'], ['http://localhost:3000', '//localhost:3000']]) {
    assert.equal(P.schemeRelative(server), relative);
    assert.equal(new URL(P.schemeRelative(server), server).origin, new URL(server).origin);
  }
  const cfg = { selector: 'a', attribute: 'href', tag: 'a', windowSize: 3,
    useStartsWith: true, useEndsWith: true };
  for (const css of [P.generateCSS(cfg, 'http://127.0.0.1:3000'),
    B.generateReconCSS({ targets: ['input'] }, 'http://127.0.0.1:3000'),
    B.generateBlindCSS([{ id: 0, kind: 'input', name: 'csrf', host: 'form', windowSize: 3 }], 'http://127.0.0.1:3000')]) {
    assert.ok(css.includes('url(http://127.1:3000/'));
    assert.ok(!css.includes('localhost'));
  }
});

test('every long window is in exactly one group, and groups are evenly filled', () => {
  for (const [cfg, sizes] of [
    [{ charset: 'hex', windowSize: 4 }, [16 ** 4]], [{ charset: 'hex', windowSize: 3 }, []],
    [{ charset: 'alnum' }, [36 ** 3]], [{ charset: 'alnum', exact: true }, [62 ** 3]],
    [{ charset: 'base64', exact: true }, [65 ** 3]], [{ charset: 'auto' }, [41 ** 3, 16 ** 4]],
  ]) {
    const plan = P.probePlan(cfg);
    const probes = P.windowProbes(plan);
    const paths = probes.map(p => p.path);
    assert.equal(new Set(paths).size, paths.length, 'paths are unique');
    assert.deepEqual(plan.levels.map(l => l.alphabet.length ** l.k), sizes);
    const base = plan.base.alphabet.length ** plan.base.k;
    assert.equal(probes.slice(base).reduce((n, p) => n + p.tests.length, 0), sizes.reduce((a, b) => a + b, 0));
    for (const { tests, path } of probes.slice(base)) {
      const id = parseInt(path.slice(2), 36);
      const level = plan.levels.find(l => id >= l.offset && id < l.offset + l.groups);
      for (const [, w] of tests) assert.equal(P.groupOf(w, level), id);
      assert.ok(tests.length <= 5 * (level.alphabet.length ** level.k / level.groups), `group of ${tests.length}`);
    }
  }
});

test('sparse backgrounds include exactly the matched probes, or just none', () => {
  for (const windowSize of [3, 4]) {
    const css = P.generateCSS({ selector: 'a', attribute: 'href', tag: 'a', windowSize,
      useStartsWith: true, useEndsWith: true }, 'http://frag.test');
    const rules = parsePayload(css);
    for (const value of ['!', '0123456789abcdefabcd']) {
      const props = new Map();
      const matches = { '*=': v => value.includes(v), '^=': v => value.startsWith(v), '$=': v => value.endsWith(v) };
      for (const r of rules) {
        if (r.tests.some(t => matches[t.op](t.value))) props.set(r.prop, `url(http://frag.test/${r.path}),`);
      }
      const actual = new Set();
      for (const [, background] of css.matchAll(/background:([^;}]+)/g)) {
        const resolved = background.replace(/var\(--([\w-]+),\)/g, (_, name) => props.get(name) || '');
        assert.match(resolved, /^(?:url\([^)]*\),)*none$/);
        if (value === '!') assert.equal(resolved, 'none');
        for (const [, path] of resolved.matchAll(/url\(http:\/\/frag.test\/([^)]*)\)/g)) actual.add(path);
      }
      const [level] = P.probePlan({ windowSize }).levels;
      const groups = level ? [...grams(value, 4)].map(w => `g/${P.groupOf(w, level).toString(36)}`) : [];
      const expected = value === '!' ? [] : [...grams(value, 3), ...groups, 's/00', 's/11', 'e/0c', 'e/1d'];
      assert.deepEqual(actual, new Set(expected));
    }
  }
});

test('charsets: alphabets, helpers and window sizes', () => {
  assert.deepEqual(Object.keys(P.CHARSETS), ['hex', 'alnum', 'base64', 'base64url']);
  assert.equal(P.CHARSETS.alnum.fold.length, 36);
  assert.equal(P.CHARSETS.base64.fold.length, 39);
  assert.equal(P.CHARSETS.base64url.fold.length, 38);
  assert.equal(P.charsetOf('nope'), P.CHARSETS.hex);
  assert.equal(P.charsetOf('__proto__'), P.CHARSETS.hex);
  assert.equal(P.charsetName(undefined), 'hex');
  assert.equal(P.windowSizeFor('hex', 3), 3);
  assert.equal(P.windowSizeFor('hex', 'x'), 4);
  assert.equal(P.windowSizeFor('alnum', 4), 3, 'non-hex charsets only offer 3-char windows');
  assert.deepEqual([...P.windowsIn('Token=AB/', P.alphabetOf(P.CHARSETS.base64), 3)],
    ['Tok', 'oke', 'ken', 'en=', 'n=A', '=AB', 'AB/']);
  assert.deepEqual([...P.windowsIn('callback?x', P.HEX, 3)], ['bac']);
  assert.equal(P.pathChunk('a/b/'), 'a%2Fb%2F');
  assert.equal(P.attributeTest('href', '*=', 'abc', true), '[href*=abc i]');
  assert.equal(P.attributeTest('href', '*=', '0ab', true), '[href*="0ab"i]');
  assert.equal(P.attributeTest('href', '*=', 'aB', false), '[href*=aB]');
  assert.equal(P.attributeTest('href', '*=', '123', true), '[href*="123"]');
  assert.equal(P.attributeTest('href', '*=', '+/=', true), '[href*="+/="]');
  assert.equal(P.attributeTest('href', '*=', '-_9', true), '[href*=-_9]');
});

test('non-hex payloads: pairs with their case, windows without unless exact, encoded slashes', () => {
  const cfg = { selector: 'a', attribute: 'href', tag: 'a', windowSize: 3, charset: 'base64',
    useStartsWith: true, useEndsWith: true };
  for (const exact of [false, true]) {
    const css = P.generateCSS({ ...cfg, exact }, 'http://frag.test');
    const rules = parsePayload(css);
    assert.equal(rules.length, ruleCount({ ...cfg, exact }));
    for (const r of rules) {
      const caseless = r.t === 's' || r.t === 'e' || (r.t === 'g' && !exact);
      for (const t of r.tests) assert.equal(t.ci, caseless && /[a-z]/i.test(t.value), `${r.path} ${t.value}`);
    }
    const count = t => rules.filter(r => r.t === t).reduce((n, r) => n + r.tests.length, 0);
    assert.equal(count('w'), 65 ** 2);
    assert.equal(count('g'), exact ? 65 ** 3 : 39 ** 3);
    assert.ok(css.includes('&[href*=a\\/]{--') && css.includes('url(http://frag.test/a%2F),'), 'slashes are sent as %2F');
    assert.ok(css.includes('&[href*=aB]{--') && css.includes('url(http://frag.test/aB),'));
    assert.equal(css.includes('[href*=aBc]'), exact);
    assert.equal(css.includes('[href*=abc i]'), !exact);
  }
  // `exact` means nothing for hex.
  const hex = { ...cfg, charset: 'hex', windowSize: 4 };
  assert.equal(P.generateCSS({ ...hex, exact: true }, 'http://frag.test'), P.generateCSS(hex, 'http://frag.test'));
});

test('non-hex requests are exactly those for the value', () => {
  const cfg = { selector: 'a', attribute: 'href', tag: 'a', windowSize: 3, charset: 'alnum',
    useStartsWith: true, useEndsWith: true };
  for (const exact of [false, true]) {
    const { requests } = leak(parsePayload(P.generateCSS({ ...cfg, exact }, 'http://frag.test')), 'Ab3dE');
    const [level] = P.probePlan({ ...cfg, exact }).levels;
    const groups = ['Ab3', 'b3d', '3dE'].map(w => `g/${P.groupOf(exact ? w : w.toLowerCase(), level).toString(36)}`);
    assert.deepEqual(new Set(requests.map(q => q.path)),
      new Set(['s/0a', 's/1b', 'Ab', 'b3', '3d', 'dE', ...groups, 'e/0d', 'e/1e']));
  }
});
