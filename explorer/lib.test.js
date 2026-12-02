const test = require('node:test');
const assert = require('node:assert');
const L = require('./lib');

const exp = (v, block, tx, writes = 1) => ({ h: L.valueHash(v), block, tx, writes });
const doc = (v, block, tx, gen = 1) => ({ h: L.valueHash(v), ver: [block, tx], gen });
const base = () => ({
  expected: new Map([['a', exp({ x: 1, y: 2 }, 5, 0)], ['b', exp({ x: 2 }, 6, 1)]]),
  docs: new Map([['a', doc({ y: 2, x: 1 }, 5, 0)], ['b', doc({ x: 2 }, 6, 1)], ['_design/i', { gen: 1 }]]),
});
const run = ({ expected, docs }, upTo = 10, ever = new Map([...expected.keys()].map((k) => [k, 1]))) => L.compareCopy(expected, ever, docs, upTo);

test('a clean copy matches, whatever the field order', () => {
  assert.deepEqual(run(base()), { match: 2, behind: 0, bad: [], traces: [] });
});
test('edited value', () => {
  const s = base(); s.docs.set('a', doc({ x: 9, y: 2 }, 5, 0, 2));
  assert.deepEqual(run(s).bad, [{ key: 'a', kind: 'edited' }]);
});
test('same value but forged or missing version', () => {
  const s = base(); s.docs.set('a', doc({ x: 1, y: 2 }, 999, 0)); s.docs.get('b').ver = null;
  assert.equal(run(s).bad.length, 2);
});
test('deleted and injected', () => {
  const s = base(); s.docs.set('a', { deleted: true, gen: 2 }); s.docs.set('evil', doc({}, 5, 0));
  assert.deepEqual(run(s).bad, [{ key: 'a', kind: 'deleted' }, { key: 'evil', kind: 'injected' }]);
});
test('edited then restored leaves a trace, but is not an active problem', () => {
  const s = base(); s.docs.get('a').gen = 4;
  const r = run(s);
  assert.equal(r.bad.length, 0);
  assert.deepEqual(r.traces, [{ key: 'a', revisions: 4, writes: 1 }]);
});
test('injected then removed leaves a trace', () => {
  const s = base(); s.docs.set('evil', { deleted: true, gen: 2 });
  assert.deepEqual(run(s).traces, [{ key: 'evil', revisions: 2, writes: 0 }]);
});
test('a copy that is only behind is not reported as tampered', () => {
  const s = base(); s.docs.delete('b');
  assert.deepEqual(run(s, 5), { match: 1, behind: 1, bad: [], traces: [] });
});
test('~version decoding', () => {
  assert.deepEqual(L.decodeVersion('CgQBNgEF'), [54, 5]);
  assert.deepEqual(L.decodeVersion('CgQCCwYA'), [2822, 0]);
  assert.equal(L.decodeVersion(''), null);
});
test('log file: altered, removed, gap and not-yet-shipped lines', () => {
  const led = { 's-000001': L.sha256('one'), 's-000002': L.sha256('two'), 's-000004': L.sha256('four') };
  const f = (lines) => L.compareFile(lines, 's', 4, (id) => led[id]);
  assert.deepEqual(f(['one', 'HACK', 'x', 'four', 'five']), { lines: 5, onLedger: 4, ok: 2, altered: [2], removed: [], gaps: [3], pending: 1 });
  assert.deepEqual(f(['one', 'two']).removed, [4]);
});
