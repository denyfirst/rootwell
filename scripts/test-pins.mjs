// Runs check-pins.mjs and pins-issue.mjs against answers of its own, and holds
// versions.yml to what ADR 0117 says of it. Nothing here reaches a network.
//
//   node scripts/test-pins.mjs
import assert from 'node:assert/strict';
import { readPins, readHeld, repository, run } from './check-pins.mjs';
import { keep, title } from './pins-issue.mjs';

// What this repository pins, by name. A pin that is new or gone belongs here,
// so that none leaves the weekly look without somebody saying so.
const real = readPins(repository);
assert.deepEqual(real.map((pin) => pin.name), ['Go', 'github.com/youmark/pkcs8', 'go.etcd.io/bbolt', 'golang.org/x/crypto',
  'golang.org/x/net', 'golang.org/x/term', 'software.sslmate.com/src/go-pkcs12', 'golang.org/x/sys', 'actionlint', 'gosec', 'govulncheck',
  'pebble', 'pebble-challtestsrv', 'staticcheck', 'Public roots']);
readHeld(repository, real, new Date().toISOString().slice(0, 10));

// A small repository, and an upstream where everything is current.
const root = (text) => `-----BEGIN CERTIFICATE-----\n${Buffer.from(text).toString('base64')}\n-----END CERTIFICATE-----\n`;
const roots = (count, from = 0) => Array.from({ length: count }, (_, at) => root(`root ${at + from}`)).join('');
const tree = {
  'go.mod': 'module example.test/m\n\ngo 1.27.5\n\nrequire (\n\texample.test/a v1.2.3\n)\n\nrequire example.test/b v0.0.0-20240726163527-a2c0da244d78 // indirect\n',
  Dockerfile: '# A comment.\nFROM golang:1.27.5-bookworm@sha256:00 AS build\n',
  '.github/workflows/ci.yml': '      # go install example.test/old/cmd/tool@v0.0.1\n        go install example.test/t/v2/cmd/tool@v2.0.0\n        go install ./cmd/own\n',
  '.github/workflows/release.yml': '          GOTOOLCHAIN="${toolchain:?none}" go install example.test/t/v2/cmd/tool@v2.0.0\n',
  'deploy/ca-certificates.crt': roots(60),
  'scripts/pins-held.json': '[]',
};
const files = (changed = {}) => {
  const all = { ...tree, ...changed };
  return {
    read: (path) => all[path] ?? assert.fail(`no file ${path}`),
    list: (path) => Object.keys(all).filter((one) => one.startsWith(`${path}/`)).map((one) => one.slice(path.length + 1)),
  };
};
const asked = [];
const ask = (changed = {}) => ({
  go: async () => changed.go ?? 'go1.27.5\ntime 2026-12-04T21:51:27Z\n',
  module: async (path, version) => {
    asked.push(`${path}@${version}`);
    return JSON.stringify({ Path: path, Version: version, ...changed[path] });
  },
  roots: async () => changed.roots ?? `"PEM"\n${roots(60)}`,
});
const look = async (changedFiles, changedAnswers, today = '2026-12-24', options = []) => {
  const lines = [];
  const errors = [];
  const code = await run({
    files: files(changedFiles), ask: ask(changedAnswers), today, options,
    print: (one) => lines.push(one), complain: (one) => errors.push(one),
  });
  const table = lines.join('\n');
  const state = (name) => new RegExp(`^\\| ${name} \\|.* \\| ([^|]*) \\| ([^|]*) \\|$`, 'm').exec(table)?.slice(1).join(' / ');
  return { code, table, state, errors: errors.join('\n') };
};
const newer = (version) => ({ Update: { Version: version } });

// Everything current, and every pin asked for once, with its own version.
let seen = await look();
assert.equal(seen.code, 0, seen.errors);
assert.equal(seen.table, `| Pinned | Where | Version | Newest | State |
|---|---|---|---|---|
| Go | \`go.mod\` | 1.27.5 | 1.27.5 | current |
| example.test/a | \`go.mod\` | v1.2.3 | v1.2.3 | current |
| example.test/b | \`go.mod\` | v0.0.0-20240726163527-a2c0da244d78 | v0.0.0-20240726163527-a2c0da244d78 | current |
| tool | \`.github/workflows/ci.yml\` | v2.0.0 | v2.0.0 | current |
| Public roots | \`deploy/ca-certificates.crt\` | 60 roots | 60 roots | current |`);
assert.deepEqual(asked, ['example.test/a@v1.2.3', 'example.test/b@v0.0.0-20240726163527-a2c0da244d78', 'example.test/t/v2@v2.0.0']);

// Each kind of pin behind, one at a time.
for (const [answers, name, state] of [
  [{ go: 'go1.28\ntime x\n' }, 'Go', '1.28 / **behind**'],
  [{ 'example.test/a': newer('v1.2.4') }, 'example.test/a', 'v1.2.4 / **behind**'],
  [{ 'example.test/b': newer('v0.1.0') }, 'example.test/b', 'v0.1.0 / **behind**'],
  [{ 'example.test/t/v2': newer('v2.1.0') }, 'tool', 'v2.1.0 / **behind**'],
  [{ 'example.test/a': { Retracted: ['do not | use'] } }, 'example.test/a', 'v1.2.3 / **withdrawn by its author**'],
  [{ 'example.test/a': { Deprecated: 'use | b' } }, 'example.test/a', 'v1.2.3 / **given up by its author**'],
  [{ roots: roots(60, 2) }, 'Public roots', '60 roots / **behind**: Mozilla trusts 2 of them no more, and 2 are missing'],
  [{ roots: roots(59) }, 'Public roots', '59 roots / **behind**: Mozilla trusts 1 of them no more, and 0 are missing'],
  [{ roots: roots(61) }, 'Public roots', '61 roots / **behind**: Mozilla trusts 0 of them no more, and 1 are missing'],
]) {
  seen = await look({}, answers);
  assert.equal(seen.code, 3, name);
  assert.equal(seen.state(name), state);
  assert.equal(seen.table.match(/\*\*/g).length, 2, 'only that one is behind');
}

// The nightly look at the public roots, which ends red when they are old and
// asks about nothing else: what else is behind does not stop a release.
const nightly = (answers, ...options) => look({}, answers, undefined, ['--roots', ...options]);
asked.length = 0;
seen = await nightly({ go: 'go1.28\ntime x\n', 'example.test/a': newer('v1.2.4') });
assert.equal(seen.code, 0);
assert.equal(seen.table.split('\n').length, 3);
assert.equal(seen.state('Public roots'), '60 roots / current');
assert.deepEqual(asked, []);
assert.equal((await nightly({ roots: roots(61) })).code, 3);
assert.equal((await nightly({ roots: roots(59) })).code, 3);
assert.equal((await nightly({ roots: 'try again later' })).code, 1);
seen = await nightly({}, '--all');
assert.equal(seen.code, 1);
assert.match(seen.errors, /no such option/);

// A hold keeps one version back from one newer version until its day.
const hold = {
  pin: 'tool', stays: 'v2.0.0', against: 'v2.1.0', decided: '2026-12-24', again: '2027-01-20', reason: 'It stops.',
};
const holding = (changed, ...more) => ({ 'scripts/pins-held.json': JSON.stringify([{ ...hold, ...changed }, ...more]) });
const behind = { 'example.test/t/v2': newer('v2.1.0') };
for (const [answers, today, code, state] of [
  [behind, '2026-12-24', 0, 'v2.1.0 / held until 2027-01-20'],
  [behind, '2027-01-19', 0, 'v2.1.0 / held until 2027-01-20'],
  [behind, '2027-01-20', 3, 'v2.1.0 / **behind**'],
  [{ 'example.test/t/v2': newer('v2.1.1') }, '2026-12-24', 3, 'v2.1.1 / **behind**'],
  [{ 'example.test/t/v2': { ...newer('v2.1.0'), Retracted: ['x'] } }, '2026-12-24', 3, 'v2.1.0 / **withdrawn by its author**, **behind**'],
]) {
  seen = await look(holding({}), answers, today);
  assert.equal(seen.code, code, state);
  assert.equal(seen.state('tool'), state);
}
seen = await look(holding({}), { ...behind, 'example.test/a': newer('v2.1.0') });
assert.equal(seen.code, 3, 'a hold is for its own pin alone');

// A hold that says less, or lasts longer, than it may is refused.
for (const [held, why] of [
  [holding({ pin: 'other' }), 'not one version this repository pins'],
  [holding({ pin: 'Public roots', stays: '60 roots' }), 'not one version this repository pins'],
  [holding({}, hold), 'not one version this repository pins'],
  [holding({ stays: 'v1.9.0' }), 'it is pinned to v2.0.0 now'],
  [holding({ against: 'v2.0.0' }), 'it names no newer version'],
  [holding({ against: undefined }), 'and nothing else'],
  [holding({ until: 'ever' }), 'and nothing else'],
  [holding({ reason: ' ' }), 'no reason'],
  [holding({ decided: '2026-12-25' }), 'decided is not a day up to today'],
  [holding({ decided: '2026-02-30' }), 'decided is not a day up to today'],
  [holding({ again: '2027-04-04' }), 'within 100 days'],
  [holding({ again: '2026-12-24' }), 'within 100 days'],
  [holding({ again: 'never' }), 'within 100 days'],
  [{ 'scripts/pins-held.json': '{}' }, 'not a list'],
]) {
  seen = await look(held, behind);
  assert.equal(seen.code, 1, why);
  assert.match(seen.errors, new RegExp(why));
  assert.equal(seen.table, '');
}
assert.equal((await look(holding({ again: '2027-04-03' }), behind)).code, 0, 'a hundred days');

// A pin that cannot be read stops the look: nobody would watch it.
const mod = tree['go.mod'];
const ci = '.github/workflows/ci.yml';
for (const [changed, why] of [
  [{ 'go.mod': mod.replace('go 1.27.5\n', '') }, 'no Go version'],
  [{ 'go.mod': mod.replace('1.27.5', '1.28rc1') }, 'no Go version'],
  [{ 'go.mod': `${mod}\ngo 1.27.4\n` }, 'cannot read: go 1.27.4'],
  [{ 'go.mod': `${mod}\nreplace example.test/a => ../a\n` }, 'cannot read: replace'],
  [{ 'go.mod': `${mod}\ntoolchain go1.27.5\n` }, 'cannot read: toolchain'],
  [{ 'go.mod': `${mod}\nexample.test/c v1.0.0\n` }, 'cannot read: example.test/c'],
  [{ 'go.mod': `${mod}\nexclude example.test/a v1.2.4\n` }, 'cannot read: exclude'],
  [{ 'go.mod': mod.replace('v1.2.3', 'v1.2') }, 'cannot read: example.test/a v1.2'],
  [{ Dockerfile: tree.Dockerfile.replace('1.27.5', '1.27.4') }, 'its Go image is not Go 1.27.5'],
  [{ [ci]: tree[ci].replace('tool@v2.0.0', 'tool@latest') }, 'without a version'],
  [{ [ci]: tree[ci].replace('tool@v2.0.0', 'tool@v2.0.0 && true') }, 'without a version'],
  [{ [ci]: tree[ci].replace('go install example.test/t', 'go run example.test/t') }, 'without a version'],
  [{ [ci]: tree[ci].replace('tool@v2.0.0', 'tool@v2.0.1') }, 'tool is v2.0.1 in .* and v2.0.0 in'],
  [{ [ci]: tree[ci].replace('example.test/t/', 'example.test/u/') }, 'tool is v2.0.0 in'],
  [{ 'deploy/ca-certificates.crt': 'nothing' }, 'no certificate in it'],
]) {
  seen = await look(changed);
  assert.equal(seen.code, 1, why);
  assert.match(seen.errors, new RegExp(why));
}

// An answer that did not come, or is not one, is no "current", and what it
// says reaches neither the table nor the issue.
for (const [answers, name] of [
  [{ go: '<html>' }, 'Go'],
  [{ go: 'go1.28rc1\n' }, 'Go'],
  [{ go: 'go1.27.5 | [x](https://example.test)\n' }, 'Go'],
  [{ 'example.test/a': newer('v1.2.4 | [x](https://example.test)') }, 'example.test/a'],
  [{ 'example.test/a': { Update: {} } }, 'example.test/a'],
  [{ 'example.test/a': { Version: 'v9.9.9' } }, 'example.test/a'],
  [{ 'example.test/a': { Path: 'example.test/z' } }, 'example.test/a'],
  [{ roots: 'try again later' }, 'Public roots'],
  [{ roots: roots(49) }, 'Public roots'],
]) {
  seen = await look({}, { ...behind, ...answers });
  assert.equal(seen.code, 1, name);
  assert.equal(seen.state(name), '? / no answer');
  assert.equal(seen.state('tool'), 'v2.1.0 / **behind**', 'the others are still told');
  assert.ok(!seen.table.includes('https'));
}

// The issue. GitHub's part is played here.
const bot = { login: 'github-actions[bot]' };
const report = (await look({}, behind)).table;
const issue = async (action, open, text = report) => {
  const sent = [];
  const said = await keep({
    action,
    report: text,
    call: async (method, path, body) => {
      if (method === 'GET') {
        assert.equal(path, 'issues?state=open&creator=github-actions%5Bbot%5D&per_page=100');
        return open;
      }
      sent.push([method, path, body]);
      return { number: 7 };
    },
  });
  return { said, sent };
};
let kept = await issue('open', []);
assert.equal(kept.said, 'opened issue 7');
const [[, , created]] = kept.sent;
assert.deepEqual(kept.sent, [['POST', 'issues', { title, body: created.body }]]);
assert.ok(created.body.endsWith(`\n\n${report}\n`));
const mine = { number: 3, title, user: bot, body: created.body.replaceAll('\n', '\r\n') };
assert.deepEqual((await issue('open', [mine])).sent, [], 'the same list is not said twice');
kept = await issue('open', [{ ...mine, body: 'an older list' }]);
assert.deepEqual(kept.sent, [['PATCH', 'issues/3', { body: created.body }],
  ['POST', 'issues/3/comments', { body: 'The list above has changed.' }]]);
kept = await issue('close', [mine]);
assert.deepEqual(kept.sent, [['POST', 'issues/3/comments', { body: 'Nothing is behind any more.' }],
  ['PATCH', 'issues/3', { state: 'closed' }]]);
assert.deepEqual((await issue('close', [])).sent, []);
for (const other of [{ ...mine, user: { login: 'somebody' } }, { ...mine, title: `${title}!` }, { ...mine, pull_request: {} }]) {
  assert.deepEqual((await issue('close', [other])).sent, [], 'only the issue this job opened is its own');
  assert.equal((await issue('open', [other])).said, 'opened issue 7');
}
await assert.rejects(issue('open', Array(100).fill({ ...mine, title: 'x' })), /more open issues/);
await assert.rejects(issue('open', [], ''), /not a table/);
await assert.rejects(issue('', []), /open or close/);

// The workflow: once a week, and the token only where the issue is written.
const workflow = repository.read('.github/workflows/versions.yml').replaceAll('\r\n', '\n');
assert.match(workflow, /^ {4}- cron: "\d+ \d+ \* \* [0-6]"$/m);
assert.match(workflow, /^permissions: \{\}$/m);
assert.match(workflow, /\n {4}permissions:\n {6}contents: read\n {6}issues: write\n {4}steps:\n/);
const steps = workflow.split(/\n {6}- name: /).slice(1);
assert.deepEqual(steps.map((step) => /github\.token|secrets\./.test(step)), [false, false, true]);
assert.match(steps[1], /node scripts\/check-pins\.mjs > "\$\{RUNNER_TEMP\}\/pins\.md" \|\| status=\$\?/);
assert.match(steps[2], /\n {8}if: github\.ref == 'refs\/heads\/main'\n/);
assert.match(steps[2], /\n {8}run: node scripts\/pins-issue\.mjs "\$\{ISSUE\}" "\$\{RUNNER_TEMP\}\/pins\.md"\n/);

console.log(`Pinned versions: ${real.length} are looked at every week, and what is behind is told in one issue.`);
