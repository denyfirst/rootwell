// Says which of the versions this repository pins are behind (ADR 0117): Go,
// the Go modules, the tools CI installs, and the public roots the release
// image trusts. Nothing here moves a version: somebody reads what changed and
// moves it in a pull request, or holds it in scripts/pins-held.json with the
// reason and the day to look again. The roots alone are looked at every night
// too, and stop a release while they are old (ADR 0123).
//
//   node scripts/check-pins.mjs           every pin
//   node scripts/check-pins.mjs --roots   the public roots alone (ADR 0123)
//
// It prints a Markdown table and ends with 0 when nothing is behind, 3 when
// something is, and 1 when a pin could not be read or an answer did not come.
// The table may be posted as an issue, so what goes into it is this
// repository's own text or an answer that has the form of a version.
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';

const workflows = '.github/workflows';
const heldFile = 'scripts/pins-held.json';
const rootsFile = 'deploy/ca-certificates.crt';
const goVersion = /^\d{1,3}\.\d{1,3}(\.\d{1,3})?$/;
const moduleVersion = /^v\d{1,6}(\.\d{1,6}){2}(-[0-9A-Za-z.-]{1,60})?$/;
const modulePath = /^[a-z0-9-]+(\.[a-z0-9-]+)+(\/[A-Za-z0-9._-]+)+$/;

// A list's certificates, each by the SHA-256 of its bytes.
export function fingerprints(pem) {
  const found = pem.match(/-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/g) ?? [];
  return new Set(found.map((one) => createHash('sha256')
    .update(Buffer.from(one.replace(/-----[^-]+-----/g, ''), 'base64')).digest('hex')));
}

// Every pin of the repository. One that cannot be read, or that stands in two
// places with two versions, is an error: it would be watched no more.
export function readPins(files) {
  const pins = [];
  let go = null;
  let inside = false;
  for (const raw of files.read('go.mod').replaceAll('\r\n', '\n').split('\n')) {
    const line = raw.replace(/\/\/.*$/, '').trim();
    if (line === '' || /^module \S+$/.test(line)) continue;
    if (line === 'require (' && !inside) {
      inside = true;
    } else if (line === ')' && inside) {
      inside = false;
    } else if (/^go \S+$/.test(line) && !inside && go === null) {
      go = line.slice(3);
    } else {
      const entry = inside ? line : /^require (.+)$/.exec(line)?.[1] ?? '';
      const [path, version, ...rest] = entry.split(/\s+/);
      if (rest.length > 0 || !modulePath.test(path) || !moduleVersion.test(version ?? '')) {
        throw new Error(`go.mod: a line this check cannot read: ${line}`);
      }
      pins.push({ name: path, file: 'go.mod', version, module: path });
    }
  }
  if (!goVersion.test(go ?? '')) throw new Error('go.mod: no Go version this check can read');
  pins.unshift({ name: 'Go', file: 'go.mod', version: go });
  if (!files.read('Dockerfile').includes(`\nFROM golang:${go}-`)) {
    throw new Error(`Dockerfile: its Go image is not Go ${go}, the one go.mod names`);
  }

  const tools = new Map();
  for (const name of files.list(workflows).filter((one) => /\.ya?ml$/.test(one)).sort()) {
    const file = `${workflows}/${name}`;
    for (const line of files.read(file).replaceAll('\r\n', '\n').split('\n')) {
      if (/^\s*#/.test(line) || !/\bgo (install|run|get)\b.*@/.test(line)) continue;
      const [, path, version] = /\bgo install (\S+)@(\S+)$/.exec(line.trimEnd()) ?? [];
      const module = path?.replace(/\/cmd\/[^/]+$/, '') ?? '';
      if (!modulePath.test(module) || !moduleVersion.test(version)) {
        throw new Error(`${file}: a tool without a version this check can read: ${line.trim()}`);
      }
      const tool = { name: path.slice(path.lastIndexOf('/') + 1), file, version, module };
      const seen = tools.get(tool.name);
      if (seen && (seen.version !== version || seen.module !== module)) {
        throw new Error(`${tool.name} is ${seen.version} in ${seen.file} and ${version} in ${file}`);
      }
      if (!seen) tools.set(tool.name, tool);
    }
  }
  pins.push(...[...tools.values()].sort((a, b) => (a.name < b.name ? -1 : 1)));

  const roots = fingerprints(files.read(rootsFile));
  if (roots.size === 0) throw new Error(`${rootsFile}: no certificate in it`);
  pins.push({ name: 'Public roots', file: rootsFile, version: `${roots.size} roots`, roots });
  return pins;
}

const day = 24 * 60 * 60 * 1000;
const isDate = (text) => /^\d{4}-\d{2}-\d{2}$/.test(text) && !Number.isNaN(Date.parse(text)) &&
  new Date(text).toISOString().startsWith(text);

// The versions somebody decided to stay behind. Each names the newer version
// it was decided against, so it ends when a still newer one is out, and on the
// day it says, 100 days on at the latest.
export function readHeld(files, pins, today) {
  const held = JSON.parse(files.read(heldFile));
  if (!Array.isArray(held)) throw new Error(`${heldFile}: not a list`);
  const names = new Set();
  for (const one of held) {
    const refuse = (why) => { throw new Error(`${heldFile}: ${one?.pin}: ${why}`); };
    if (Object.keys(one ?? {}).sort().join() !== 'again,against,decided,pin,reason,stays') {
      refuse('it holds pin, stays, against, decided, again and reason, and nothing else');
    }
    const pin = pins.find((other) => other.name === one.pin);
    if (!pin || pin.roots || names.has(one.pin)) refuse('not one version this repository pins');
    names.add(one.pin);
    if (one.stays !== pin.version) refuse(`it is pinned to ${pin.version} now`);
    if (one.against === one.stays || typeof one.against !== 'string') refuse('it names no newer version');
    if (typeof one.reason !== 'string' || one.reason.trim() === '') refuse('no reason');
    if (!isDate(one.decided) || one.decided > today) refuse('decided is not a day up to today, in UTC');
    const last = Date.parse(one.decided) + 100 * day;
    if (!isDate(one.again) || one.again <= one.decided || Date.parse(one.again) > last) {
      refuse('look again within 100 days of the decision');
    }
  }
  return held;
}

// Where the newest versions are asked for. The go command asks for a module,
// so a version its author withdrew is not offered as the newest.
const fetched = async (address, tries = 3) => {
  try {
    const answer = await fetch(address, { redirect: 'error', signal: AbortSignal.timeout(30000) });
    if (!answer.ok) throw new Error(`${new URL(address).host} answered ${answer.status}`);
    return await answer.text();
  } catch (error) {
    if (tries === 1) throw new Error(`${error.message} ${error.cause?.code ?? ''}`.trim());
    await new Promise((resume) => setTimeout(resume, 5000));
    return fetched(address, tries - 1);
  }
};
export const upstream = {
  go: () => fetched('https://go.dev/VERSION?m=text'),
  module: async (path, version) => (await promisify(execFile)('go', ['list', '-m', '-u', '-json', `${path}@${version}`],
    { cwd: repo, env: { ...process.env, GOFLAGS: '', GOWORK: 'off' }, timeout: 60000 })).stdout,
  roots: () => fetched('https://ccadb.my.salesforce-sites.com/mozilla/IncludedRootsPEMTxt?TrustBitsInclude=Websites'),
};

// One pin's newest version, and what is wrong with the pinned one.
async function compare(pin, ask) {
  if (pin.roots) {
    const theirs = fingerprints(await ask.roots());
    // Mozilla trusts more than a hundred; a short answer is a broken one.
    if (theirs.size < 50) throw new Error(`Mozilla's list came with ${theirs.size} roots`);
    const gone = [...pin.roots].filter((one) => !theirs.has(one)).length;
    const missing = [...theirs].filter((one) => !pin.roots.has(one)).length;
    return {
      newest: `${theirs.size} roots`,
      wrong: gone + missing > 0 ? `**behind**: Mozilla trusts ${gone} of them no more, and ${missing} are missing` : '',
    };
  }
  if (!pin.module) {
    const newest = /^go(\S+)\n/.exec(await ask.go())?.[1] ?? '';
    if (!goVersion.test(newest)) throw new Error('go.dev named no version');
    return { newest, wrong: newest === pin.version ? '' : '**behind**' };
  }
  const answer = JSON.parse(await ask.module(pin.module, pin.version));
  if (answer.Path !== pin.module || answer.Version !== pin.version) throw new Error('the answer is about another module');
  const newest = answer.Update ? answer.Update.Version : pin.version;
  if (typeof newest !== 'string' || !moduleVersion.test(newest)) throw new Error('the answer names no version');
  const wrong = [answer.Retracted && '**withdrawn by its author**', answer.Deprecated && '**given up by its author**',
    newest !== pin.version && '**behind**'].filter(Boolean).join(', ');
  return { newest, wrong };
}

// Prints the table and returns what the process ends with.
export async function run({ files, ask, today, print, complain, options = [] }) {
  let pins;
  let held;
  try {
    if (options.some((one) => one !== '--roots')) throw new Error(`no such option: ${options.join(' ')}`);
    pins = readPins(files);
    held = readHeld(files, pins, today);
    if (options.length > 0) pins = pins.filter((pin) => pin.roots);
  } catch (error) {
    complain(error.message);
    return 1;
  }
  let behind = false;
  let failed = false;
  const rows = await Promise.all(pins.map(async (pin) => {
    try {
      const { newest, wrong } = await compare(pin, ask);
      const hold = held.find((one) => one.pin === pin.name && one.against === newest && today < one.again);
      // A hold is about a newer version. It says nothing for one withdrawn.
      const state = wrong === '**behind**' && hold ? `held until ${hold.again}` : wrong || 'current';
      if (state.includes('**')) behind = true;
      return [newest, state];
    } catch (error) {
      failed = true;
      complain(`${pin.name}: ${error.message}`);
      return ['?', 'no answer'];
    }
  }));
  print('| Pinned | Where | Version | Newest | State |\n|---|---|---|---|---|');
  pins.forEach((pin, at) => print(`| ${pin.name} | \`${pin.file}\` | ${pin.version} | ${rows[at][0]} | ${rows[at][1]} |`));
  if (failed) return 1;
  return behind ? 3 : 0;
}

const repo = resolve(dirname(fileURLToPath(import.meta.url)), '..');
export const repository = {
  read: (path) => readFileSync(resolve(repo, path), 'utf8'),
  list: (path) => readdirSync(resolve(repo, path)),
};

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  process.exitCode = await run({
    files: repository,
    ask: upstream,
    today: new Date().toISOString().slice(0, 10),
    print: (line) => console.log(line),
    complain: (line) => console.error(line),
    options: process.argv.slice(2),
  });
}
