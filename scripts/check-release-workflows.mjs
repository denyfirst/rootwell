// Checks the release workflows and release.ps1 for what the re-review of
// 18 December 2026 found:
//
//   - the default branch's copy of the tag check runs only in a job called
//     tag, which holds no token, and every other job of a release workflow
//     waits for it, reads nothing of the default branch, and works only on
//     the commit the tag job checked;
//   - release.ps1 reads no file of the default branch, checks the tag with
//     the checkout's own check, and asks git for changed and added files
//     before anything runs and again before the rebuild;
//   - every workflow that matches a tag line by line first refuses any
//     character a tag does not hold, so a line break cannot pass on its
//     first line;
//   - build.sh turns Go workspaces off, so a go.work file that git status
//     does not show cannot point the build at other copies of its modules.
//
//   node scripts/check-release-workflows.mjs
//
// scripts/test-release-script.sh runs release.ps1 itself; this reads what it
// cannot run, the workflows.
import { readFileSync, readdirSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const repo = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (path) => readFileSync(resolve(repo, path), 'utf8').replaceAll('\r\n', '\n');
const problems = [];

// A workflow's jobs, by name, each with its own lines.
function jobs(text) {
  const lines = text.split('\n');
  const start = lines.indexOf('jobs:');
  const found = new Map();
  if (start < 0) return found;
  let name = null;
  for (const line of lines.slice(start + 1)) {
    const top = /^ {2}([A-Za-z0-9_-]+):\s*$/.exec(line);
    if (top) {
      name = top[1];
      found.set(name, []);
    } else if (/^\S/.test(line)) {
      break;
    } else if (name !== null) {
      found.get(name).push(line);
    }
  }
  return found;
}

// What runs: lines that are not comments.
const code = (lines) => lines.filter((line) => !/^\s*#/.test(line)).join('\n');
const guard = "'' | *[!A-Za-z0-9.-]*)";
const lineMatch = "grep -Eqx 'v[0-9]+";

for (const file of ['.github/workflows/build-release.yml', '.github/workflows/reproduce.yml']) {
  const all = jobs(read(file));
  const tag = all.get('tag');
  if (!tag) {
    problems.push(`${file} has no job called tag`);
    continue;
  }
  if (!tag.includes('    permissions: {}')) problems.push(`${file}: the tag job holds a token`);
  if (!code(tag).includes('git show refs/remotes/origin/main:scripts/check-release-tag.sh')) {
    problems.push(`${file}: the tag job does not run the default branch's check`);
  }
  if (!code(tag).includes('printf \'commit=%s\\n\' "$(git rev-parse "refs/tags/${TAG}^{commit}")" >>"${GITHUB_OUTPUT}"') ||
    !tag.includes('      commit: ${{ steps.check.outputs.commit }}')) {
    problems.push(`${file}: the tag job does not say which commit it checked`);
  }
  for (const [name, lines] of all) {
    if (name === 'tag') continue;
    if (!lines.includes('    needs: tag')) problems.push(`${file}: job ${name} does not wait for the tag job`);
    if (/origin\/main|refs\/heads\/main/.test(code(lines))) {
      problems.push(`${file}: job ${name} reads the default branch`);
    }
    if (!lines.includes('          CHECKED: ${{ needs.tag.outputs.commit }}') ||
      !code(lines).includes('if [ "$(git rev-parse HEAD)" != "${CHECKED}" ]; then')) {
      problems.push(`${file}: job ${name} does not build only the commit the tag job checked`);
    }
  }
}

const workflows = readdirSync(resolve(repo, '.github/workflows')).filter((name) => name.endsWith('.yml'));
for (const name of workflows) {
  const file = `.github/workflows/${name}`;
  for (const [job, lines] of jobs(read(file))) {
    const text = code(lines);
    let from = 0;
    for (let at = text.indexOf(lineMatch); at >= 0; at = text.indexOf(lineMatch, at + 1)) {
      if (text.slice(from, at).indexOf(guard) < 0) {
        problems.push(`${file}: job ${job} matches a tag line by line without refusing other characters first`);
      }
      from = at + 1;
    }
  }
}

const release = read('scripts/release.ps1').split('\n');
const ps = code(release);
if (/origin\/main:/.test(ps)) problems.push('release.ps1 reads a file of the default branch');
if (!ps.includes('& $bash.Source scripts/check-release-tag.sh $Tag refs/remotes/origin/main')) {
  problems.push("release.ps1 does not check the tag with the checkout's own check");
}
if (!ps.includes('git status --porcelain --untracked-files=all')) {
  problems.push('release.ps1 does not ask git for added files');
}
const asked = ps.split('\n').filter((line) => /^\s*Assert-TagCheckout '/.test(line)).length;
if (asked !== 2) problems.push(`release.ps1 checks the checkout ${asked} time(s), not before anything runs and before the rebuild`);
if (/git diff --quiet HEAD/.test(ps)) problems.push('release.ps1 still trusts git diff, which does not see added files');

if (!/^export GOWORK=off$/m.test(code(read('scripts/build.sh').split('\n')))) {
  problems.push('build.sh does not turn Go workspaces off');
}

if (problems.length > 0) {
  for (const text of problems) console.error(`release workflows: ${text}`);
  process.exit(1);
}
console.log("Release workflows: the default branch's check runs only in a job without a token, release.ps1 runs only the tag's files, every tag is checked by character first, and build.sh builds only go.mod's modules.");
