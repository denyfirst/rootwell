// Checks the release workflows and release.ps1 for what the re-review of
// 18 December 2026 found:
//
//   - the default branch's copy of the tag check runs only in a job called
//     tag, which holds no token, and every other job of a release workflow
//     waits for it, runs nothing of the default branch, and stops unless its
//     checkout is the commit the tag job checked. Each of their lines that
//     can bring something in from outside is written down below, so another
//     way to the default branch, or to anywhere else, is not missed because
//     nobody thought of its name (re-review of 22 December 2026);
//   - release.ps1 reads no file of the default branch, fetches that branch by
//     its full name, checks the tag with the checkout's own check, and asks
//     git for changed, added and ignored files, with an index of its own
//     (ADR 0122), before anything runs and again before the rebuild;
//   - every workflow that matches a tag line by line first refuses any
//     character a tag does not hold, so a line break cannot pass on its
//     first line;
//   - build.sh turns Go workspaces off, so a go.work file that git status
//     does not show cannot point the build at other copies of its modules;
//   - one build of a tag runs at a time, and none that has begun is cancelled;
//   - what CI builds on Windows is compared with what it builds on Linux, and
//     release.ps1, the publish block and the push of a tag are run there
//     (ADR 0116);
//   - known vulnerabilities are looked for every night (ADR 0116).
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

// The lines that reach outside in the jobs that build, reproduce or hold a
// token, all of them, in their order. git may only say where it is without
// being listed.
const reaches = /\bgit\b(?! rev-parse HEAD\))|\bgh\b|\b(curl|wget|docker|podman|npx?|pip3?)\b|\bgo (run|install|get)\b|https?:|github\.event\.repository|^(- )?uses:|\b(origin|FETCH_HEAD|heads)\b/;
const checkout = [
  'git init -q',
  'git remote add origin "https://github.com/${GITHUB_REPOSITORY}.git"',
  'git fetch -q --depth 1 origin "+refs/tags/${TAG}:refs/tags/${TAG}"',
  'git checkout -q --detach "refs/tags/${TAG}"',
];
const outside = {
  '.github/workflows/build-release.yml': {
    build: [
      ...checkout,
      'open="$(gh pr list --repo "${GITHUB_REPOSITORY}" --state open --base main \\',
      'GOTOOLCHAIN="${toolchain:?the toolchain go.mod names could not be fetched}" go install golang.org/x/vuln/cmd/govulncheck@v1.9.0',
      'go run ./internal/ociimage/rootwell-image push -archive "${archive}"',
      'go run ./internal/ociimage/rootwell-image check -archive "${archive}"',
      'if gh release view "${TAG}" > /dev/null 2>&1; then',
      'if [ "$(gh release view "${TAG}" --json isDraft --jq .isDraft)" = "true" ]; then',
      'gh release delete "${TAG}" --yes',
      'gh release create "${TAG}" dist/* \\',
    ],
  },
  '.github/workflows/reproduce.yml': {
    reproduce: [
      ...checkout,
      'gh release download "${TAG}" --dir published --clobber',
      // The default branch's release keys, compared with the tag's and never run.
      'curl -fsSL \\',
      '"https://raw.githubusercontent.com/${GITHUB_REPOSITORY}/main/.allowed_signers" \\',
      'go run ./internal/ociimage/rootwell-image check -archive "rebuilt/rootwell-image_${TAG}.tar"',
    ],
  },
};
const stopsOnAnother = /if \[ "\$\(git rev-parse HEAD\)" != "\$\{CHECKED\}" \]; then\n(?:\s+echo [^\n]*\n)*\s+exit 1\n\s+fi\n/;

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
    const found = code(lines).split('\n').map((line) => line.trim()).filter((line) => reaches.test(line));
    const listed = outside[file][name] ?? [];
    for (const line of found.filter((line) => !listed.includes(line))) {
      problems.push(`${file}: job ${name} brings in something this check does not list: ${line}`);
    }
    if (found.length !== listed.length || found.some((line, i) => line !== listed[i])) {
      problems.push(`${file}: job ${name} does not reach outside in the ${listed.length} lines listed here, in their order`);
    }
    if (!lines.includes('          CHECKED: ${{ needs.tag.outputs.commit }}') || !stopsOnAnother.test(code(lines))) {
      problems.push(`${file}: job ${name} does not stop unless it is on the commit the tag job checked`);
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

const build = code(read('.github/workflows/build-release.yml').split('\n'));
if (!build.includes('\nconcurrency:\n  group: build-release-${{ inputs.tag || github.ref_name }}\n  cancel-in-progress: false\n')) {
  problems.push('build-release.yml lets two builds of one tag run at once, or cancels one that has begun');
}

if (!/^ {4}- cron: "\d+ \d+ \* \* \*"$/m.test(code(read('.github/workflows/security-watch.yml').split('\n')))) {
  problems.push('security-watch.yml does not run every night');
}

const ci = jobs(read('.github/workflows/ci.yml'));
const hashed = ['bash scripts/build.sh v0.0.0-ci ', '&& sha256sum --text -- * | LC_ALL=C sort -k2)"'];
for (const [name, needs] of [
  ['build-command', ['      sums: ${{ steps.release.outputs.sums }}', '        id: release',
    'echo "sums=$(printf \'%s\\n\' "${sums}" | sha256sum | cut -d\' \' -f1)" >> "${GITHUB_OUTPUT}"']],
  ['release-windows', ['    needs: build-command', '    runs-on: windows-2025',
    '          LINUX: ${{ needs.build-command.outputs.sums }}',
    'have="$(printf \'%s\\n\' "${sums}" | sha256sum | cut -d\' \' -f1)"',
    'if [ -z "${LINUX}" ] || [ "${have}" != "${LINUX}" ]; then', '            exit 1',
    '        run: sh scripts/test-release-script.sh', '        run: sh scripts/test-publish-block.sh',
    '        run: sh scripts/test-tag-push.sh']],
]) {
  const text = code(ci.get(name) ?? []);
  for (const need of [...hashed, ...needs].filter((need) => !text.includes(need))) {
    problems.push(`ci.yml: job ${name} no longer holds: ${need.trim()}`);
  }
}

const release = read('scripts/release.ps1').split('\n');
const ps = code(release);
if (/origin\/main:/.test(ps)) problems.push('release.ps1 reads a file of the default branch');
if (!ps.includes('& $bash.Source scripts/check-release-tag.sh $Tag refs/remotes/origin/main')) {
  problems.push("release.ps1 does not check the tag with the checkout's own check");
}
if (!/^\s*\$env:GIT_INDEX_FILE = \$index\n\s*try \{\n\s*git read-tree HEAD\n[^\n]*\n\s*\$changes = @\(git -c core\.fsmonitor=false status --porcelain --untracked-files=all --ignored=matching\)$/m.test(ps)) {
  problems.push('release.ps1 does not ask git, with an index made for the question, for changed, added and ignored files');
}
if (!ps.includes("git fetch --quiet --no-tags origin '+refs/heads/main:refs/remotes/origin/main'")) {
  problems.push('release.ps1 does not fetch the default branch by its full name');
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
