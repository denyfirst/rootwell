import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { checkContainerConfig as check } from './check-container-config.mjs';

const directories = { ROOTWELL_DATA_DIR: '/srv/rootwell/data', ROOTWELL_KEY_DIR: '/etc/rootwell/key', ROOTWELL_BACKUP_DIR: '/srv/rootwell/backup' };
const checkContainerConfig = (config, environment = directories) => check(config, environment);

// What Docker Compose 2.26 to 5.8 print for deploy/docker-compose.yml, but
// for the order of the keys. CI checks both compose files as they are.
const restricted = {
  command: null,
  entrypoint: null,
  image: `ghcr.io/denyfirst/rootwell@sha256:${'0'.repeat(64)}`,
  user: '65532:65532',
  read_only: true,
  cap_drop: ['ALL'],
  security_opt: ['no-new-privileges:true'],
  pids_limit: 128,
};
const bind = (source, target, more = {}) => ({ type: 'bind', source, target, ...more });
const valid = {
  name: 'rootwell',
  services: {
    rootwell: { ...restricted, network_mode: 'host', stop_grace_period: '30s', restart: 'unless-stopped',
      volumes: [bind('/srv/rootwell/data', '/data'), bind('/etc/rootwell/key', '/key', { read_only: true }),
        bind('/srv/rootwell/delivery', '/delivery', { read_only: true, bind: { create_host_path: true } })],
      logging: { driver: 'local', options: { 'max-size': '10m', 'max-file': '3' } } },
    maintenance: { ...restricted, profiles: ['maintenance'], network_mode: 'none',
      volumes: [bind('/srv/rootwell/data', '/data'), bind('/etc/rootwell/key', '/key'),
        bind('/srv/rootwell/backup', '/backup', { read_only: true })],
      stdin_open: true, tty: true, logging: { driver: 'none' } },
  },
};
checkContainerConfig(valid);
// The development file: its image is built here, and it does not restart.
const development = structuredClone(valid);
for (const service of Object.values(development.services)) service.image = 'rootwell:local';
development.services.rootwell.restart = 'no';
development.services.rootwell.build = { context: '/src/rootwell', dockerfile: 'Dockerfile' };
checkContainerConfig(development);
// Compose versions that leave out what is the default print no such line.
const unsaid = structuredClone(valid);
delete unsaid.services.rootwell.volumes[2].bind;
checkContainerConfig(unsaid);

// Everything a service does not say here is refused, also what a check that
// looks for known settings would not know (re-review of 18 December 2026,
// RE-B3): each of these opens the container to the host, gives it another
// program, or takes a limit away.
const additions = {
  privileged: true, cap_add: ['SYS_ADMIN'], devices: [{ source: '/dev/kmsg', target: '/dev/kmsg' }],
  device_cgroup_rules: ['a *:* rwm'], gpus: [{ capabilities: ['gpu'] }], pid: 'host', ipc: 'host', uts: 'host',
  userns_mode: 'host', cgroup: 'host', cgroup_parent: '/', group_add: ['0'], ports: [{ target: 4180, published: '4180' }],
  environment: { GODEBUG: 'x' }, env_file: [{ path: '/etc/environment' }], entrypoint: ['/bin/sh'], command: ['serve'],
  volumes_from: ['other'], tmpfs: ['/tmp'], secrets: [{ source: 's' }], configs: [{ source: 'c' }],
  networks: { default: null }, extra_hosts: ['ghcr.io=127.0.0.1'], dns: ['192.0.2.1'], sysctls: { 'kernel.core_pattern': 'x' },
  runtime: 'other', storage_opt: { size: '1G' }, oom_kill_disable: true, ulimits: { core: -1 },
  post_start: [{ command: ['x'], privileged: true }], develop: { watch: [] }, depends_on: { other: {} }, 'x-any': 1,
  init: true, working_dir: '/', healthcheck: { test: ['CMD', 'x'] }, labels: { a: 'b' }, container_name: 'other',
};
for (const [service, name] of [['rootwell', 'server'], ['maintenance', 'maintenance']]) {
  for (const [key, value] of Object.entries(additions)) {
    const widened = structuredClone(valid);
    widened.services[service][key] = value;
    assert.throws(() => checkContainerConfig(widened), { message: `Compose boundary changed: ${name}.${key}` }, `${name}.${key}`);
  }
}
// A setting the two do say, with another value or left out.
const changes = {
  image: ['ghcr.io/denyfirst/rootwell:latest', 'rootwell:other', `docker.io/denyfirst/rootwell@sha256:${'0'.repeat(64)}`, undefined],
  user: ['0:0', '0:65532', '65532:0', 'root', '65532', '', undefined],
  read_only: [false, 'true', undefined],
  cap_drop: [[], ['NET_RAW'], ['ALL', 'NET_RAW'], 'ALL', undefined],
  security_opt: [[], ['no-new-privileges:false'], ['no-new-privileges:true', 'seccomp:unconfined'],
    ['no-new-privileges:true', 'apparmor:unconfined'], undefined],
  pids_limit: [0, -1, 1280, undefined],
};
for (const [service, name] of [['rootwell', 'server'], ['maintenance', 'maintenance']]) {
  for (const [key, values] of Object.entries(changes)) {
    for (const value of values) {
      const changed = structuredClone(valid);
      changed.services[service][key] = value;
      assert.throws(() => checkContainerConfig(changed), { message: `Compose boundary changed: ${name}.${key}` },
        `${name}.${key}: ${JSON.stringify(value)}`);
    }
  }
}
for (const [what, change, label] of [
  ['a third service', (c) => { c.services.other = structuredClone(c.services.rootwell); }, 'services'],
  ['no maintenance service', (c) => { delete c.services.maintenance; }, 'services'],
  ['a named volume', (c) => { c.volumes = { vault: {} }; }, 'volumes'],
  ['a network', (c) => { c.networks = { default: {} }; }, 'networks'],
  ['a secret', (c) => { c.secrets = { s: { file: '/x' } }; }, 'secrets'],
  ['a server that always runs maintenance', (c) => { c.services.maintenance.profiles = []; }, 'maintenance.profiles'],
  ['a server that never comes back', (c) => { delete c.services.rootwell.restart; }, 'server.restart'],
  ['two images', (c) => { c.services.maintenance.image = c.services.maintenance.image.replace('0000', '1111'); }, 'maintenance.image'],
  ['two users', (c) => { c.services.maintenance.user = '1000:1000'; }, 'maintenance.user'],
  ['another vault for maintenance', (c) => { c.services.maintenance.volumes[0].source = '/srv/other'; }, 'maintenance.volumes /data'],
  ['another key for maintenance', (c) => { c.services.maintenance.volumes[1].source = '/srv/other'; }, 'maintenance.volumes /key'],
  ['the backups in the data directory', (c) => { c.services.maintenance.volumes[2].source = '/srv/rootwell/data'; }, 'maintenance.volumes sources'],
  ['a release that builds its image', (c) => { c.services.rootwell.build = { context: '/', dockerfile: 'Dockerfile' }; }, 'server.build'],
]) {
  const changed = structuredClone(valid);
  change(changed);
  assert.throws(() => checkContainerConfig(changed), { message: `Compose boundary changed: ${label}` }, what);
}
for (const [what, build] of [
  ['another Dockerfile', { context: '/src', dockerfile: 'Other' }],
  ['a build that gets secrets', { context: '/src', dockerfile: 'Dockerfile', secrets: [{ source: 's' }] }],
  ['a privileged build', { context: '/src', dockerfile: 'Dockerfile', privileged: true }],
]) {
  const changed = structuredClone(development);
  changed.services.rootwell.build = build;
  assert.throws(() => checkContainerConfig(changed), /server\.build/, what);
}
// A mount is a directory of the host at a place listed, and nothing more.
for (const [what, mount] of [
  ['a named volume', { type: 'volume', source: 'vault', target: '/data' }],
  ['memory', { type: 'tmpfs', target: '/data' }],
  ['a path that is not whole', bind('data', '/data')],
  ...['/', '//', '/.', '/..', '/./', '/srv/..', '/srv/../', '/srv/./data', '/srv//data', '/srv/rootwell/data/', '/etc', '/srv/rootwell/da ta', '/srv/a:b', '']
    .map((source) => [`${JSON.stringify(source)} of the host`, bind(source, '/data')]),
  ['a mount shared back to the host', bind('/srv/rootwell/data', '/data', { bind: { propagation: 'shared' } })],
  ['the Docker socket', bind('/var/run/docker.sock', '/var/run/docker.sock')],
]) {
  const changed = structuredClone(valid);
  changed.services.rootwell.volumes[0] = mount;
  assert.throws(() => checkContainerConfig(changed), /server\.volumes/, what);
}
// What is mounted is what the variables name, in both services alike: a
// compose file that says a path itself, or adds to one, is refused, whatever
// the path is (re-review of 22 December 2026, R2E-8).
for (const source of ['/var/run/docker.sock', '/srv/rootwell', '/srv/rootwell/data/inner', '/var/lib/docker']) {
  for (const [service, at, label] of [['rootwell', 0, 'data'], ['rootwell', 1, 'key'], ['maintenance', 2, 'backup']]) {
    const elsewhere = structuredClone(valid);
    elsewhere.services[service].volumes[at].source = source;
    if (service === 'rootwell') elsewhere.services.maintenance.volumes[at].source = source;
    assert.throws(() => checkContainerConfig(elsewhere), new RegExp(`maintenance\\.volumes /${label} is not ROOTWELL_`), `${source} at /${label}`);
  }
}
for (const missing of Object.keys(directories)) {
  for (const value of [undefined, '', '/', '//', 'data']) {
    assert.throws(() => checkContainerConfig(valid, { ...directories, [missing]: value }), new RegExp(`${missing} does not name a directory`), `${missing}=${value}`);
  }
}
assert.throws(() => check(valid), /ROOTWELL_DATA_DIR does not name a directory/);

const socket = structuredClone(valid);
socket.services.rootwell.volumes.push(bind('/var/run/docker.sock', '/var/run/docker.sock'));
assert.throws(() => checkContainerConfig(socket), /server\.volumes/);
for (const config of [null, undefined, [], 'x', {}, { services: null }, { services: [] }, { services: { rootwell: null, maintenance: null } }]) {
  assert.throws(() => checkContainerConfig(config), /^Error: Compose boundary changed/, JSON.stringify(config));
}
const explicitEmptyLogOptions = structuredClone(valid);
explicitEmptyLogOptions.services.maintenance.logging.options = {};
checkContainerConfig(explicitEmptyLogOptions);
// Serving diagnostics remain available, rotated; only interactive maintenance
// is silent. Anybody who reaches the port can make the server write a line, so
// a log Docker never rotates, or rotates larger, is refused.
for (const logging of [undefined, null, false, 'local', [], {}, { driver: 'none' },
  { driver: 'local' }, { driver: 'json-file', options: { 'max-size': '10m', 'max-file': '3' } },
  { driver: 'local', options: null }, { driver: 'local', options: [] },
  { driver: 'local', options: { 'max-size': '10m' } }, { driver: 'local', options: { 'max-file': '3' } },
  { driver: 'local', options: { 'max-size': '100m', 'max-file': '3' } },
  { driver: 'local', options: { 'max-size': '10m', 'max-file': '30' } },
  { driver: 'local', options: { 'max-size': '10m', 'max-file': '3', compress: 'false' } }]) {
  const unrotated = structuredClone(valid);
  unrotated.services.rootwell.logging = logging;
  assert.throws(() => checkContainerConfig(unrotated), /server\.logging/, JSON.stringify(logging));
}

for (const logging of [undefined, null, false, 'none', [], {}, { driver: 'json-file' },
  { driver: 'local' }, { driver: 'syslog' }, { driver: 'none', options: { tag: 'unsafe' } },
  ...[null, false, '', [], 0].map((options) => ({ driver: 'none', options }))]) {
  const capturedMaintenance = structuredClone(valid);
  capturedMaintenance.services.maintenance.logging = logging;
  assert.throws(() => checkContainerConfig(capturedMaintenance), /maintenance\.logging/);
}

// Acceptance sabotage: expose backups to the serving process.
const overprivileged = structuredClone(valid);
overprivileged.services.rootwell.volumes.push({ target: '/backup' });
assert.throws(() => checkContainerConfig(overprivileged));

// The server must not be able to change or replace the instance key.
const writableKey = structuredClone(valid);
writableKey.services.rootwell.volumes[1].read_only = false;
assert.throws(() => checkContainerConfig(writableKey), /server\.key/);

// Maintenance must not be able to change or remove a backup.
const writableBackup = structuredClone(valid);
writableBackup.services.maintenance.volumes[2].read_only = false;
assert.throws(() => checkContainerConfig(writableBackup), /maintenance\.backup/);

// What takes certificates is one folder of this server, which Rootwell only
// connects through, and which the maintenance commands never see (ADR 0136).
for (const [what, change, label] of [
  ['a folder Rootwell writes', (v) => { v[2].read_only = false; }, 'server.delivery'],
  ['a folder that does not say', (v) => { delete v[2].read_only; }, 'server.delivery'],
  ['another folder', (v) => { v[2].source = '/etc/nginx'; }, 'server.delivery source'],
  ['the folder above it', (v) => { v[2].source = '/srv/rootwell'; }, 'server.delivery source'],
  ['none', (v) => { v.pop(); }, 'server.volumes'],
  ['one shared back to the host', (v) => { v[2].bind.propagation = 'shared'; }, 'server.volumes'],
  ['the vault made where it is missing', (v) => { v[0].bind = { create_host_path: true }; }, 'server.volumes'],
]) {
  const changed = structuredClone(valid);
  change(changed.services.rootwell.volumes);
  assert.throws(() => checkContainerConfig(changed), { message: `Compose boundary changed: ${label}` }, what);
}
const deliveringMaintenance = structuredClone(valid);
deliveringMaintenance.services.maintenance.volumes.push(structuredClone(valid.services.rootwell.volumes[2]));
assert.throws(() => checkContainerConfig(deliveringMaintenance), /maintenance\.volumes/);

// Without the key the vault cannot open: the server needs both mounts.
const keyless = structuredClone(valid);
keyless.services.rootwell.volumes = [{ target: '/data' }];
assert.throws(() => checkContainerConfig(keyless), /server\.volumes/);

// A stop Docker kills after its default ten seconds may cut the vault's
// rewrite short, so the grace the compose files give is kept (ADR 0103).
for (const grace of [undefined, null, '10s', '0s', 30, '']) {
  const hurried = structuredClone(valid);
  hurried.services.rootwell.stop_grace_period = grace;
  assert.throws(() => checkContainerConfig(hurried), /server\.stop_grace_period/, JSON.stringify(grace));
}
// Availability sabotage: omit the data volume so a restart loses the instance.
const ephemeral = structuredClone(valid);
ephemeral.services.rootwell.volumes = [];
assert.throws(() => checkContainerConfig(ephemeral));

const networkedMaintenance = structuredClone(valid);
networkedMaintenance.services.maintenance.network_mode = 'host';
assert.throws(() => checkContainerConfig(networkedMaintenance));

const secretEnvironment = structuredClone(valid);
secretEnvironment.services.maintenance.environment = { RECOVERY_CODE: 'test-only' };
assert.throws(() => checkContainerConfig(secretEnvironment));

// Fail closed on packaging drift. The real Docker CI build exercises Docker's
// matcher and go:embed, not a home-grown glob emulator.
const dockerIgnore = (await readFile(new URL('../.dockerignore', import.meta.url), 'utf8'))
  .split(/\r?\n/).map((line) => line.trim()).filter((line) => line && !line.startsWith('#'));
assert.equal(dockerIgnore[0], '**', 'Build context must deny unknown inputs by default.');
assert.ok(dockerIgnore.includes('**/*.pem') && !dockerIgnore.some((line) => /^!.*pem/i.test(line)),
  'No PEM file belongs in the build context.');
const reviewedSourceIncludes = new Set([
  '!go.mod', '!go.sum', '!cmd/**/*.go',
  '!cmd/rootwelld/auth/*.html', '!cmd/rootwelld/auth/*.css', '!cmd/rootwelld/auth/*.js',
  '!cmd/rootwelld/auth/schibsted-grotesk.woff2', '!internal/**/*.go',
  '!internal/account/password-blocklist.txt', '!deploy/ca-certificates.crt',
  '!licences.go', '!LICENSE', '!docs/third-party/*-LICENSE.txt',
  ...['certificates.html', 'certificates.js', 'inspect.html', 'inspect.js', 'convert.html', 'convert.js',
    'request.html', 'request.js', 'request-keep.js', 'alerts.html', 'alerts.js', 'ui.js', 'rootwell.css', 'theme.js', 'session.js', 'fresh.js', 'favicon.svg',
    'wasm-loader.js', 'private-worker-client.js', 'private-key-worker.js', 'pfx-worker-client.js', 'pfx-worker.js',
    'csr-worker-client.js', 'csr-worker.js', 'file-worker-client.js', 'file-worker.js'].map((name) => `!web/workbench/${name}`),
]);
for (const rule of dockerIgnore.filter((line) => line.startsWith('!'))) {
  assert.ok(reviewedSourceIncludes.has(rule),
    'An unreviewed/broad build-context inclusion is not permitted.');
  // A re-included directory brings every file under it (audit RW-05).
  assert.ok(!rule.endsWith('/') && !rule.endsWith('**') && /\.[A-Za-z0-9]+$|^!go\.(mod|sum)$|^!LICENSE$/.test(rule),
    `A build-context exception must name files, not a directory: ${rule}`);
}
// Every page file the gate requires and serves must reach the image.
const gateSource = await readFile(new URL('../cmd/rootwelld/gate.go', import.meta.url), 'utf8');
const requiredAssets = gateWorkbenchAssets(gateSource);
assert.deepEqual([...gateServedFiles(gateSource)].sort(), [...new Set(requiredAssets)].sort(),
  'The gate must require exactly the page files it serves.');
for (const name of requiredAssets) {
  if (name === 'wasm_exec.js' || name === 'rootwell.wasm') continue; // built inside the image
  assert.ok(reviewedSourceIncludes.has(`!web/workbench/${name}`) && dockerIgnore.includes(`!web/workbench/${name}`),
    `The gate requires web/workbench/${name}; the build context must include it.`);
}

function gateWorkbenchAssets(source) {
  const list = source.match(/for _, name := range \[\]string\{([^}]+)\}/);
  assert.ok(list, 'The gate lists the page assets it requires.');
  return [...list[1].matchAll(/"([^"]+)"/g)].map((match) => match[1]);
}

function gateServedFiles(source) {
  const map = source.match(/var workbenchFiles = map\[string\]string\{([^}]+)\}/);
  assert.ok(map, 'The gate maps the page files it serves.');
  return new Set([...map[1].matchAll(/"[^"]+": "([^"]+)"/g)].map((match) => match[1]));
}

console.log('Container configuration positive/sabotage and build context checks passed.');
