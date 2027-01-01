// Checks what Docker Compose makes of a compose file, as
// `docker compose --profile maintenance config --format json` prints it,
// against everything the two services may say. What is not listed here is
// refused, whatever its value: a setting that is merely looked for can be
// missed, and `privileged`, a device, the host's processes or a third
// service would pass (re-review of 18 December 2026, RE-B3; ADR 0109).
//
// The directories come in the variables Compose fills them in from,
// ROOTWELL_DATA_DIR, ROOTWELL_KEY_DIR and ROOTWELL_BACKUP_DIR, and each has
// to be mounted at its own place: a file that says one itself, such as
// /var/run/docker.sock, or puts something before or after it, is refused
// (re-review of 22 December 2026, R2E-8; ADR 0115).
import { pathToFileURL } from 'node:url';

const is = (wanted) => (value) => value === wanted;
const object = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const same = (wanted) => (value) => JSON.stringify(value) === JSON.stringify(wanted);
// A key with exactly these members, in any order.
const members = (wanted) => (value) => object(value) &&
  JSON.stringify(Object.entries(value).sort()) === JSON.stringify(Object.entries(wanted).sort());
// Compose prints null for what a service does not say.
const unset = (value) => value === undefined || value === null;

const developmentImage = 'rootwell:local';
const releaseImage = /^ghcr\.io\/denyfirst\/rootwell@sha256:[0-9a-f]{64}$/;

// A whole path in its shortest form, at least two names deep: neither the
// host's root in another spelling (`//`, `/.`, `/srv/..`) nor all of /etc.
const directory = (value) => typeof value === 'string' && /^(\/[A-Za-z0-9_-][A-Za-z0-9._-]*){2,}$/.test(value);

// Exactly these places, each a directory of the host and nothing more said
// about it than whether it is read-only, and that Docker makes the one that
// certificates are handed over in where it is missing.
const delivery = '/delivery';
const mounts = (...targets) => (volumes) => Array.isArray(volumes) &&
  same(targets.sort())(volumes.map((mount) => mount?.target).sort()) &&
  volumes.every((mount) => object(mount) && mount.type === 'bind' && directory(mount.source) &&
    Object.entries(mount).every(([key, value]) => ['type', 'source', 'target', 'read_only'].includes(key) || unset(value) ||
      (mount.target === delivery && key === 'bind' && members({ create_host_path: true })(value))));

const both = {
  image: (value) => value === developmentImage || (typeof value === 'string' && releaseImage.test(value)),
  // The owner of the directories, never root.
  user: (value) => typeof value === 'string' && /^[1-9][0-9]*:[1-9][0-9]*$/.test(value),
  read_only: is(true),
  cap_drop: same(['ALL']),
  security_opt: same(['no-new-privileges:true']),
  pids_limit: is(128),
};
const services = {
  server: {
    ...both,
    network_mode: is('host'),
    // On a stop, rootwelld rewrites its vault file without the pages routine
    // writes freed; Docker waits this long before it kills (ADR 0103).
    stop_grace_period: is('30s'),
    volumes: mounts('/data', '/key', delivery),
    // Anybody who reaches the port can make the server write a line, so
    // Docker keeps its output rotated: three files of at most 10 MB (ADR 0099).
    logging: (value) => object(value) && Object.keys(value).sort().join() === 'driver,options' &&
      value.driver === 'local' && members({ 'max-size': '10m', 'max-file': '3' })(value.options),
    restart: (value) => value === 'unless-stopped' || value === 'no',
  },
  maintenance: {
    ...both,
    profiles: same(['maintenance']),
    network_mode: is('none'),
    volumes: mounts('/data', '/key', '/backup'),
    stdin_open: is(true),
    tty: is(true),
    // What it prints may be a secret: Docker keeps none of it.
    logging: (value) => members({ driver: 'none' })(value) ||
      (object(value) && Object.keys(value).sort().join() === 'driver,options' &&
        value.driver === 'none' && members({})(value.options)),
  },
};

// The variable that names what is mounted at each place.
const variables = { '/data': 'ROOTWELL_DATA_DIR', '/key': 'ROOTWELL_KEY_DIR', '/backup': 'ROOTWELL_BACKUP_DIR' };

export function checkContainerConfig(config, environment) {
  const requireBoundary = (condition, label) => {
    if (!condition) throw new Error(`Compose boundary changed: ${label}`);
  };
  requireBoundary(object(config) && object(config.services), 'services');
  for (const [key, value] of Object.entries(config)) {
    requireBoundary(['name', 'services'].includes(key) || unset(value), key);
  }
  requireBoundary(Object.keys(config.services).sort().join() === 'maintenance,rootwell', 'services');
  const server = config.services.rootwell;
  const maintenance = config.services.maintenance;
  for (const [name, service] of [['server', server], ['maintenance', maintenance]]) {
    requireBoundary(object(service), name);
    for (const [key, value] of Object.entries(service)) {
      if (Object.hasOwn(services[name], key) || unset(value)) continue;
      // The development file builds its image from the Dockerfile; a release
      // starts the one its signature covers and builds nothing.
      requireBoundary(name === 'server' && key === 'build' && service.image === developmentImage &&
        object(value) && Object.keys(value).sort().join() === 'context,dockerfile' &&
        value.dockerfile === 'Dockerfile' && typeof value.context === 'string', `${name}.${key}`);
    }
    for (const [key, holds] of Object.entries(services[name])) {
      requireBoundary(holds(service[key]), `${name}.${key}`);
    }
  }
  requireBoundary(server.image === maintenance.image, 'maintenance.image');
  requireBoundary(server.user === maintenance.user, 'maintenance.user');
  const mount = (service, target) => service.volumes.find((volume) => volume.target === target);
  // Both open the same vault, and the three directories are three.
  for (const target of ['/data', '/key']) {
    requireBoundary(mount(server, target).source === mount(maintenance, target).source, `maintenance.volumes ${target}`);
  }
  requireBoundary(new Set(maintenance.volumes.map((volume) => volume.source)).size === 3, 'maintenance.volumes sources');
  for (const [target, variable] of Object.entries(variables)) {
    if (!directory(environment?.[variable])) throw new Error(`${variable} does not name a directory as a whole path`);
    requireBoundary(mount(maintenance, target).source === environment[variable], `maintenance.volumes ${target} is not ${variable}`);
  }
  // The server reads the instance key and never writes it.
  requireBoundary(mount(server, '/key').read_only === true, 'server.key');
  // It connects to the program that puts certificates in their place, and writes
  // nothing there. That place is one, for the program knows no other (ADR 0136).
  requireBoundary(mount(server, delivery).read_only === true, 'server.delivery');
  requireBoundary(mount(server, delivery).source === '/srv/rootwell/delivery', 'server.delivery source');
  // Maintenance only reads backups: restore never writes or removes one.
  requireBoundary(mount(maintenance, '/backup').read_only === true, 'maintenance.backup');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  let input = '';
  for await (const chunk of process.stdin) {
    input += chunk;
    if (input.length > 1_000_000) throw new Error('Compose configuration is oversized');
  }
  checkContainerConfig(JSON.parse(input), process.env);
}
