import { pathToFileURL } from 'node:url';

function sameTargets(service, expected) {
  const volumes = service?.volumes;
  if (!Array.isArray(volumes)) return false;
  const actual = volumes.map((mount) => mount?.target).sort();
  return JSON.stringify(actual) === JSON.stringify([...expected].sort());
}

export function checkContainerConfig(config) {
  const server = config?.services?.rootwell;
  const maintenance = config?.services?.maintenance;
  const requireBoundary = (condition, label) => {
    if (!condition) throw new Error(`Compose boundary changed: ${label}`);
  };
  for (const [name, service] of [['server', server], ['maintenance', maintenance]]) {
    requireBoundary(service?.read_only === true, `${name}.read_only`);
    requireBoundary(Array.isArray(service.cap_drop) && service.cap_drop.includes('ALL'), `${name}.cap_drop`);
    requireBoundary(Array.isArray(service.security_opt) &&
      service.security_opt.includes('no-new-privileges:true'), `${name}.security_opt`);
    requireBoundary(!service.ports || service.ports.length === 0, `${name}.ports`);
    requireBoundary(!service.environment || Object.keys(service.environment).length === 0, `${name}.environment`);
  }
  requireBoundary(server.network_mode === 'host', 'server.network_mode');
  // On a stop, rootwelld rewrites its vault file without the pages routine
  // writes freed; Docker waits this long before it kills (ADR 0103).
  requireBoundary(server.stop_grace_period === '30s', 'server.stop_grace_period');
  requireBoundary(maintenance.network_mode === 'none', 'maintenance.network_mode');
  requireBoundary(sameTargets(server, ['/data', '/key']), 'server.volumes');
  // The server reads the instance key and never writes it.
  requireBoundary(server.volumes.find((mount) => mount?.target === '/key')?.read_only === true, 'server.key');
  requireBoundary(sameTargets(maintenance, ['/data', '/key', '/backup']), 'maintenance.volumes');
  // Maintenance only reads backups: restore never writes or removes one.
  requireBoundary(maintenance.volumes.find((mount) => mount?.target === '/backup')?.read_only === true, 'maintenance.backup');
  requireBoundary(maintenance.stdin_open === true && maintenance.tty === true, 'maintenance.terminal');
  const logging = maintenance.logging;
  const options = logging?.options;
  requireBoundary(logging?.driver === 'none' &&
    (options === undefined || (options !== null && typeof options === 'object' &&
      !Array.isArray(options) && Object.keys(options).length === 0)),
    'maintenance.logging');
  // Anybody who reaches the port can make the server write a line, so Docker
  // keeps its output rotated: three files of at most 10 MB (ADR 0099).
  const serverOptions = server.logging?.options;
  requireBoundary(server.logging?.driver === 'local' && serverOptions !== null &&
    typeof serverOptions === 'object' && !Array.isArray(serverOptions) &&
    JSON.stringify(Object.entries(serverOptions).sort()) ===
      JSON.stringify([['max-file', '3'], ['max-size', '10m']]),
    'server.logging');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  let input = '';
  for await (const chunk of process.stdin) {
    input += chunk;
    if (input.length > 1_000_000) throw new Error('Compose configuration is oversized');
  }
  checkContainerConfig(JSON.parse(input));
}
