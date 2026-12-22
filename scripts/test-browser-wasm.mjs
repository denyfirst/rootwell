import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import vm from "node:vm";
import { createPrivateKey, generateKeyPairSync } from "node:crypto";

const [wasmPath, runtimePath] = process.argv.slice(2);
if (!wasmPath || !runtimePath) {
  throw new Error("usage: node test-browser-wasm.mjs <wasm> <wasm_exec.js>");
}
// Generated, non-production material: a website certificate and its issuer.
const generated = JSON.parse(execFileSync("go", ["run", "./scripts/generate-convert-fixture.go"], { encoding: "utf8" }));
const leafPEM = Buffer.from(generated.leaf, "base64");
const bundlePEM = Buffer.concat([leafPEM, Buffer.from(generated.issuer, "base64")]);

const runtimeSource = fs.readFileSync(runtimePath, "utf8");
vm.runInThisContext(runtimeSource, { filename: runtimePath });
assert.equal(typeof globalThis.Go, "function", "Go browser runtime did not initialize");

const compiled = await WebAssembly.compile(fs.readFileSync(wasmPath));
const offered = () => Object.keys(globalThis).filter((name) => /^rootwell[A-Z]/.test(name) && name !== "rootwellWasmReady" && name !== "rootwellRole").sort();
// start runs one copy of the engine, naming role the way a worker does, in a
// window when one is named, and returns the functions that copy offered.
async function start(role, window) {
  for (const name of offered()) delete globalThis[name];
  if (role === undefined) delete globalThis.rootwellRole;
  else globalThis.rootwellRole = role;
  if (window) globalThis[window] = {};
  const ready = new Promise((resolve) => { globalThis.rootwellWasmReady = resolve; });
  const go = new globalThis.Go();
  void go.run(await WebAssembly.instantiate(compiled, go.importObject));
  await Promise.race([ready, new Promise((_, reject) => setTimeout(() => reject(new Error("Rootwell browser engine readiness timed out")), 5000).unref())]);
  delete globalThis.rootwellRole;
  if (window) delete globalThis[window];
  return Object.fromEntries(offered().map((name) => [name, globalThis[name]]));
}

// A page's copy offers only the public functions: nothing in a page parses a
// private key, a PFX or a request (audit RW-20, ADR 0106). Each worker's copy
// offers only its own. A window is always a page, whatever role it names, and
// a role the engine does not know is a page too.
const publicFunctions = ["rootwellAnalyze", "rootwellCompare", "rootwellExplore", "rootwellExport", "rootwellExportBundle",
  "rootwellExportVerifiedExplicit", "rootwellExportVerifiedSimple", "rootwellInspect", "rootwellInspectMaxBytes",
  "rootwellVerifyExplicit", "rootwellVerifySimple"];
const roles = {
  file: ["rootwellReadFile", "rootwellUnlockKey"],
  "private-key": ["rootwellPrivateExport", "rootwellPrivateInspect"],
  pfx: ["rootwellPFXInspect", "rootwellPFXOutput"],
  "certificate-pfx": ["rootwellPFXImport"],
  csr: ["rootwellCSROperate", "rootwellCertificateKeyMatch"],
};
const page = await start(undefined);
assert.deepEqual(Object.keys(page), publicFunctions, "a page's engine offers only the public functions");
const engines = { page };
for (const [role, names] of Object.entries(roles)) {
  engines[role] = await start(role);
  assert.deepEqual(Object.keys(engines[role]), names, role + " worker's engine offers only its own functions");
}
for (const window of ["window", "document"]) {
  assert.deepEqual(Object.keys(await start("file", window)), publicFunctions, "a " + window + " that names the file role is still a page");
}
assert.deepEqual(Object.keys(await start("anything-else")), publicFunctions, "an unknown role is a page");
// The rest of this test calls each function on its own role's copy.
for (const name of offered()) delete globalThis[name];
for (const offeredFunctions of Object.values(engines)) Object.assign(globalThis, offeredFunctions);

assert.equal(typeof globalThis.rootwellInspect, "function");
assert.equal(typeof globalThis.rootwellExplore, "function");
assert.equal(typeof globalThis.rootwellAnalyze, "function");
assert.equal(typeof globalThis.rootwellExportBundle, "function");
assert.equal(typeof globalThis.rootwellVerifySimple, "function");
assert.equal(typeof globalThis.rootwellVerifyExplicit, "function");
assert.equal(typeof globalThis.rootwellExportVerifiedSimple, "function");
assert.equal(typeof globalThis.rootwellExportVerifiedExplicit, "function");
assert.equal(typeof globalThis.rootwellExport, "function");
assert.equal(typeof globalThis.rootwellPrivateInspect, "function");
assert.equal(typeof globalThis.rootwellPrivateExport, "function");
assert.equal(globalThis.rootwellInspectMaxBytes, 16 * 1024 * 1024);

const keyPair = generateKeyPairSync("ec", { namedCurve: "prime256v1", privateKeyEncoding: { type: "pkcs8", format: "pem" }, publicKeyEncoding: { type: "spki", format: "pem" } });
const privateSource = new TextEncoder().encode(keyPair.privateKey);
const privateSummary = JSON.parse(globalThis.rootwellPrivateInspect(privateSource, new Uint8Array()));
assert.equal(privateSummary.ok, true);
assert.equal(privateSummary.result.input_format, "pkcs8-pem");
assert.equal(privateSummary.result.algorithm, "ECDSA");
const externalPassword = new TextEncoder().encode("test-only-external-password");
const externalEncrypted = new TextEncoder().encode(createPrivateKey(keyPair.privateKey).export({
  type: "pkcs8", format: "pem", cipher: "aes-256-cbc", passphrase: "test-only-external-password"
}));
const externalSummary = JSON.parse(globalThis.rootwellPrivateInspect(externalEncrypted, externalPassword));
assert.equal(externalSummary.ok, true, "independently generated encrypted PKCS#8 import failed");
assert.equal(externalSummary.result.public_fingerprint, privateSummary.result.public_fingerprint);
externalPassword.fill(0);
externalEncrypted.fill(0);
const exportPassword = new TextEncoder().encode("non-production-browser-password-12345");
const encryptedKey = globalThis.rootwellPrivateExport(privateSource, privateSummary.result.public_fingerprint, new Uint8Array(), "encrypted-pkcs8-pem", exportPassword);
assert.equal(encryptedKey.ok, true);
assert.match(encryptedKey.result.filename, /^rootwell-encrypted-key-[0-9a-f]{16}-[0-9a-f]{32}\.pem$/);
const encryptedText = new TextDecoder().decode(encryptedKey.result.bytes);
assert.match(encryptedText, /^-----BEGIN ENCRYPTED PRIVATE KEY-----\n/);
assert.equal(createPrivateKey({ key: encryptedText, passphrase: "non-production-browser-password-12345" }).asymmetricKeyType, "ec");
const locked = JSON.parse(globalThis.rootwellPrivateInspect(encryptedKey.result.bytes, new Uint8Array()));
assert.equal(locked.error, "input-password-required");
const unlocked = JSON.parse(globalThis.rootwellPrivateInspect(encryptedKey.result.bytes, exportPassword));
assert.equal(unlocked.ok, true);
assert.equal(unlocked.result.input_format, "encrypted-pkcs8-pem");
assert.equal(unlocked.result.public_fingerprint, privateSummary.result.public_fingerprint);
const wrongInputPassword = JSON.parse(globalThis.rootwellPrivateInspect(encryptedKey.result.bytes, new TextEncoder().encode("wrong-password")));
assert.equal(wrongInputPassword.ok, false);
const plaintextKey = globalThis.rootwellPrivateExport(encryptedKey.result.bytes, unlocked.result.public_fingerprint, exportPassword, "sec1-pem", new Uint8Array());
assert.equal(plaintextKey.ok, true);
assert.match(new TextDecoder().decode(plaintextKey.result.bytes), /^-----BEGIN EC PRIVATE KEY-----\n/);
assert.equal(createPrivateKey({ key: new TextDecoder().decode(plaintextKey.result.bytes) }).asymmetricKeyType, "ec");
plaintextKey.result.bytes.fill(0);
const wrongPrivateFingerprint = globalThis.rootwellPrivateExport(privateSource, "AA:".repeat(31) + "AA", new Uint8Array(), "encrypted-pkcs8-pem", exportPassword);
assert.equal(wrongPrivateFingerprint.ok, false);
assert.equal(wrongPrivateFingerprint.result, null);
const malformedPrivate = JSON.parse(globalThis.rootwellPrivateInspect(new TextEncoder().encode("private-secret-sentinel"), new Uint8Array()));
assert.equal(malformedPrivate.ok, false);
assert.equal(JSON.stringify(malformedPrivate).includes("private-secret-sentinel"), false);
encryptedKey.result.bytes.fill(0);
exportPassword.fill(0);
privateSource.fill(0);

const verifyFixture = JSON.parse(execFileSync("go", ["run", "./scripts/generate-browser-verify-fixture.go"], { encoding: "utf8" }));
const encodePublic = (value) => new TextEncoder().encode(value);
const verifySource = encodePublic(verifyFixture.source);
const verifyLeaf = encodePublic(verifyFixture.leaf);
const verifyIntermediate = encodePublic(verifyFixture.intermediate);
const verifyRoot = encodePublic(verifyFixture.root);
const simpleVerification = JSON.parse(globalThis.rootwellVerifySimple(
  [verifySource], verifyRoot, verifyFixture.hostname, verifyFixture.evaluated_at));
const explicitVerification = JSON.parse(globalThis.rootwellVerifyExplicit(
  verifyLeaf, verifyIntermediate, verifyRoot, verifyFixture.hostname, verifyFixture.evaluated_at));
assert.equal(simpleVerification.ok, true, JSON.stringify(simpleVerification.error));
assert.equal(explicitVerification.ok, true, JSON.stringify(explicitVerification.error));
assert.equal(simpleVerification.result.trust_source, "explicit-file");
assert.equal(simpleVerification.result.root_pin, "not-provided");
assert.equal(simpleVerification.result.ignored_source_roots, 1);
assert.equal(simpleVerification.result.chain.length, 3);
assert.deepEqual(simpleVerification.result.chain, explicitVerification.result.chain);
const noTrust = JSON.parse(globalThis.rootwellVerifySimple(
  [verifySource], new Uint8Array(0), verifyFixture.hostname, verifyFixture.evaluated_at));
assert.equal(noTrust.ok, false);
assert.equal(noTrust.result, null);
const wrongHostname = JSON.parse(globalThis.rootwellVerifyExplicit(
  verifyLeaf, verifyIntermediate, verifyRoot, "other.rootwell.invalid", verifyFixture.evaluated_at));
assert.equal(wrongHostname.ok, false);
assert.equal(wrongHostname.error.code, "hostname-mismatch");
const invalidTime = JSON.parse(globalThis.rootwellVerifyExplicit(
  verifyLeaf, verifyIntermediate, verifyRoot, verifyFixture.hostname, "yesterday"));
assert.equal(invalidTime.ok, false);
assert.equal(invalidTime.error.code, "invalid-time");
const secretSource = encodePublic("-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n");
const secretVerification = JSON.parse(globalThis.rootwellVerifySimple(
  [secretSource], verifyRoot, verifyFixture.hostname, verifyFixture.evaluated_at));
assert.equal(secretVerification.ok, false);
assert.equal(secretVerification.error.code, "invalid-public-source");
const verifiedFingerprints = simpleVerification.result.chain.map((member) => member.SHA256Fingerprint);
const rootFingerprint = verifiedFingerprints.at(-1);
const pinnedSimple = JSON.parse(globalThis.rootwellVerifySimple(
  [verifySource], verifyRoot, verifyFixture.hostname, verifyFixture.evaluated_at, rootFingerprint));
const pinnedExplicit = JSON.parse(globalThis.rootwellVerifyExplicit(
  verifyLeaf, verifyIntermediate, verifyRoot, verifyFixture.hostname, verifyFixture.evaluated_at,
  rootFingerprint.replaceAll(":", "").toLowerCase()));
assert.equal(pinnedSimple.ok, true);
assert.equal(pinnedSimple.result.root_pin, "matched");
assert.equal(pinnedExplicit.ok, true);
assert.equal(pinnedExplicit.result.root_pin, "matched");
for (const pin of ["00".repeat(32), rootFingerprint.slice(0, -3), rootFingerprint + ":00"]) {
  const refused = JSON.parse(globalThis.rootwellVerifySimple(
    [verifySource], verifyRoot, verifyFixture.hostname, verifyFixture.evaluated_at, pin));
  assert.equal(refused.ok, false);
  assert.equal(refused.result, null);
  assert.equal(refused.error.code, pin.length === 64 ? "root-pin-mismatch" : pin.length > 95 ? "invalid-browser-request" : "invalid-root-pin");
}
const simpleFullchain = globalThis.rootwellExportVerifiedSimple(
  [verifySource], verifyRoot, verifyFixture.hostname, verifyFixture.evaluated_at, verifiedFingerprints);
const explicitFullchain = globalThis.rootwellExportVerifiedExplicit(
  verifyLeaf, verifyIntermediate, verifyRoot, verifyFixture.hostname, verifyFixture.evaluated_at, verifiedFingerprints);
assert.equal(simpleFullchain.ok, true, simpleFullchain.error);
assert.equal(explicitFullchain.ok, true, explicitFullchain.error);
assert.equal(simpleFullchain.result.trust_source, "explicit-file");
assert.equal(simpleFullchain.result.root_included, false);
assert.deepEqual(Array.from(simpleFullchain.result.fingerprints), verifiedFingerprints.slice(0, -1));
assert.deepEqual(Array.from(simpleFullchain.result.bytes), Array.from(explicitFullchain.result.bytes));
const fullchainExploration = JSON.parse(globalThis.rootwellExplore(simpleFullchain.result.bytes));
assert.equal(fullchainExploration.ok, true);
assert.deepEqual(fullchainExploration.result.certificates.map((member) => member.sha256), verifiedFingerprints.slice(0, -1));
const changedFullchain = globalThis.rootwellExportVerifiedSimple(
  [verifySource], verifyRoot, verifyFixture.hostname, verifyFixture.evaluated_at,
  [verifiedFingerprints[0], verifiedFingerprints[2], verifiedFingerprints[1]]);
assert.equal(changedFullchain.ok, false);
assert.equal(changedFullchain.result, null);
assert.equal(changedFullchain.error, "changed-verification");
const untrustedFullchain = globalThis.rootwellExportVerifiedSimple(
  [verifySource], new Uint8Array(0), verifyFixture.hostname, verifyFixture.evaluated_at, verifiedFingerprints);
assert.equal(untrustedFullchain.ok, false);
assert.equal(untrustedFullchain.result, null);
simpleFullchain.result.bytes.fill(0);
explicitFullchain.result.bytes.fill(0);
secretSource.fill(0);
verifySource.fill(0);
verifyLeaf.fill(0);
verifyIntermediate.fill(0);
verifyRoot.fill(0);

const certificate = new Uint8Array(leafPEM);
const explored = JSON.parse(globalThis.rootwellExplore(certificate));
const success = JSON.parse(globalThis.rootwellInspect(certificate));
certificate.fill(0);
assert.equal(explored.schema_version, "rootwell.browser.explore.v1");
assert.equal(explored.ok, true);
assert.equal(explored.error, null);
assert.equal(explored.result.count, 1);
assert.equal(explored.result.verification, "not-performed");
assert.equal(explored.result.trust_anchor, "not-selected");
assert.equal(explored.result.certificates[0].subject, "CN=shop.test");
assert.match(explored.result.certificates[0].not_before, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
assert.match(explored.result.certificates[0].not_after, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);

const bundle = new Uint8Array(bundlePEM);
const bundleResponse = JSON.parse(globalThis.rootwellExplore(bundle));
const analyzed = JSON.parse(globalThis.rootwellAnalyze([bundle]));
assert.equal(analyzed.ok, true);
assert.equal(analyzed.result.verification, "not-performed");
assert.equal(analyzed.result.trust_anchor, "not-selected");
assert.equal(analyzed.result.certificates.length, 2);
assert.equal(analyzed.result.certificates[0].sha256, bundleResponse.result.certificates[0].sha256);
assert.equal(bundleResponse.ok, true);
assert.equal(bundleResponse.result.count, 2);
assert.equal(bundleResponse.result.verification, "not-performed");
assert.equal(bundleResponse.result.trust_anchor, "not-selected");
assert.equal(bundleResponse.result.certificates[1].subject, "CN=Synthetic Convert Issuing CA");
const secondFingerprint = bundleResponse.result.certificates[1].sha256;
const expectedFingerprints = bundleResponse.result.certificates.map((item) => item.sha256);
const combined = globalThis.rootwellExportBundle([bundle], expectedFingerprints, expectedFingerprints);
assert.equal(combined.schema_version, "rootwell.browser.bundle-export.v1");
assert.equal(combined.ok, true, combined.error);
assert.match(combined.result.filename, /^rootwell-public-bundle-[0-9a-f]{32}\.pem$/);
assert.deepEqual(Array.from(combined.result.fingerprints), expectedFingerprints);
const combinedParsed = JSON.parse(globalThis.rootwellExplore(combined.result.bytes));
assert.equal(combinedParsed.ok, true);
assert.deepEqual(combinedParsed.result.certificates.map((item) => item.sha256), expectedFingerprints);
combined.result.bytes.fill(0);
const changedBundle = globalThis.rootwellExportBundle([bundle], [secondFingerprint, expectedFingerprints[0]], [secondFingerprint]);
assert.equal(changedBundle.ok, false);
assert.equal(changedBundle.error, "changed-public-source");
for (const format of ["pem", "der"]) {
  const exported = globalThis.rootwellExport(bundle, secondFingerprint, format);
  assert.equal(exported.schema_version, "rootwell.browser.export.v1");
  assert.equal(exported.ok, true);
  assert.equal(exported.error, null);
  assert.equal(exported.result.encoding, format);
  assert.equal(exported.result.fingerprint, secondFingerprint);
  const fingerprintPrefix = secondFingerprint.replaceAll(":", "").slice(0, 16).toLowerCase();
  assert.match(exported.result.filename, new RegExp(`^rootwell-public-${fingerprintPrefix}-[0-9a-f]{32}\\.${format}$`));
  assert.equal(exported.result.bytes instanceof Uint8Array, true);
  const reparsed = JSON.parse(globalThis.rootwellExplore(exported.result.bytes));
  assert.equal(reparsed.ok, true);
  assert.equal(reparsed.result.count, 1);
  assert.equal(reparsed.result.certificates[0].sha256, secondFingerprint);
  if (format === "der") {
    const detail = JSON.parse(globalThis.rootwellInspect(exported.result.bytes));
    assert.equal(detail.ok, true);
    assert.equal(detail.result.encoding, "der");
    assert.equal(detail.result.fingerprints.sha256, secondFingerprint);
    assert.equal(detail.result.subject, bundleResponse.result.certificates[1].subject);
    assert.equal(detail.result.issuer, bundleResponse.result.certificates[1].issuer);
    assert.equal(detail.result.validity.not_before, bundleResponse.result.certificates[1].not_before);
    assert.equal(detail.result.validity.not_after, bundleResponse.result.certificates[1].not_after);
  }
  exported.result.bytes.fill(0);
}
const missingExport = globalThis.rootwellExport(bundle, "00:".repeat(31) + "00", "pem");
assert.equal(missingExport.ok, false);
assert.equal(missingExport.result, null);
assert.equal(missingExport.error, "certificate-not-found");
const unsafeFormatExport = globalThis.rootwellExport(bundle, secondFingerprint, "pfx");
assert.equal(unsafeFormatExport.ok, false);
assert.equal(unsafeFormatExport.error, "invalid-browser-request");
bundle.fill(0);
assert.equal(success.schema_version, "rootwell.browser.inspect.v1");
assert.equal(success.ok, true);
assert.equal(success.error, null);
assert.equal(success.result.schema_version, "rootwell.inspect.x509.v1");
assert.equal(success.result.subject, "CN=shop.test");
assert.deepEqual(success.result.subject_alternative_names.dns, ["shop.test", "www.shop.test"]);

const marker = "malformed-sensitive-marker";
const malformed = new TextEncoder().encode(marker);
const refusalText = globalThis.rootwellInspect(malformed);
malformed.fill(0);
const refusal = JSON.parse(refusalText);
assert.equal(refusal.ok, false);
assert.equal(refusal.result, null);
assert.equal(refusal.error.code, "invalid-certificate");
assert.equal(refusalText.includes(marker), false, "browser failure echoed input");

const secret = new TextEncoder().encode("-----BEGIN PRIVATE KEY-----\nsecret-marker\n-----END PRIVATE KEY-----");
const secretResponseText = globalThis.rootwellExplore(secret);
const secretExport = globalThis.rootwellExport(secret, secondFingerprint, "pem");
const secretBundleExport = globalThis.rootwellExportBundle([secret], [secondFingerprint], [secondFingerprint]);
secret.fill(0);
const secretResponse = JSON.parse(secretResponseText);
assert.equal(secretResponse.ok, false);
assert.equal(secretResponse.result, null);
assert.equal(secretResponse.error.code, "unsupported-public-bundle");
assert.equal(secretResponseText.includes("secret-marker"), false);
assert.equal(secretExport.ok, false);
assert.equal(secretExport.result, null);
assert.equal(secretExport.error, "invalid-public-source");
assert.equal(secretBundleExport.ok, false);
assert.equal(secretBundleExport.result, null);
assert.equal(secretBundleExport.error, "invalid-public-source");

const duplicateBundle = new Uint8Array(leafPEM);
const duplicateInput = new Uint8Array(duplicateBundle.length * 2);
duplicateInput.set(duplicateBundle);
duplicateInput.set(duplicateBundle, duplicateBundle.length);
duplicateBundle.fill(0);
const duplicateResponse = JSON.parse(globalThis.rootwellExplore(duplicateInput));
const duplicateExport = globalThis.rootwellExport(duplicateInput, secondFingerprint, "der");
const duplicateBundleExport = globalThis.rootwellExportBundle([duplicateInput], [secondFingerprint], [secondFingerprint]);
duplicateInput.fill(0);
assert.equal(duplicateResponse.ok, false);
assert.equal(duplicateResponse.result, null);
assert.equal(duplicateResponse.error.code, "duplicate-certificate");
assert.equal(duplicateExport.ok, false);
assert.equal(duplicateExport.error, "invalid-public-source");
assert.equal(duplicateBundleExport.ok, false);
assert.equal(duplicateBundleExport.result, null);
assert.equal(duplicateBundleExport.error, "invalid-public-source");

const oversized = new Uint8Array(globalThis.rootwellInspectMaxBytes + 1);
const oversizedResponse = JSON.parse(globalThis.rootwellInspect(oversized));
oversized.fill(0);
assert.equal(oversizedResponse.ok, false);
assert.equal(oversizedResponse.error.code, "input-too-large");

const oversizedExplore = new Uint8Array(globalThis.rootwellInspectMaxBytes + 1);
const oversizedExploreResponse = JSON.parse(globalThis.rootwellExplore(oversizedExplore));
const oversizedExport = globalThis.rootwellExport(oversizedExplore, secondFingerprint, "pem");
const oversizedBundleExport = globalThis.rootwellExportBundle([oversizedExplore], [secondFingerprint], [secondFingerprint]);
oversizedExplore.fill(0);
assert.equal(oversizedExploreResponse.ok, false);
assert.equal(oversizedExploreResponse.error.code, "input-too-large");
assert.equal(oversizedExport.ok, false);
assert.equal(oversizedExport.error, "input-too-large");
assert.equal(oversizedBundleExport.error, "input-too-large");

const invalidRequest = JSON.parse(globalThis.rootwellInspect("not a byte array"));
assert.equal(invalidRequest.ok, false);
assert.equal(invalidRequest.error.code, "invalid-browser-request");

const invalidExploreRequest = JSON.parse(globalThis.rootwellExplore("not a byte array"));
assert.equal(invalidExploreRequest.ok, false);
assert.equal(invalidExploreRequest.error.code, "invalid-browser-request");
const invalidExportRequest = globalThis.rootwellExport("not a byte array", secondFingerprint, "pem");
assert.equal(invalidExportRequest.ok, false);
assert.equal(invalidExportRequest.error, "invalid-browser-request");
const invalidBundleRequest = globalThis.rootwellExportBundle(["not a byte array"], [secondFingerprint], [secondFingerprint]);
assert.equal(invalidBundleRequest.ok, false);
assert.equal(invalidBundleRequest.error, "invalid-browser-request");

// readFile says what a file holds and hands its parts on in strict form.
{
  const bytes = (name) => Uint8Array.from(Buffer.from(generated[name], "base64"));
  const read = (input) => globalThis.rootwellReadFile(input);
  const pemCount = (value) => (Buffer.from(value).toString().match(/-----BEGIN CERTIFICATE-----/g) || []).length;
  for (const [name, kind, certificates, key] of [
    ["leaf", "certificates", 1, null], ["p7b", "certificates", 2, null], ["bom_leaf", "certificates", 1, null],
    ["combined", "certificates-and-key", 2, "-----BEGIN PRIVATE KEY-----"], ["nodes", "certificates-and-key", 2, "-----BEGIN PRIVATE KEY-----"],
    ["ec_params_key", "key", 0, "-----BEGIN EC PRIVATE KEY-----"], ["old_key", "key", 0, "-----BEGIN EC PRIVATE KEY-----"],
    ["pfx_legacy", "pfx", 0, null], ["pfx_empty", "pfx", 0, null],
  ]) {
    const answer = read(bytes(name));
    assert.equal(answer.ok, true, name + ": " + answer.error);
    assert.equal(answer.result.kind, kind, name);
    assert.equal(answer.result.certificates ? pemCount(answer.result.certificates) : 0, certificates, name);
    if (key) assert.ok(Buffer.from(answer.result.key).toString().startsWith(key), name);
    else assert.equal(answer.result.key, null, name);
  }
  assert.equal(read(bytes("old_key")).result.key_old_style, true);
  assert.equal(read(bytes("locked_key")).result.key_locked, true);
  for (const [input, code] of [[new TextEncoder().encode("hello\n"), "unreadable"], [bytes("csr"), "certificate-request"],
    [bytes("large_key"), "key-too-large"], [bytes("many_names"), "certificate-value-limit"], [new Uint8Array(0), "empty-input"], ["not bytes", "unreadable"]]) {
    const answer = read(input);
    assert.equal(answer.ok, false);
    assert.equal(answer.error, code);
    assert.equal(answer.result, null);
  }
  const oldKey = read(bytes("old_key")).result.key;
  const opened = globalThis.rootwellUnlockKey(oldKey, new TextEncoder().encode(generated.key_password));
  assert.equal(opened.ok, true);
  assert.equal(createPrivateKey(Buffer.from(opened.result.key)).asymmetricKeyType, "ec");
  assert.equal(globalThis.rootwellUnlockKey(oldKey, new TextEncoder().encode("wrong")).error, "wrong-password");
  assert.equal(globalThis.rootwellUnlockKey(oldKey, new Uint8Array(0)).error, "input-password-required");
  // The private key reader opens the same old-style key, and says when a
  // password is wrong.
  const inspected = JSON.parse(globalThis.rootwellPrivateInspect(bytes("old_key"), new TextEncoder().encode(generated.key_password)));
  assert.equal(inspected.ok, true);
  assert.equal(JSON.parse(globalThis.rootwellPrivateInspect(bytes("old_key"), new TextEncoder().encode("wrong"))).error, "wrong-password");
  assert.equal(JSON.parse(globalThis.rootwellPrivateInspect(bytes("locked_key"), new TextEncoder().encode("wrong"))).error, "wrong-password");
  assert.equal(JSON.parse(globalThis.rootwellPrivateInspect(bytes("ec_params_key"), new Uint8Array(0))).ok, true);

  // What costs too much to read is named, by every function that meets it,
  // and never called a wrong password.
  const none = new Uint8Array(0);
  const keyPassword = new TextEncoder().encode(generated.key_password);
  const pfxPassword = new TextEncoder().encode(generated.pfx_password);
  const wrong = new TextEncoder().encode("wrong");
  for (const [name, password] of [["private_large", none], ["locked_large", keyPassword], ["old_large", keyPassword]]) {
    assert.deepEqual(JSON.parse(globalThis.rootwellPrivateInspect(bytes(name), password)), { schema_version: "rootwell.browser.private-convert.v1", ok: false, result: null, error: "private-key-too-large" }, name);
    const exported = globalThis.rootwellPrivateExport(bytes(name), password, "AA:".repeat(31) + "AA", "pkcs8-pem", none);
    assert.equal(exported.ok, false, name);
    assert.equal(exported.result, null, name);
    const matched = JSON.parse(globalThis.rootwellCertificateKeyMatch(bytes("leaf"), bytes(name), password));
    assert.deepEqual([matched.ok, matched.error, matched.records], [false, "private-key-too-large", null], name);
  }
  assert.equal(JSON.parse(globalThis.rootwellPrivateInspect(bytes("locked_large"), wrong)).error, "wrong-password");
  assert.equal(read(bytes("private_large")).ok, true, "the file holds a key; the key reader measures it");
  assert.equal(globalThis.rootwellUnlockKey(read(bytes("old_large")).result.key, keyPassword).error, "private-key-too-large");
  assert.equal(JSON.parse(globalThis.rootwellAnalyze([bytes("tangled")])).error, "too-much-checking");
  assert.equal(JSON.parse(globalThis.rootwellAnalyze([bytes("leaf"), bytes("issuer"), bytes("root")])).result.certificates.length, 3);
  assert.equal(JSON.parse(globalThis.rootwellExplore(bytes("many_names"))).ok, false);
  for (const [name, code] of [["pfx_large", "pfx-key-too-large"], ["pfx_far_large", "pfx-key-too-large"], ["pfx_tangled", "pfx-too-much-checking"],
    ["pfx_many_names", "pfx-certificate-value-limit"], ["pfx_large_cert", "pfx-certificate-key-too-large"]]) {
    assert.equal(JSON.parse(globalThis.rootwellPFXInspect(bytes(name), pfxPassword)).error, code, name);
    assert.equal(globalThis.rootwellPFXImport(bytes(name), pfxPassword).error, code, name);
  }
  assert.equal(JSON.parse(globalThis.rootwellPFXInspect(bytes("pfx_large"), wrong)).error, "pfx-wrong-password");
  assert.equal(JSON.parse(globalThis.rootwellPFXInspect(bytes("pfx_far_large"), wrong)).error, "pfx-key-too-large", "refused before the password is tried");
}

console.log("Rootwell browser WebAssembly integration passed.");
process.exit(0);
