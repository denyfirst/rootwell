// The lines of docs/RECOVERY.md that people paste to trust Rootwell's
// certificate authority, run as they stand there (ADR 0130). They change what a
// computer trusts, so what matters is what they refuse: a file with another
// fingerprint, no file, a broken one and no answer. Nothing is trusted here:
// the command that would do it is a stand-in that writes down what it was given.
//
// The Windows lines run in Windows PowerShell, and in PowerShell 7 where it is
// installed. The others run in sh, which on Windows only Git brings.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { X509Certificate } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const windows = process.platform === "win32";
const read = (name) => fs.readFileSync(fileURLToPath(new URL("../" + name, import.meta.url)), "utf8").replaceAll("\r\n", "\n");
const guide = read("docs/RECOVERY.md");
const start = guide.indexOf("\n## Trust Rootwell's certificate authority\n");
assert.ok(start > 0, "the guide has the section that install.sh links to");
const section = guide.slice(start + 1, guide.indexOf("\n## ", start + 4));
const blocks = [...section.matchAll(/^( *)```(sh|powershell)\n([\s\S]*?)^\1```$/gm)].map(([, indent, language, body]) =>
  ({ language, body: body.split("\n").map((line) => line.slice(indent.length)).join("\n") }));
assert.deepEqual(blocks.map((b) => b.language), ["sh", "powershell", "sh", "sh"], "the server's line, then Windows, macOS and Linux");
const [server, forWindows, forMac, forLinux] = blocks.map((b) => b.body);
// The step of install.sh that sends people here says what the section holds.
assert.match(read("scripts/install.sh"), /docs\/RECOVERY\.md#trust-rootwells-certificate-authority\n/);

const work = fs.mkdtempSync(path.join(os.tmpdir(), "rootwell-trust-"));
const downloads = path.join(work, "Downloads");
const stubs = path.join(work, "bin");
const trusted = path.join(work, "trusted");
fs.mkdirSync(stubs);
const run = (command, args, options = {}) => {
  const done = spawnSync(command, args, { encoding: "utf8", timeout: 60000, ...options });
  if (done.error) throw done.error;
  return done;
};
const authority = (name) => {
  const file = path.join(work, name + ".pem");
  const made = run("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
    "-subj", "/O=Rootwell/CN=" + name, "-keyout", path.join(work, "key"), "-out", file]);
  assert.equal(made.status, 0, made.stderr);
  const pem = fs.readFileSync(file, "utf8");
  return { pem, fingerprint: new X509Certificate(pem).fingerprint256 };
};

try {
  const mine = authority("mine");
  const other = authority("other");
  assert.match(mine.fingerprint, /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
  const broken = "-----BEGIN CERTIFICATE-----\nnot one\n-----END CERTIFICATE-----\n";
  const right = "rootwell-ca (2).pem";
  // What the browser may have left there: a broken file, an older server's, and
  // this one's, under the names it gives a second and a third download.
  const all = { "rootwell-ca.pem": broken, "rootwell-ca (1).pem": other.pem, [right]: mine.pem, "holiday.pem": mine.pem };
  const { [right]: _, ...without } = all;
  const cases = [
    ["the right one among others", all, mine.fingerprint, right],
    ["with spaces around it", all, "  " + mine.fingerprint + "  ", right],
    ["the older server's", all, other.fingerprint, "rootwell-ca (1).pem"],
    ["a fingerprint no file has", all, mine.fingerprint.replace(/^../, (two) => (two === "00" ? "11" : "00")), null],
    ["a fingerprint cut short", all, mine.fingerprint.slice(0, 47), null],
    ["the word before it as well", all, "SHA256 Fingerprint=" + mine.fingerprint, null],
    ["nothing typed", all, "", null],
    ["a star", all, "*", null],
    ["right, but only under another name", without, mine.fingerprint, null],
    ["no file at all", {}, mine.fingerprint, null],
  ];
  const lay = (folder, files) => {
    fs.rmSync(folder, { recursive: true, force: true });
    fs.mkdirSync(folder, { recursive: true });
    for (const [name, body] of Object.entries(files)) fs.writeFileSync(path.join(folder, name), body);
    fs.rmSync(trusted, { force: true });
  };
  const given = () => (fs.existsSync(trusted) ? fs.readFileSync(trusted, "utf8").trim().split("\n").map((line) => line.trim()) : []);
  const ran = [];

  if (windows) {
    const asked = "(New-Object -ComObject Shell.Application).Namespace('shell:Downloads').Self.Path";
    assert.equal(forWindows.split(asked).length, 2, "the lines ask Windows where its downloads are, once");
    const file = path.join(work, "lines.ps1");
    const quoted = (text) => "'" + text.replaceAll("'", "''") + "'";
    for (const shell of ["powershell.exe", "pwsh.exe"]) {
      if (spawnSync(shell, ["-NoProfile", "-Command", "exit 0"], { timeout: 60000 }).status !== 0) {
        assert.notEqual(shell, "powershell.exe", "Windows PowerShell runs");
        continue;
      }
      const script = (typed) => [
        "function Read-Host { param($Prompt) $env:TYPED }",
        "function Import-Certificate { param($FilePath, $CertStoreLocation) [IO.File]::AppendAllText(" + quoted(trusted) + ", \"$CertStoreLocation|$(Split-Path -Leaf $FilePath)`n\") }",
        forWindows.replace(asked, () => quoted(downloads)),
      ].join("\n");
      for (const [what, files, typed, expected] of cases) {
        lay(downloads, files);
        fs.writeFileSync(file, "\ufeff" + script());
        const done = run(shell, ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", file], { env: { ...process.env, TYPED: typed } });
        assert.deepEqual(given(), expected ? ["Cert:\\CurrentUser\\Root|" + expected] : [], `${shell}, ${what}: ${done.stdout}${done.stderr}`);
        assert.equal(/^STOP: .*Nothing was trusted\./m.test(done.stdout.replace(/\r?\n(?=\S)/g, " ")), !expected, `${shell}, ${what}: ${done.stdout}`);
      }
      ran.push(shell);
    }
  }

  if (!windows || spawnSync("sh", ["-c", "exit 0"]).status === 0) {
    const program = (name, body) => fs.writeFileSync(path.join(stubs, name), "#!/bin/sh\n" + body + "\n", { mode: 0o755 });
    const sh = (lines, input, extra = {}) => run("sh", ["-c", lines], { input,
      env: { ...process.env, HOME: work.replaceAll("\\", "/"), PATH: stubs + path.delimiter + process.env.PATH, TRUSTED: trusted.replaceAll("\\", "/"), ...extra } });
    // Each argument on a line of its own: a name with a space is one argument.
    program("security", 'for a in "$@"; do printf "%s\\n" "$a"; done >>"$TRUSTED"');
    program("xdg-user-dir", '[ -n "${FOLDER:-}" ] && printf "%s\\n" "$FOLDER"');
    // Git's sh writes a Windows path its own way.
    const home = sh('printf "%s" "$HOME"', "").stdout;
    for (const [what, files, typed, expected] of cases) {
      lay(downloads, files);
      const mac = sh(forMac, typed + "\n");
      assert.deepEqual(given(), expected ? ["add-trusted-cert", "-r", "trustRoot", "-p", "ssl", "-k",
        home + "/Library/Keychains/login.keychain-db", home + "/Downloads/" + expected] : [], `macOS, ${what}: ${mac.stdout}${mac.stderr}`);
      assert.equal(/STOP: .*Nothing was trusted\.\n$/.test(mac.stdout), !expected, `macOS, ${what}: ${mac.stdout}`);

      // Linux names the folder in the person's language, and xdg-user-dir knows it.
      // Git's openssl on Windows opens no such name, so there it is a plain one.
      for (const folder of ["Downloads", windows ? "Descargas" : "Téléchargements"]) {
        lay(path.join(work, folder), files);
        const linux = sh(forLinux, typed + "\n", { FOLDER: folder === "Downloads" ? "" : home + "/" + folder });
        assert.deepEqual(given(), [], "on Linux the lines trust nothing themselves");
        if (expected) assert.match(linux.stdout, new RegExp("import it: " + (home + "/" + folder + "/" + expected).replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "\\n$"), `Linux, ${what}`);
        else assert.match(linux.stdout, /STOP: .*Import none of them\.\n$/, `Linux, ${what}: ${linux.stdout}`);
        if (folder !== "Downloads") fs.rmSync(path.join(work, folder), { recursive: true });
      }
    }

    // The server's line finds what rootwelld prints at its start, the last one:
    // after serving-names the authority is another than at the first start.
    assert.match(read("cmd/rootwelld/main.go"), /check that its SHA-256 fingerprint is\\n {2}%s\\n/);
    program("sudo", `[ "$*" = "docker compose logs --no-log-prefix rootwell" ] || exit 9
for f in "${other.fingerprint}" "${mine.fingerprint}"; do
printf 'Rootwell is available at https://localhost:4180.\\nBrowsers trust it once: check that its SHA-256 fingerprint is\\n  %s\\nNo account yet: open the setup link.\\n' "$f"
done`);
    assert.equal(server.split("cd /etc/rootwell && ").length, 2);
    assert.equal(sh(server.replace("/etc/rootwell", () => '"$HOME"')).stdout.trim(), mine.fingerprint, "the server's line");
    ran.push("sh");
  }
  assert.ok(ran.length > 0);
  console.log("trust lines: " + cases.length + " cases in each of " + ran.join(", ") + " passed");
} finally {
  fs.rmSync(work, { recursive: true, force: true });
}
