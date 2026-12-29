// The lines that people paste to trust Rootwell's certificate authority: those of
// docs/RECOVERY.md (ADR 0130) and the two that install.sh prints (ADR 0131), run
// as they stand there. They change what a computer trusts, so what matters is
// what they refuse: a file from before when SSH brings none, a file with another
// fingerprint, no file, a broken one and no answer. Nothing is trusted here: ssh
// and the command that would trust are stand-ins that write down what they were
// given.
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
assert.deepEqual(blocks.map((b) => b.language), ["powershell", "sh", "sh", "sh", "sh", "powershell", "sh", "sh"],
  "with SSH: Windows, macOS, Linux and the server's; without: the server's, Windows, macOS and Linux");
const [sshWindows, sshMac, sshLinux, writes, server, forWindows, forMac, forLinux] = blocks.map((b) => b.body);
// The step of install.sh that sends people here says what the section holds.
const installer = read("scripts/install.sh");
assert.match(installer, /docs\/RECOVERY\.md#trust-rootwells-certificate-authority"\n/);
// The two lines install.sh prints, as the shell writes them out of its text.
const printed = installer.split("\n").filter((line) => line.includes("/rootwell-ca.pem") && line.startsWith("     ${run}")).map((line) =>
  line.trim().replace("${run}", "").replace("${plain}", "").replace("${connect}${login}", "ssh -p 2222 ada@192.0.2.10").replace("${etc}", "/etc/rootwell")
    .replaceAll("\\$", "$").replaceAll("\\\\", "\\"));
assert.deepEqual(printed.map((line) => line.replace(/^(& \{ \$f = "\$env:TEMP\\rootwell-ca-\$\(Get-Random\)\.pem"; |)ssh -p 2222 ada@192\.0\.2\.10 cat \/etc\/rootwell\/rootwell-ca\.pem (\||>).*$/, "$2")), ["|", ">"], "Windows, then macOS");
const [printedWindows, printedMac] = printed;
// Before any line comes why: what is done in Rootwell is encrypted already.
assert.match(section, /^## Trust Rootwell's certificate authority\n\n\*\*What you do in Rootwell is encrypted already, with or without this step\.\*\*\n/);
assert.ok(installer.indexOf("What you do in Rootwell is encrypted already") < installer.indexOf("One line ends the warning"));
// The file is written by rootwelld, from the vault, in the same way everywhere.
const command = "maintenance authority /data /key/instance.key";
for (const text of [installer, writes, read("docs/install.md")]) assert.ok(text.includes("run --rm -T " + command), "no terminal, which would change the line ends");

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
  // What ssh brings, and what of it is trusted. A file from an older server lies
  // where the lines write theirs.
  const brought = [
    ["Rootwell's authority", mine.pem, 0, true],
    ["a greeting before it", "Welcome to this server\n" + mine.pem, 0, true],
    ["ssh that fails", "", 255, false],
    ["no such file on the server", "", 1, false],
    ["nothing, though ssh says it went well", "", 0, false],
    ["ssh that fails after half of it", mine.pem.slice(0, 200), 255, false],
  ];
  // Where there is no ssh at all, no program runs that could say how it ended.
  const nowhere = "a computer without ssh";
  const place = path.join(work, "a b");
  const reachedBy = path.join(work, "asked");
  const sent = path.join(work, "sent");
  const layPlace = (body) => {
    fs.rmSync(place, { recursive: true, force: true });
    fs.mkdirSync(place);
    fs.writeFileSync(path.join(place, "rootwell-ca.pem"), other.pem);
    fs.writeFileSync(sent, body);
    fs.rmSync(trusted, { force: true });
    fs.rmSync(reachedBy, { force: true });
  };
  const line = (file) => (fs.existsSync(file) ? fs.readFileSync(file, "utf8").trim() : "");
  const takes = "cat /etc/rootwell/rootwell-ca.pem";

  if (windows) {
    const asked = "(New-Object -ComObject Shell.Application).Namespace('shell:Downloads').Self.Path";
    assert.equal(forWindows.split(asked).length, 2, "the lines ask Windows where its downloads are, once");
    const file = path.join(work, "lines.ps1");
    const quoted = (text) => "'" + text.replaceAll("'", "''") + "'";
    const shells = new Map();
    // A window of Windows PowerShell that PowerShell 7 opened, by way of any program,
    // looks for modules in 7's folder first. It finds a Utility there that it cannot
    // load, and has none of that module's functions then, New-TemporaryFile and
    // Get-FileHash among them. The lines run in such a window here.
    const utility = path.join(work, "modules", "Microsoft.PowerShell.Utility");
    fs.mkdirSync(utility, { recursive: true });
    fs.writeFileSync(path.join(utility, "Microsoft.PowerShell.Utility.psd1"), "@{ GUID='1DA87E53-152B-403E-98DC-74D7B4D63D59'; ModuleVersion='7.0.0.0'; " +
      "CompatiblePSEditions=@('Core'); CmdletsToExport=@('Out-File','Get-Random','New-TemporaryFile','Get-FileHash'); NestedModules=@('Microsoft.PowerShell.Commands.Utility.dll') }\n");
    for (const shell of ["powershell.exe", "pwsh.exe"]) {
      // By its whole path: one case below gives it no PATH to be found by.
      const found = spawnSync(shell, ["-NoProfile", "-Command", "(Get-Process -Id $PID).Path; $env:PSModulePath"], { encoding: "utf8", timeout: 60000 });
      if (found.status !== 0) {
        assert.notEqual(shell, "powershell.exe", "Windows PowerShell runs");
        continue;
      }
      const [program, modules] = found.stdout.trim().split(/\r?\n/);
      shells.set(shell, program);
      const opened = shell === "powershell.exe" ? { PSModulePath: path.dirname(utility) + path.delimiter + modules } : {};
      if (shell === "powershell.exe") {
        const has = run(program, ["-NoProfile", "-Command", "[bool](Get-Command New-TemporaryFile -ErrorAction Ignore)"], { env: { ...process.env, ...opened } });
        assert.equal(has.stdout.trim(), "False", "the window is one that PowerShell 7 opened");
      }
      // The line install.sh prints, and the guide's, which asks for the server.
      fs.writeFileSync(path.join(stubs, "ssh.cmd"), '@echo off\r\n>"%ASKED%" echo %*\r\ntype "%SENT%"\r\nexit /b %ENDS%\r\n');
      for (const [what, lines, typed, reached] of [
        ["install.sh's line", printedWindows, "", "-p 2222 ada@192.0.2.10"],
        ["the guide's", sshWindows, "my-server", "my-server"], ["the guide's, with ssh before it", sshWindows, " ssh  -p 2222 ada@192.0.2.10 ", "-p 2222 ada@192.0.2.10"],
      ]) {
        for (const [that, body, ends, good] of [...brought, [nowhere, mine.pem, 0, false]]) {
          layPlace(body);
          fs.writeFileSync(file, "\ufeff" + [
            "function Read-Host { param($Prompt) $env:TYPED }",
            // The real one refuses a file that holds no whole certificate, and so does this.
            "function Import-Certificate { param($FilePath, $CertStoreLocation) try { $ca = New-Object Security.Cryptography.X509Certificates.X509Certificate2 $FilePath } catch { return 'refused' }; [IO.File]::AppendAllText(" +
              quoted(trusted) + ", \"$CertStoreLocation|$([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($ca.RawData)).Replace('-', ':'))`n\") }",
            lines,
          ].join("\n"));
          const programs = that === nowhere ? process.env.SystemRoot : stubs + path.delimiter + process.env.PATH;
          const { PATH: _path, Path: _Path, ...others } = { ...process.env, ...opened };
          const done = run(shells.get(shell), ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", file],
            { env: { ...others, TYPED: typed, TEMP: place, TMP: place, ASKED: reachedBy, SENT: sent, ENDS: String(ends), Path: programs } });
          assert.equal(line(reachedBy).replace(/ +/g, " "), that === nowhere ? "" : reached + " " + takes, `${shell}, ${what}, ${that}: ${done.stdout}${done.stderr}`);
          assert.deepEqual(given(), good ? ["Cert:\\CurrentUser\\Root|" + mine.fingerprint] : [], `${shell}, ${what}, ${that}: ${done.stdout}${done.stderr}`);
          if (lines === sshWindows) assert.equal(done.stdout.includes("STOP: SSH did not bring the file. Nothing was trusted."), ends !== 0 || body === "" || that === nowhere, `${shell}, ${what}, ${that}: ${done.stdout}`);
        }
      }
      const script = (typed) => [
        "function Read-Host { param($Prompt) $env:TYPED }",
        "function Import-Certificate { param($FilePath, $CertStoreLocation) [IO.File]::AppendAllText(" + quoted(trusted) + ", \"$CertStoreLocation|$(Split-Path -Leaf $FilePath)`n\") }",
        forWindows.replace(asked, () => quoted(downloads)),
      ].join("\n");
      for (const [what, files, typed, expected] of cases) {
        lay(downloads, files);
        fs.writeFileSync(file, "\ufeff" + script());
        const done = run(shell, ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", file], { env: { ...process.env, ...opened, TYPED: typed } });
        assert.deepEqual(given(), expected ? ["Cert:\\CurrentUser\\Root|" + expected] : [], `${shell}, ${what}: ${done.stdout}${done.stderr}`);
        assert.equal(/^STOP: .*Nothing was trusted\./m.test(done.stdout.replace(/\r?\n(?=\S)/g, " ")), !expected, `${shell}, ${what}: ${done.stdout}`);
      }
      ran.push(shell);
    }
  }

  if (!windows || spawnSync("sh", ["-c", "exit 0"]).status === 0) {
    const program = (name, body) => fs.writeFileSync(path.join(stubs, name), "#!/bin/sh\n" + body + "\n", { mode: 0o755 });
    // The shell puts the stand-ins first itself: Git's own bin\sh.exe, which GitHub's
    // Windows machine finds, sets its programs, ssh among them, before any PATH it
    // is given, and the lines then ran the real one.
    const first = 'PATH=$(cd "$STUBS" && pwd):$PATH; export PATH\n';
    const sh = (lines, input, extra = {}) => run("sh", ["-c", first + lines], { input,
      env: { ...process.env, HOME: work.replaceAll("\\", "/"), STUBS: stubs.replaceAll("\\", "/"), TRUSTED: trusted.replaceAll("\\", "/"), ...extra } });
    // Each argument on a line of its own: a name with a space is one argument. The
    // real one refuses a file without a whole certificate, and so does this.
    program("security", 'for file in "$@"; do :; done; openssl x509 -in "$file" -noout 2>/dev/null || exit 1; for a in "$@"; do printf "%s\\n" "$a"; done >>"$TRUSTED"');
    program("xdg-user-dir", '[ -n "${FOLDER:-}" ] && printf "%s\\n" "$FOLDER"');
    // Git's sh writes a Windows path its own way.
    const home = sh('printf "%s" "$HOME"', "").stdout;
    program("ssh", 'printf "%s\\n" "$*" >"$ASKED"; cat "$SENT"; exit "$ENDS"');
    assert.equal(sh('for name in ssh security; do [ "$(command -v "$name")" = "$(cd "$STUBS" && pwd)/$name" ] || echo "$name"; done', "").stdout, "", "no real program stands before a stand-in");
    const keychain = ["add-trusted-cert", "-r", "trustRoot", "-p", "ssl", "-k", home + "/Library/Keychains/login.keychain-db"];
    const there = home + "/a b";
    for (const [what, lines, typed, reached, puts] of [
      ["install.sh's line", printedMac, "", "-p 2222 ada@192.0.2.10", "trust"],
      ["the guide's", sshMac, "my-server", "my-server", "trust"], ["the guide's, with ssh before it", sshMac, "ssh -p 2222 ada@192.0.2.10", "-p 2222 ada@192.0.2.10", "trust"],
      ["the guide's for Linux", sshLinux, "-p 2222 ada@192.0.2.10", "-p 2222 ada@192.0.2.10", "say"],
    ]) {
      for (const [that, body, ends, good] of brought) {
        layPlace(body);
        const done = sh(lines, typed + "\n", { TMPDIR: there, ASKED: reachedBy.replaceAll("\\", "/"), SENT: sent.replaceAll("\\", "/"), ENDS: String(ends), ...(puts === "say" ? { HOME: there } : {}) });
        assert.equal(line(reachedBy), reached + " " + takes, `${what}, ${that}: ${done.stdout}${done.stderr}`);
        assert.deepEqual(given(), good && puts === "trust" ? [...keychain, there + "/rootwell-ca.pem"] : [], `${what}, ${that}: ${done.stdout}${done.stderr}`);
        if (good) assert.equal(fs.readFileSync(path.join(place, "rootwell-ca.pem"), "utf8"), body, `${what}, ${that}: the file is the server's`);
        if (puts === "say") assert.equal(done.stdout.includes("Import this file: " + there + "/rootwell-ca.pem"), ends === 0, `${what}, ${that}: ${done.stdout}`);
        if (lines !== printedMac) assert.equal(/STOP: SSH did not bring the file\. (Nothing was trusted|Import nothing)\.\n$/.test(done.stdout), ends !== 0, `${what}, ${that}: ${done.stdout}`);
      }
    }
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
  console.log("trust lines: " + brought.length + " ways SSH ends and " + cases.length + " downloads in each of " + ran.join(", ") + " passed");
} finally {
  fs.rmSync(work, { recursive: true, force: true });
}
