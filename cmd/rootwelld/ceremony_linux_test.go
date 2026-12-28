//go:build linux

package main

import (
	"bytes"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/rootwell/internal/account"
	"github.com/denyfirst/rootwell/internal/accountstore"
	"github.com/denyfirst/rootwell/internal/servingstore"
	"github.com/denyfirst/rootwell/internal/vault"
)

func ceremonyPrivateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func ceremonySecrets(t *testing.T, secrets ...string) secretReader {
	t.Helper()
	next := 0
	return func(string) (string, error) {
		if next >= len(secrets) {
			t.Fatal("command requested an unexpected secret")
		}
		value := secrets[next]
		next++
		return value, nil
	}
}

// A setup code is four groups of six base32 letters, shown in its link alone.
var setupLinkLine = regexp.MustCompile(`(?m)^  https://localhost:4180/setup#code=([a-z2-7]{6}(?:-[a-z2-7]{6}){3})(?:&name=[a-z]+)?$`)

// printedSetupCode finds the one setup code a command printed.
func printedSetupCode(t *testing.T, output string) string {
	t.Helper()
	found := setupLinkLine.FindAllStringSubmatch(output, -1)
	if len(found) != 1 || strings.Count(output, found[0][1]) != 1 {
		t.Fatalf("want one setup code printed, in one link, found %d", len(found))
	}
	return found[0][1]
}

// installed runs init, as an operator does, and returns the data directory,
// the key file and what init printed.
func installed(t *testing.T) (string, string, string) {
	t.Helper()
	data, keyFile := ceremonyPrivateDir(t), filepath.Join(ceremonyPrivateDir(t), "instance.key")
	var output bytes.Buffer
	if err := initialize(data, keyFile, strings.NewReader("SAVED\n"), &output); err != nil {
		t.Fatal(err)
	}
	return data, keyFile, output.String()
}

// openAccounts opens the vault with its key file, as rootwelld serve does.
func openAccounts(t *testing.T, data, keyFile string) (*accountstore.Store, func()) {
	t.Helper()
	key, err := vault.ReadKeyFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	v, err := vault.Open(data, key)
	if err != nil {
		t.Fatal(err)
	}
	return accountstore.New(v, time.Now), func() {
		if err := v.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLinuxInitNeedsSAVEDAndLeavesAWorkingSetupCode(t *testing.T) {
	data := filepath.Join(ceremonyPrivateDir(t), "data")
	keyFile := filepath.Join(ceremonyPrivateDir(t), "instance.key")
	// Without SAVED, init shows the key's recovery code and writes nothing.
	for _, answer := range []string{"", "\n", "SAVED", "no\n", "no\nyes\n\n"} {
		var output bytes.Buffer
		if err := initialize(data, keyFile, strings.NewReader(answer), &output); err == nil || !strings.Contains(output.String(), "RW1-") {
			t.Fatalf("init went on after %q: %v", answer, err)
		}
		if _, err := os.Lstat(keyFile); !os.IsNotExist(err) {
			t.Fatalf("init wrote the key file after %q", answer)
		}
		if entries, err := os.ReadDir(data); err != nil || len(entries) != 0 {
			t.Fatalf("init wrote in the data directory after %q: %v", answer, err)
		}
	}
	// One wrong answer is asked about again, with the same code.
	var output bytes.Buffer
	if err := initialize(data, keyFile, strings.NewReader("\nsaved\n"), &output); err != nil {
		t.Fatal(err)
	}
	if strings.Count(output.String(), "type SAVED") != 1 || strings.Count(output.String(), "Type SAVED") != 1 {
		t.Fatalf("init did not ask again: %q", output.String())
	}
	key, err := vault.ReadKeyFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := vault.RecoveryCode(key)
	if err != nil || strings.Count(output.String(), recovery) != 1 {
		t.Fatal("init did not print the key file's recovery code once")
	}
	// Two codes show at the end of an install: the recovery code says it is
	// not the setup code, before it is shown.
	before, _, _ := strings.Cut(output.String(), recovery)
	if before = strings.Join(strings.Fields(before), " "); !strings.Contains(before, "It is not the setup code and never goes in a browser") || !strings.Contains(before, "RECOVERY CODE: write it down now, and keep it") {
		t.Fatalf("the recovery code is not told apart from the setup code: %q", output.String())
	}
	code := printedSetupCode(t, output.String())
	accounts, done := openAccounts(t, data, keyFile)
	if exists, err := accounts.Exists(); err != nil || exists {
		t.Fatalf("init made an account: %v", err)
	}
	if err := accounts.CheckSetup(code, "ada"); err != nil {
		t.Fatalf("the printed setup code does not work: %v", err)
	}
	done()

	// A second init on the same installation refuses before showing or
	// writing anything, with the same key file or another.
	other := filepath.Join(ceremonyPrivateDir(t), "other.key")
	for _, k := range []string{keyFile, other} {
		var again bytes.Buffer
		if err := initialize(data, k, strings.NewReader("SAVED\n"), &again); err == nil || again.Len() != 0 {
			t.Fatalf("a second init was not refused: %v", err)
		}
	}
	if _, err := os.Lstat(other); !os.IsNotExist(err) {
		t.Fatal("a refused init wrote a key file")
	}
	if kept, err := vault.ReadKeyFile(keyFile); err != nil || !bytes.Equal(kept, key) {
		t.Fatal("a refused init changed the key file")
	}
	accounts, done = openAccounts(t, data, keyFile)
	defer done()
	if err := accounts.CheckSetup(code, "ada"); err != nil {
		t.Fatalf("a refused init changed the setup code: %v", err)
	}
}

func TestLinuxSetupCodeMakesTheFirstAccountOrReplacesItsSignIn(t *testing.T) {
	data, keyFile, printed := installed(t)
	first := printedSetupCode(t, printed)
	setupCode := func(args ...string) (string, error) {
		var output bytes.Buffer
		err := runOfflineCommand(append([]string{"setup-code", data, keyFile}, args...), ceremonySecrets(t), &output)
		if err != nil && output.Len() != 0 {
			t.Fatalf("a refused setup-code printed: %q", output.String())
		}
		return output.String(), err
	}

	if _, err := setupCode("ada"); err == nil || !strings.Contains(err.Error(), "there is no account yet") {
		t.Fatalf("a name before the first account: %v", err)
	}
	// No account yet: a new code replaces the one init printed.
	output, err := setupCode()
	if err != nil {
		t.Fatal(err)
	}
	code := printedSetupCode(t, output)
	if !strings.Contains(output, "\n  https://localhost:4180/setup#code="+code+"\n") || strings.Contains(output, "&name=") {
		t.Fatalf("the first account's link: %q", output)
	}
	accounts, done := openAccounts(t, data, keyFile)
	if err := accounts.CheckSetup(code, "ada"); err != nil {
		t.Fatalf("the new setup code does not work: %v", err)
	}
	if err := accounts.CheckSetup(first, "ada"); !errors.Is(err, accountstore.ErrRefused) {
		t.Fatalf("the earlier setup code still works: %v", err)
	}
	// The setup page makes the account with it.
	hash, err := account.HashPassword(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := account.NewSeed()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := accounts.FinishSetup(code, "ada", hash, seed, time.Now().Unix()/30); err != nil {
		t.Fatal(err)
	}
	done()

	// With an account, a code needs the account's name. Who forgot it reads it in
	// the refusal: only here, where the vault and its key are.
	if _, err := setupCode(); err == nil || !strings.Contains(err.Error(), "with the name ada; ") || !strings.HasSuffix(err.Error(), "<key-file> ada") {
		t.Fatalf("a first-account code with an account present: %v", err)
	}
	if _, err := setupCode("bob"); err == nil || !strings.HasSuffix(err.Error(), "account has the name ada") {
		t.Fatalf("a setup code for a name nobody has: %v", err)
	}
	if _, err := setupCode("not a name"); err == nil {
		t.Fatal("a setup code for what is no name was made")
	}
	output, err = setupCode("ada")
	if err != nil {
		t.Fatal(err)
	}
	reset := printedSetupCode(t, output)
	if !strings.Contains(output, "\n  https://localhost:4180/setup#code="+reset+"&name=ada\n") {
		t.Fatalf("the reset link: %q", output)
	}
	accounts, done = openAccounts(t, data, keyFile)
	if err := accounts.CheckSetup(reset, "ada"); err != nil {
		t.Fatalf("the reset code does not work for its account: %v", err)
	}
	if err := accounts.CheckSetup(reset, "bob"); !errors.Is(err, accountstore.ErrRefused) {
		t.Fatalf("the reset code works for another name: %v", err)
	}
	// While rootwelld holds the vault, setup-code refuses and changes nothing.
	if _, err := setupCode("ada"); err == nil {
		t.Fatal("setup-code ran while the vault was held open")
	}
	if err := accounts.CheckSetup(reset, "ada"); err != nil {
		t.Fatalf("a refused setup-code replaced the code: %v", err)
	}
	done()

	for _, args := range [][]string{{"setup-code", data}, {"setup-code", data, keyFile, "ada", "extra"}, {"setup-code", data, filepath.Join(data, "instance.key")}, {"setup-code", data, filepath.Join(ceremonyPrivateDir(t), "missing.key")}} {
		var output bytes.Buffer
		if err := runOfflineCommand(args, ceremonySecrets(t), &output); err == nil || output.Len() != 0 {
			t.Fatalf("bad arguments accepted: %v", args)
		}
	}
	if err := runOfflineCommand([]string{"setup-code", data}, ceremonySecrets(t), &bytes.Buffer{}); !errors.Is(err, errOfflineUsage) {
		t.Fatalf("missing arguments: %v", err)
	}
}

func TestKeyRestoreRebuildsTheKeyFileAndNeverReplacesOne(t *testing.T) {
	data, keyFile, _ := installed(t)
	var output bytes.Buffer
	original, err := vault.ReadKeyFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	code, err := vault.RecoveryCode(original)
	if err != nil {
		t.Fatal(err)
	}
	// An existing key file is never replaced, even by the right code.
	if err := runOfflineCommand([]string{"key-restore", data, keyFile}, ceremonySecrets(t, code), &output); err == nil {
		t.Fatal("key-restore replaced an existing key file")
	}
	if err := os.Remove(keyFile); err != nil {
		t.Fatal(err)
	}
	// A code that does not open this vault writes nothing.
	other, _ := vault.NewInstanceKey()
	otherCode, _ := vault.RecoveryCode(other)
	if err := runOfflineCommand([]string{"key-restore", data, keyFile}, ceremonySecrets(t, otherCode), &output); err == nil {
		t.Fatal("a code from another installation was accepted")
	}
	if _, err := os.Stat(keyFile); !os.IsNotExist(err) {
		t.Fatal("a refused restore wrote a key file")
	}
	for _, args := range [][]string{{"key-restore", data}, {"key-restore", data, filepath.Join(data, "instance.key")}} {
		if err := runOfflineCommand(args, ceremonySecrets(t, code), &output); err == nil {
			t.Fatalf("bad arguments accepted: %v", args)
		}
	}
	output.Reset()
	if err := runOfflineCommand([]string{"key-restore", data, keyFile}, ceremonySecrets(t, code), &output); err != nil {
		t.Fatal(err)
	}
	restored, err := vault.ReadKeyFile(keyFile)
	if err != nil || !bytes.Equal(restored, original) || strings.Contains(output.String(), code) {
		t.Fatalf("restore: %v", err)
	}
	if v, err := vault.Open(data, restored); err != nil {
		t.Fatalf("the restored key does not open the vault: %v", err)
	} else {
		_ = v.Close()
	}
}

func TestLinuxServingNamesMakeANewAuthorityForThoseNames(t *testing.T) {
	data, keyFile, _ := installed(t)
	key, err := vault.ReadKeyFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.Open(data, key)
	if err != nil {
		t.Fatal(err)
	}
	first, _, err := servingstore.Ensure(v, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// While rootwelld holds the vault, nothing changes.
	var output bytes.Buffer
	if err := runOfflineCommand([]string{"serving-names", data, keyFile, "rootwell.lan"}, ceremonySecrets(t), &output); err == nil || output.Len() != 0 {
		t.Fatalf("serving-names ran beside a running rootwelld: %v %q", err, output.String())
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]string{{"*.lan"}, {"rootwell lan"}, {"0.0.0.0"}} {
		output.Reset()
		if err := runOfflineCommand(append([]string{"serving-names", data, keyFile}, bad...), ceremonySecrets(t), &output); err == nil || output.Len() != 0 {
			t.Fatalf("serving-names %q: %v %q", bad, err, output.String())
		}
	}
	output.Reset()
	if err := runOfflineCommand([]string{"serving-names", data, keyFile, "rootwell.lan", "192.0.2.10"}, ceremonySecrets(t), &output); err != nil {
		t.Fatal(err)
	}
	if v, err = vault.Open(data, key); err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	now, _, err := servingstore.Ensure(v, time.Now())
	if err != nil || now.Fingerprint() == first.Fingerprint() || strings.Join(now.Added, ",") != "rootwell.lan,192.0.2.10" {
		t.Fatalf("after serving-names: %v %v", now.Added, err)
	}
	if !strings.Contains(output.String(), now.Fingerprint()) || !strings.Contains(output.String(), "localhost, 127.0.0.1, ::1, rootwell.lan, 192.0.2.10") {
		t.Fatalf("serving-names said: %q", output.String())
	}
	// The name of the operator's certificate stays that one's.
	if err := servingstore.SaveOwn(v, servingstore.Own{Name: "keys.example.com", Fingerprint: strings.Repeat("AB:", 31) + "AB"}); err != nil {
		t.Fatal(err)
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	err = runOfflineCommand([]string{"serving-names", data, keyFile, "rootwell.lan", "keys.example.com"}, ceremonySecrets(t), &output)
	if err == nil || output.Len() != 0 || !strings.Contains(err.Error(), "Stop using it on the Installation page") {
		t.Fatalf("serving-names with the name of the operator's certificate: %v %q", err, output.String())
	}
	if v, err = vault.Open(data, key); err != nil {
		t.Fatal(err)
	}
	if s, err := servingstore.Load(v); err != nil || s.Fingerprint() != now.Fingerprint() {
		t.Fatalf("a refused name changed the authority: %v", err)
	}
}

// authority writes the certificate the running service shows, and nothing else;
// it makes none, changes nothing, and does not run beside the service.
func TestAuthorityIsWrittenAsTheServiceShowsIt(t *testing.T) {
	data, keyFile := ceremonyPrivateDir(t), filepath.Join(ceremonyPrivateDir(t), "instance.key")
	if err := initializeWith(data, keyFile, strings.NewReader("SAVED\n"), &bytes.Buffer{}, false); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	ask := func(args ...string) error {
		output.Reset()
		return runOfflineCommand(append([]string{"authority"}, args...), ceremonySecrets(t), &output)
	}
	if err := ask(data, keyFile); err == nil || output.Len() != 0 || !strings.Contains(err.Error(), "when it first starts") {
		t.Fatalf("before the first start: %v %q", err, output.String())
	}
	key, err := vault.ReadKeyFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.Open(data, key)
	if err != nil {
		t.Fatal(err)
	}
	serving, made, err := servingstore.Ensure(v, time.Now())
	if err != nil || !made {
		t.Fatalf("authority made something: %v %v", made, err)
	}
	g, err := newGate(v, testWorkbenchAssets(t), serving)
	if err != nil {
		t.Fatal(err)
	}
	if err := ask(data, keyFile); err == nil || output.Len() != 0 {
		t.Fatalf("authority ran beside a running rootwelld: %v %q", err, output.String())
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ask(data, keyFile); err != nil || !bytes.Equal(output.Bytes(), g.authority) {
		t.Fatalf("authority wrote another certificate than /rootwell-ca.pem: %v %q", err, output.String())
	}
	if block, rest := pem.Decode(output.Bytes()); block == nil || len(rest) != 0 || !bytes.Equal(block.Bytes, serving.Authority.Raw) {
		t.Fatalf("not one certificate alone: %q", output.String())
	}
	other := filepath.Join(ceremonyPrivateDir(t), "other.key")
	if err := vault.WriteKeyFile(other, bytes.Repeat([]byte{7}, len(key))); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{}, {data}, {data, keyFile, "more"}, {data, keyFile + ".gone"}, {data, other}, {data, filepath.Join(data, "instance.key")}} {
		if err := ask(args...); err == nil || output.Len() != 0 {
			t.Errorf("authority %q: %v %q", args, err, output.String())
		}
	}
}

// An installer that shows the setup link last asks init for none: init then
// makes the vault and no code, and setup-code makes the first one.
func TestInitWithoutASetupCode(t *testing.T) {
	data, keyFile := ceremonyPrivateDir(t), filepath.Join(ceremonyPrivateDir(t), "instance.key")
	var output bytes.Buffer
	if err := initializeWith(data, keyFile, strings.NewReader("SAVED\n"), &output, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), "#code=") {
		t.Fatalf("init printed a setup code it was told not to make: %q", output.String())
	}
	if !strings.Contains(output.String(), "Installation created. Its setup link comes once Rootwell runs.") {
		t.Fatalf("init output: %q", output.String())
	}
	var made bytes.Buffer
	if err := runOfflineCommand([]string{"setup-code", data, keyFile}, ceremonySecrets(t), &made); err != nil {
		t.Fatal(err)
	}
	code := printedSetupCode(t, made.String())
	accounts, done := openAccounts(t, data, keyFile)
	defer done()
	if err := accounts.CheckSetup(code, "ada"); err != nil {
		t.Fatalf("the first setup code after init without one: %v", err)
	}
}
