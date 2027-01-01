//go:build linux

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/denyfirst/rootwell/internal/renewal"
	"github.com/denyfirst/rootwell/internal/vault"
)

// maxBackup is the largest backup restore reads: the vault's own limit.
const maxBackup = 512 << 20

// openVault opens the vault in dir with the key in keyFile, with the service
// stopped: a running rootwelld holds the vault.
func openVault(dir, keyFile string) (*vault.Store, []byte, error) {
	if err := keyOutsideData(dir, keyFile); err != nil {
		return nil, nil, err
	}
	key, err := vault.ReadKeyFile(keyFile)
	if err != nil {
		return nil, nil, errors.New("the instance key file could not be read; it must be a private 0600 file of this user")
	}
	v, err := vault.Open(dir, key)
	if err != nil {
		clear(key)
		return nil, nil, openRefused(err, "the vault did not open with this key, or rootwelld is still running; stop it first")
	}
	return v, key, nil
}

// closeVault closes the vault. A file that could not be written anew on the
// way out, as on a full disk, takes nothing from what the command did, so it
// is said and the command goes on.
func closeVault(v *vault.Store, out io.Writer) error {
	err := v.Close()
	if errors.Is(err, vault.ErrNotRewritten) {
		_, err = io.WriteString(out, "Note: the vault's file could not be written anew; the disk of the data directory may be full. Nothing is lost, but what was removed from the vault can still be in its file until that succeeds: make room, and the next start does it.\n\n")
	}
	return err
}

// exportKey prints the recovery code of the key that opens this vault again.
func exportKey(args []string, out io.Writer) error {
	if len(args) != 3 {
		return errOfflineUsage
	}
	v, key, err := openVault(args[1], args[2])
	if err != nil {
		return err
	}
	defer clear(key)
	if err := closeVault(v, out); err != nil {
		return errors.New("the vault could not be closed cleanly")
	}
	code, err := vault.RecoveryCode(key)
	if err != nil {
		return errors.New("the recovery code could not be made")
	}
	ink := inksFor(out)
	_, err = fmt.Fprintf(out, "Instance key recovery code for %s (keep it apart from this host and from backups):\n\n  %s\n", args[2], ink.keep+code+ink.plain)
	return err
}

// rotateKey moves the vault to a new instance key. The new key's recovery
// code is shown first and must be confirmed as saved. The new key is written
// beside the old one, the vault moves to it in one transaction, and then it
// takes the old key file's place.
func rotateKey(args []string, read secretReader, out io.Writer) error {
	if len(args) != 3 {
		return errOfflineUsage
	}
	keyFile := args[2]
	pending := keyFile + ".new"
	// #nosec G703 -- pending is derived from a local operator CLI path.
	if _, err := os.Lstat(pending); !os.IsNotExist(err) {
		return fmt.Errorf("an earlier rotation left %s. If rootwelld does not start with %s, the vault moved to that key already: rename it to %s. Otherwise remove it, then rotate again", pending, keyFile, keyFile)
	}
	if vault.KeyDirectoryReady(keyFile) != nil {
		return errors.New("the key file's directory must be a private (0700) directory of this user; nothing was changed")
	}
	dir := args[1]
	v, key, err := openVault(dir, keyFile)
	if err != nil {
		return err
	}
	defer clear(key)
	open := true
	defer func() {
		if open {
			_ = v.Close()
		}
	}()
	next, err := vault.NewInstanceKey()
	if err != nil {
		return errors.New("a new instance key could not be made")
	}
	defer clear(next)
	code, err := vault.RecoveryCode(next)
	if err != nil {
		return errors.New("a new instance key could not be made")
	}
	ink := inksFor(out)
	if _, err := fmt.Fprintf(out, "New instance key recovery code (shown only here). After the rotation only the new key opens this vault; backups made before keep opening with the old key and its old code only:\n\n  %s\n\n", ink.keep+code+ink.plain); err != nil {
		return errors.New("the new recovery code could not be shown; nothing was changed")
	}
	if !confirmSaved(read) {
		return errors.New("nothing was changed, because saving the new recovery code was not confirmed: the new code shown above opens nothing")
	}
	if err := vault.WriteKeyFile(pending, next); err != nil {
		return errors.New("the new key file could not be written beside the old one; nothing was changed")
	}
	rotateErr := v.Rotate(next)
	_ = v.Close()
	open = false
	if rotateErr != nil {
		if err := settleRotation(dir, keyFile, pending, key, next); err != nil {
			return err
		}
	}
	// Freed pages of the file still hold records under the old key until the
	// file is rewritten without them.
	compactErr := vault.Compact(dir, next)
	// #nosec G703 -- both paths are local operator CLI paths.
	if err := os.Rename(pending, keyFile); err != nil {
		return fmt.Errorf("the vault now opens only with %s: rename it to %s before starting rootwelld", pending, keyFile)
	}
	syncDir(filepath.Dir(keyFile))
	if compactErr != nil {
		_, err = io.WriteString(out, "The vault now opens with the new key in "+keyFile+", but rewriting its file failed: until that succeeds, old pages in it may still open with the old key. Run rootwelld key-rotate once more.\n")
		return err
	}
	_, err = io.WriteString(out, "The vault now opens with the new key in "+keyFile+", and nothing left in its file opens with the old one. Start rootwelld again.\n")
	return err
}

// settleRotation finds out where a rotation that reported an error left the
// vault: a failed commit may still have reached the disk. It returns nil when
// the new key opens the vault. It removes the new key only when the old one
// does: the vault may also not open because something else holds it now, and
// then neither key may go. A full disk, the likeliest reason for a rotation
// to fail, also fails the rewrite at Close; the key opened the vault all the
// same.
func settleRotation(dir, keyFile, pending string, old, next []byte) error {
	opens := func(key []byte) bool {
		v, err := vault.Open(dir, key)
		if err == nil {
			_ = v.Close()
		}
		return err == nil
	}
	if opens(next) {
		return nil
	}
	if !opens(old) {
		return fmt.Errorf("the vault may have moved to the new key, so both keys were kept. Start rootwelld with %s; if it does not start, the vault moved: rename %s to %s", keyFile, pending, keyFile)
	}
	// #nosec G703 -- pending is derived from a local operator CLI path.
	_ = os.Remove(pending)
	return errors.New("the vault could not move to the new key; nothing was changed. If the disk of the data directory is full, make room and rotate again")
}

func syncDir(dir string) {
	// #nosec G304 G703 -- dir is a local operator CLI path.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// restoreBackup writes a backup into an empty data directory, and keeps it
// only once it opens with the instance key. Without the key file it asks for
// the key's recovery code, and writes the key file from it too.
func restoreBackup(args []string, read secretReader, out io.Writer) error {
	if len(args) != 4 {
		return errOfflineUsage
	}
	backup, dir, keyFile := args[1], args[2], args[3]
	if err := keyOutsideData(dir, keyFile); err != nil {
		return err
	}
	// #nosec G703 -- dir is a local operator CLI path, never an HTTP input.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return errors.New("the data directory could not be made")
	}
	if err := privateDirectory(dir); err != nil {
		return err
	}
	// #nosec G703 -- dir is a local operator CLI path.
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		return errors.New("restore writes only into an empty data directory: move the current one aside first")
	}
	var key []byte
	writeKey := false
	if keyFileThere(keyFile) {
		var err error
		if key, err = vault.ReadKeyFile(keyFile); err != nil {
			return errors.New("the instance key file could not be read; it must be a private 0600 file of this user")
		}
	} else {
		code, err := read("The key file is missing. Instance key recovery code: ")
		if err != nil {
			return err
		}
		if key, err = vault.ParseRecoveryCode(code); err != nil {
			return errors.New("that is not an instance key recovery code; check it against the copy you wrote down")
		}
		writeKey = true
	}
	defer clear(key)
	// The data directory is pinned: nothing written below can leave it.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return errors.New("the data directory could not be opened")
	}
	defer root.Close()
	if err := copyBackup(backup, root); err != nil {
		return err
	}
	// The directory was empty, so what is in it now came from this backup:
	// until every record opened, whatever goes wrong, nothing stays.
	kept := false
	defer func() {
		if !kept {
			_ = root.Remove("rootwell.db")
			_ = root.Remove("rootwell.db.compact")
		}
	}()
	syncDir(dir)
	v, err := vault.Open(dir, key)
	if errors.Is(err, vault.ErrDamaged) {
		return errors.New("that backup is damaged: it is cut short, was changed, or is not a backup of Rootwell. Nothing was kept; restore another backup")
	}
	if errors.Is(err, vault.ErrNotRewritten) {
		return errors.New("that backup has a flaw that writing it anew mends, and there was no room for that, or it failed: nothing was kept. Make room on the disk of the data directory, then restore it again, or restore another backup")
	}
	if err != nil {
		return errors.New("that backup does not open with this key; nothing was kept. A backup opens with the key the vault had when it was made")
	}
	// Every record must open, not only the vault: a damaged or changed
	// record would otherwise show only when a page first reads it.
	if err := v.Check(); err != nil {
		_ = v.Close()
		return errors.New("that backup opens with this key, but not every record in it does: it is damaged or was changed. Nothing was kept; restore another backup")
	}
	// The server the backup is from may still run. Until a person says that it does
	// not, this one asks for no certificate and puts none anywhere (ADR 0135).
	held, err := renewal.AfterRestore(v)
	if err != nil {
		_ = v.Close()
		return errors.New("the restored vault could not be written: look whether the disk of the data directory is full. Nothing was kept; restore it again")
	}
	kept = true
	if err := closeVault(v, out); err != nil {
		return errors.New("the restored vault could not be closed cleanly")
	}
	if writeKey {
		if err := vault.WriteKeyFile(keyFile, key); err != nil {
			return errors.New("the backup is restored, but the key file could not be written: run rootwelld key-restore")
		}
	}
	_, err = io.WriteString(out, "Backup restored into "+dir+". Start rootwelld with it: accounts, passkeys and certificates are as they were when the backup was made.\n"+
		"Recovery codes used since then, and the phone of that time, work again: on the Account page, make new codes, and move to your phone if it changed.\n")
	if err == nil && held {
		_, err = io.WriteString(out, "Renewals wait, so that two servers do not renew the same certificates. Once the server the backup is from no longer runs, press “Go on with renewals” on the Renewals page.\n")
	}
	return err
}

// copyBackup copies the backup file into the data directory as the vault
// file, through a temporary name, synced before it takes its place.
func copyBackup(backup string, root *os.Root) error {
	// #nosec G304 G703 -- backup is a local operator CLI path.
	in, err := os.Open(backup)
	if err != nil {
		return errors.New("the backup file could not be read")
	}
	defer in.Close()
	const part = "rootwell.db.part"
	f, err := root.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("the restored vault could not be written")
	}
	n, copyErr := io.Copy(f, io.LimitReader(in, maxBackup+1))
	syncErr := f.Sync()
	closeErr := f.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil || n == 0 || n > maxBackup {
		_ = root.Remove(part)
		return errors.New("the backup could not be copied: it is empty, too large or unreadable, or the disk of the data directory is full")
	}
	if err := root.Rename(part, "rootwell.db"); err != nil {
		_ = root.Remove(part)
		return errors.New("the restored vault could not take its place")
	}
	return nil
}
