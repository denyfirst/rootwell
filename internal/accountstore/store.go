// Package accountstore keeps the accounts that sign in to Rootwell in the
// vault (ADR 0088). Each account is one sealed record: its name, its password
// hash, its phone key, the last phone code it used and the digests of its
// recovery codes.
//
// A setup code, printed on the server by `rootwelld init` or
// `rootwelld setup-code`, is the only way to make an account or to replace a
// lost password or phone. An account is written only once its phone is
// confirmed, so there is never an account that signs in with a password
// alone.
package accountstore

import (
	"bytes"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/denyfirst/rootwell/internal/account"
	"github.com/denyfirst/rootwell/internal/passkey"
	"github.com/denyfirst/rootwell/internal/vault"
)

const (
	kindAccount = "account"
	kindSetup   = "setup"
	// MaxAccounts is how many accounts an installation has. The first release
	// has one administrator (ADR 0088); a setup code for a second is refused.
	MaxAccounts = 1
	// SetupLife is how long a setup code works.
	SetupLife  = 24 * time.Hour
	maxRecord  = 16 << 10
	timeLayout = time.RFC3339
)

var (
	// ErrRefused hides why a name, password or code was not accepted.
	ErrRefused = errors.New("not accepted")
	// ErrWeak says a new password is too short, too long, too common, or the
	// one it replaces.
	ErrWeak = errors.New("choose a different password")
	// ErrChanged says the account changed since the caller read it.
	ErrChanged = errors.New("the account changed")
	// ErrUnavailable hides a vault refusal: a damaged or unreadable record.
	ErrUnavailable = errors.New("the accounts could not be read")
)

// Account is what a page may know about an account.
type Account struct {
	Name         string
	Revision     uint64
	RecoveryLeft int
	Passkeys     []Passkey
}

// Passkey is what a page may know about a passkey: never its key.
type Passkey struct {
	ID       []byte
	Name     string
	Added    string
	LastUsed string
}

// MaxPasskeys is how many passkeys an account keeps.
const MaxPasskeys = 10

type accountRecord struct {
	Name      string               `json:"name"`
	Password  account.PasswordHash `json:"password"`
	Seed      string               `json:"seed"`
	LastStep  int64                `json:"last_step"`
	Recovery  [][]byte             `json:"recovery"`
	Revision  uint64               `json:"revision"`
	CreatedAt string               `json:"created_at"`
	Passkeys  []storedPasskey      `json:"passkeys,omitempty"`
	Devices   []storedDevice       `json:"devices,omitempty"`
}

// storedDevice is a device that signed in completely: a digest over its page
// key (ADR 0124), and until when it counts.
type storedDevice struct {
	Digest []byte `json:"digest"`
	Until  string `json:"until"`
}

// DeviceLife is how long a device that signed in is known, and MaxDevices how
// many an account keeps. A known device's sign-in failures count against that
// device alone, not against the account name or its address.
const (
	DeviceLife = 30 * 24 * time.Hour
	MaxDevices = 10
)

type storedPasskey struct {
	Credential passkey.Credential `json:"credential"`
	Name       string             `json:"name"`
	Added      string             `json:"added"`
	LastUsed   string             `json:"last_used,omitempty"`
}

func (r accountRecord) public() Account {
	a := Account{Name: r.Name, Revision: r.Revision, RecoveryLeft: len(r.Recovery)}
	for _, p := range r.Passkeys {
		a.Passkeys = append(a.Passkeys, Passkey{ID: bytes.Clone(p.Credential.ID), Name: p.Name, Added: p.Added, LastUsed: p.LastUsed})
	}
	return a
}

// setupRecord is the one setup code that works now. Account names the account
// whose sign-in it replaces; empty, it makes the first account.
type setupRecord struct {
	Digest  []byte `json:"digest"`
	Account string `json:"account,omitempty"`
	Until   string `json:"until"`
}

// Store reads and changes accounts. It is safe for concurrent use.
type Store struct {
	v   *vault.Store
	now func() time.Time
}

// New uses an open vault and a clock: code checks and setup codes read it.
func New(v *vault.Store, now func() time.Time) *Store { return &Store{v: v, now: now} }

// Name turns what a person typed into an account name: letters are compared
// without case. It reports false for anything that cannot be a name.
func Name(typed string) (string, bool) {
	name := strings.ToLower(typed)
	return name, account.ValidName(name)
}

func decode(data []byte, v any) error {
	if len(data) == 0 || len(data) > maxRecord {
		return ErrUnavailable
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.More() {
		return ErrUnavailable
	}
	return nil
}

func put(t *vault.Tx, kind, id string, value any) error {
	data, err := json.Marshal(value)
	if err != nil || len(data) > maxRecord {
		return ErrUnavailable
	}
	defer clear(data)
	if t.Put(kind, id, data) != nil {
		return ErrUnavailable
	}
	return nil
}

func (s *Store) accountID(name string) string { return s.v.Index(kindAccount, name) }
func (s *Store) setupID() string              { return s.v.Index(kindSetup, "setup") }

func (s *Store) readAccount(t *vault.Tx, name string) (accountRecord, error) {
	r, err := s.readAccountID(t, s.accountID(name))
	if err == nil && r.Name != name {
		return accountRecord{}, ErrUnavailable
	}
	return r, err
}

func (s *Store) readAccountID(t *vault.Tx, id string) (accountRecord, error) {
	plain, _, err := t.Get(kindAccount, id)
	defer clear(plain)
	if errors.Is(err, vault.ErrMissing) {
		return accountRecord{}, ErrRefused
	}
	var r accountRecord
	if err != nil || decode(plain, &r) != nil || r.Revision == 0 {
		return accountRecord{}, ErrUnavailable
	}
	return r, nil
}

func (s *Store) count(t *vault.Tx) (int, error) {
	ids, err := t.IDs(kindAccount)
	if err != nil {
		return 0, ErrUnavailable
	}
	return len(ids), nil
}

func (s *Store) readSetup(t *vault.Tx) (setupRecord, bool, error) {
	plain, _, err := t.Get(kindSetup, s.setupID())
	defer clear(plain)
	if errors.Is(err, vault.ErrMissing) {
		return setupRecord{}, false, nil
	}
	var r setupRecord
	if err != nil || decode(plain, &r) != nil || len(r.Digest) != 32 {
		return setupRecord{}, false, ErrUnavailable
	}
	return r, true, nil
}

// Exists reports whether any account has been made.
func (s *Store) Exists() (bool, error) {
	var n int
	err := s.v.View(func(t *vault.Tx) error {
		var err error
		n, err = s.count(t)
		return err
	})
	return n > 0, err
}

// Names lists the accounts' names, for a person on the server who forgot theirs.
// No page and no answer to a browser says them.
func (s *Store) Names() ([]string, error) {
	var names []string
	err := s.v.View(func(t *vault.Tx) error {
		ids, err := t.IDs(kindAccount)
		if err != nil {
			return ErrUnavailable
		}
		for _, id := range ids {
			r, err := s.readAccountID(t, id)
			if err != nil {
				return ErrUnavailable
			}
			names = append(names, r.Name)
		}
		return nil
	})
	return names, err
}

// Get reads one account.
func (s *Store) Get(name string) (Account, error) {
	var out Account
	err := s.v.View(func(t *vault.Tx) error {
		r, err := s.readAccount(t, name)
		out = r.public()
		return err
	})
	return out, err
}

// NewSetupCode replaces any earlier setup code with a new one that works for
// SetupLife. With an empty name it makes the first account, and is refused
// once one exists. With a name, it replaces that account's password and phone.
func (s *Store) NewSetupCode(name string) (string, time.Time, error) {
	key := s.v.CodeKey()
	defer clear(key)
	code, digest, err := account.NewBootstrapCode(key)
	if err != nil {
		return "", time.Time{}, ErrUnavailable
	}
	until := s.now().UTC().Add(SetupLife).Truncate(time.Second)
	err = s.v.Update(func(t *vault.Tx) error {
		n, err := s.count(t)
		if err != nil {
			return err
		}
		if name == "" && n >= MaxAccounts {
			return ErrRefused
		}
		if name != "" {
			if _, err := s.readAccount(t, name); err != nil {
				return err
			}
		}
		return put(t, kindSetup, s.setupID(), setupRecord{Digest: digest, Account: name, Until: until.Format(timeLayout)})
	})
	if err != nil {
		return "", time.Time{}, err
	}
	return code, until, nil
}

// setupFor checks a setup code and the name it is used with, inside t.
func (s *Store) setupFor(t *vault.Tx, code, name string) error {
	r, ok, err := s.readSetup(t)
	if err != nil {
		return err
	}
	if !ok {
		return ErrRefused
	}
	until, err := time.Parse(timeLayout, r.Until)
	if err != nil {
		return ErrUnavailable
	}
	key := s.v.CodeKey()
	defer clear(key)
	if len(code) == 0 || len(code) > 64 ||
		subtle.ConstantTimeCompare(account.CodeDigest(key, code), r.Digest) != 1 || !s.now().Before(until) {
		return ErrRefused
	}
	if r.Account != "" {
		if r.Account != name {
			return ErrRefused
		}
		_, err := s.readAccount(t, name)
		return err
	}
	n, err := s.count(t)
	if err != nil {
		return err
	}
	if n >= MaxAccounts {
		return ErrRefused
	}
	return nil
}

// CheckSetup says whether code is the setup code that works now, for name.
// It changes nothing.
func (s *Store) CheckSetup(code, name string) error {
	return s.v.View(func(t *vault.Tx) error { return s.setupFor(t, code, name) })
}

// FinishSetup makes the account the setup code is for, or replaces its
// password and phone, and spends the code, all in one write. step is the
// phone code step that confirmed seed. It returns the account's ten new
// recovery codes; earlier ones stop working.
func (s *Store) FinishSetup(code, name string, password account.PasswordHash, seed string, step int64) ([]string, Account, error) {
	key := s.v.CodeKey()
	defer clear(key)
	codes, digests, err := account.NewRecoveryCodes(key)
	if err != nil {
		return nil, Account{}, ErrUnavailable
	}
	var out Account
	err = s.v.Update(func(t *vault.Tx) error {
		if err := s.setupFor(t, code, name); err != nil {
			return err
		}
		r, err := s.readAccount(t, name)
		switch {
		case errors.Is(err, ErrRefused):
			r = accountRecord{Name: name, CreatedAt: s.now().UTC().Format(timeLayout)}
		case err != nil:
			return err
		}
		// A setup replaces every way the account signs in: passkeys go too,
		// since the person may have lost the device that holds them.
		r.Password, r.Seed, r.LastStep, r.Recovery, r.Passkeys, r.Devices = password, seed, step, digests, nil, nil
		r.Revision++
		if err := put(t, kindAccount, s.accountID(name), r); err != nil {
			return err
		}
		if t.Delete(kindSetup, s.setupID()) != nil {
			return ErrUnavailable
		}
		out = r.public()
		return nil
	})
	if err != nil {
		return nil, Account{}, err
	}
	return codes, out, nil
}

// noAccount is checked against when a name is unknown, so a wrong name costs
// the same work as a wrong password, the first one after a start too, and
// says nothing about which names exist. No password is known to match it, and
// the answer is not used.
var noAccount = account.PasswordHash{Version: 1, Salt: make([]byte, 16), Sum: make([]byte, 32)}

// CheckPassword checks a name and its password.
func (s *Store) CheckPassword(name, password string) (Account, error) {
	var r accountRecord
	err := s.v.View(func(t *vault.Tx) error {
		var err error
		r, err = s.readAccount(t, name)
		return err
	})
	if errors.Is(err, ErrRefused) {
		noAccount.Verify(password)
		return Account{}, ErrRefused
	}
	if err != nil {
		return Account{}, err
	}
	if !r.Password.Verify(password) {
		return Account{}, ErrRefused
	}
	return r.public(), nil
}

// PhoneCode tells a phone code from a recovery code: six digits.
func PhoneCode(code string) bool {
	if len(code) != 6 {
		return false
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// UseCode accepts a phone code or a recovery code for an account still at
// revision. Each works once: the phone code's step is kept, and a recovery
// code is taken off the list.
func (s *Store) UseCode(name string, revision uint64, code string) (Account, error) {
	var out Account
	err := s.v.Update(func(t *vault.Tx) error {
		r, err := s.readAccount(t, name)
		if err != nil {
			return err
		}
		if r.Revision != revision {
			return ErrChanged
		}
		if PhoneCode(code) {
			step, ok := account.CheckCode(r.Seed, code, s.now(), r.LastStep)
			if !ok {
				return ErrRefused
			}
			r.LastStep = step
		} else {
			key := s.v.CodeKey()
			defer clear(key)
			rest, ok := account.UseRecoveryCode(key, code, r.Recovery)
			if !ok {
				return ErrRefused
			}
			r.Recovery = rest
		}
		if err := put(t, kindAccount, s.accountID(name), r); err != nil {
			return err
		}
		out = r.public()
		return nil
	})
	return out, err
}

// change rewrites an account still at revision, and counts one revision:
// every session made before it ends.
func (s *Store) change(name string, revision uint64, fn func(*accountRecord) error) (Account, error) {
	var out Account
	err := s.v.Update(func(t *vault.Tx) error {
		r, err := s.readAccount(t, name)
		if err != nil {
			return err
		}
		if r.Revision != revision {
			return ErrChanged
		}
		if err := fn(&r); err != nil {
			return err
		}
		r.Revision++
		if err := put(t, kindAccount, s.accountID(name), r); err != nil {
			return err
		}
		out = r.public()
		return nil
	})
	return out, err
}

// ChangePassword replaces the password once the current one is checked. The
// slow work runs before the write, so the vault is never held for it.
func (s *Store) ChangePassword(name string, revision uint64, current, next string) (Account, error) {
	if current == next || account.CheckNewPassword(next) != nil {
		return Account{}, ErrWeak
	}
	a, err := s.CheckPassword(name, current)
	if err != nil {
		return Account{}, err
	}
	if a.Revision != revision {
		return Account{}, ErrChanged
	}
	hash, err := account.HashPassword(next)
	if err != nil {
		return Account{}, ErrWeak
	}
	return s.change(name, revision, func(r *accountRecord) error {
		// Devices known before are forgotten: one may be why the password
		// changed.
		r.Password, r.Devices = hash, nil
		return nil
	})
}

// KnownDevice says whether digest is a device the account signed in from
// completely within DeviceLife. Any error is a no.
//
// It reads every account, whichever was named, and compares the name only
// once it found the device. So the time it takes tells a stranger nothing
// about whether the name has an account (C108).
func (s *Store) KnownDevice(name string, digest [32]byte) bool {
	known := false
	_ = s.v.View(func(t *vault.Tx) error {
		ids, err := t.IDs(kindAccount)
		if err != nil {
			return err
		}
		now := s.now()
		for _, id := range ids {
			r, err := s.readAccountID(t, id)
			if err != nil {
				continue
			}
			for _, d := range r.Devices {
				until, err := time.Parse(timeLayout, d.Until)
				if err == nil && now.Before(until) && subtle.ConstantTimeCompare(d.Digest, digest[:]) == 1 {
					known = known || r.Name == name
				}
			}
		}
		return nil
	})
	return known
}

// RememberDevice keeps digest as a device the account, still at revision,
// signed in from, for DeviceLife from now. Devices past it go, and beyond
// MaxDevices those that signed in longest ago. It counts no revision, so no
// session ends.
func (s *Store) RememberDevice(name string, revision uint64, digest [32]byte) error {
	return s.v.Update(func(t *vault.Tx) error {
		r, err := s.readAccount(t, name)
		if err != nil {
			return err
		}
		if r.Revision != revision {
			return ErrChanged
		}
		now := s.now()
		kept := make([]storedDevice, 0, len(r.Devices)+1)
		for _, d := range r.Devices {
			until, err := time.Parse(timeLayout, d.Until)
			if err != nil || !now.Before(until) || bytes.Equal(d.Digest, digest[:]) {
				continue
			}
			kept = append(kept, d)
		}
		kept = append(kept, storedDevice{Digest: bytes.Clone(digest[:]), Until: now.UTC().Add(DeviceLife).Format(timeLayout)})
		if len(kept) > MaxDevices {
			kept = kept[len(kept)-MaxDevices:]
		}
		r.Devices = kept
		return put(t, kindAccount, s.accountID(name), r)
	})
}

// ReplacePhone keeps a new phone key that step confirmed. The old phone's
// codes stop working; the recovery codes stay.
func (s *Store) ReplacePhone(name string, revision uint64, seed string, step int64) (Account, error) {
	return s.change(name, revision, func(r *accountRecord) error {
		r.Seed, r.LastStep = seed, step
		return nil
	})
}

// NewRecoveryCodes replaces every recovery code with ten new ones.
func (s *Store) NewRecoveryCodes(name string, revision uint64) ([]string, Account, error) {
	key := s.v.CodeKey()
	defer clear(key)
	codes, digests, err := account.NewRecoveryCodes(key)
	if err != nil {
		return nil, Account{}, ErrUnavailable
	}
	a, err := s.change(name, revision, func(r *accountRecord) error {
		r.Recovery = digests
		return nil
	})
	if err != nil {
		return nil, Account{}, err
	}
	return codes, a, nil
}

// UserHandle is the WebAuthn user ID for an account: a keyed digest of its
// name, the same every time, that says nothing about the name without the
// instance key.
func (s *Store) UserHandle(name string) []byte {
	raw, _ := hex.DecodeString(s.v.Index("passkey-user", name))
	return raw
}

// ErrPasskeyLimit says the account keeps MaxPasskeys already, or this one.
var ErrPasskeyLimit = errors.New("passkey refused")

// AddPasskey keeps a passkey the account added. It counts a revision: how
// the account signs in changed, so its other sessions end.
func (s *Store) AddPasskey(name string, revision uint64, credential passkey.Credential, label string) (Account, error) {
	return s.change(name, revision, func(r *accountRecord) error {
		if len(r.Passkeys) >= MaxPasskeys {
			return ErrPasskeyLimit
		}
		for _, p := range r.Passkeys {
			if bytes.Equal(p.Credential.ID, credential.ID) {
				return ErrPasskeyLimit
			}
		}
		r.Passkeys = append(r.Passkeys, storedPasskey{Credential: credential, Name: label, Added: s.now().UTC().Format(timeLayout)})
		return nil
	})
}

// RemovePasskey forgets one passkey, and counts a revision.
func (s *Store) RemovePasskey(name string, revision uint64, id []byte) (Account, error) {
	return s.change(name, revision, func(r *accountRecord) error {
		kept := r.Passkeys[:0]
		for _, p := range r.Passkeys {
			if !bytes.Equal(p.Credential.ID, id) {
				kept = append(kept, p)
			}
		}
		if len(kept) == len(r.Passkeys) {
			return ErrRefused
		}
		r.Passkeys = kept
		return nil
	})
}

// UsePasskey finds the account's passkey with id and lets verify check its
// answer; verify returns the passkey's new signature count, which is kept.
// The account must still be at revision.
func (s *Store) UsePasskey(name string, revision uint64, id []byte, verify func(passkey.Credential) (uint32, error)) (Account, error) {
	var out Account
	err := s.v.Update(func(t *vault.Tx) error {
		r, err := s.readAccount(t, name)
		if err != nil {
			return err
		}
		if r.Revision != revision {
			return ErrChanged
		}
		for i := range r.Passkeys {
			if !bytes.Equal(r.Passkeys[i].Credential.ID, id) {
				continue
			}
			count, err := verify(r.Passkeys[i].Credential)
			if err != nil {
				return ErrRefused
			}
			r.Passkeys[i].Credential.SignCount = count
			r.Passkeys[i].LastUsed = s.now().UTC().Format(timeLayout)
			if err := put(t, kindAccount, s.accountID(name), r); err != nil {
				return err
			}
			out = r.public()
			return nil
		}
		return ErrRefused
	})
	return out, err
}

// PasskeyCredentials lists the credential IDs an account's sign-in may use.
func (s *Store) PasskeyCredentials(name string) ([][]byte, error) {
	a, err := s.Get(name)
	if err != nil {
		return nil, err
	}
	ids := make([][]byte, 0, len(a.Passkeys))
	for _, p := range a.Passkeys {
		ids = append(ids, p.ID)
	}
	return ids, nil
}
