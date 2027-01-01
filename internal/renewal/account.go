package renewal

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"strings"

	"github.com/denyfirst/rootwell/internal/keymatch"
	"github.com/denyfirst/rootwell/internal/letsencrypt"
	"github.com/denyfirst/rootwell/internal/vault"
)

// ErrNoAccount says that no account at Let's Encrypt is open yet.
var ErrNoAccount = errors.New("no account at Let's Encrypt is open")

// newAccountKey makes an account's key, and returns it as PKCS #8 besides.
func newAccountKey() (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	return key, der, err
}

// readAccountKey reads a key newAccountKey made. What keymatch lends is cleared
// after it, so the key is one of its own.
func readAccountKey(der []byte) (key *ecdsa.PrivateKey, err error) {
	if err := keymatch.WithPrivateKey(der, func(lent any, _ keymatch.Encoding) error {
		own, ok := lent.(*ecdsa.PrivateKey)
		if !ok || own.Curve != elliptic.P256() {
			return ErrUnavailable
		}
		raw, err := own.Bytes()
		defer clear(raw)
		if err != nil {
			return err
		}
		key, err = ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
		return err
	}); err != nil {
		return nil, ErrUnavailable
	}
	return key, nil
}

// keys reads the account and its key. Without either there is no account yet.
func (e *Engine) keys(t *vault.Tx) (a Account, k accountKey, there bool, err error) {
	hasAccount, err := get(t, kindAccount, e.one(kindAccount), &a)
	if err != nil {
		return a, k, false, err
	}
	hasKey, err := get(t, kindAccountKey, e.one(kindAccountKey), &k)
	if err != nil || hasKey != hasAccount || hasKey && (len(k.Key) == 0 || a.Terms == "" || a.Agreed.IsZero()) {
		return a, k, false, ErrUnavailable
	}
	return a, k, hasAccount, nil
}

// account opens Let's Encrypt for the account. The caller holds the turn. One that
// is not open is letsencrypt.ErrAccount.
func (e *Engine) account(ctx context.Context) (authority, error) {
	var a Account
	var k accountKey
	defer func() { clear(k.Key); clear(k.Next) }()
	if err := e.read(func(t *vault.Tx) (err error) {
		a, k, _, err = e.keys(t)
		return err
	}); err != nil {
		return nil, err
	}
	if a.Address == "" {
		return nil, letsencrypt.ErrAccount
	}
	return e.open(ctx, k)
}

// open returns Let's Encrypt for the account whose key k is.
func (e *Engine) open(ctx context.Context, k accountKey) (authority, error) {
	if k.Next != nil {
		return e.settleKey(ctx, k)
	}
	key, err := readAccountKey(k.Key)
	if err != nil {
		return nil, err
	}
	return e.authority(key)
}

// settleKey ends a change of the account's key that was cut off: Let's Encrypt says
// which of the two the account has, and only that one is kept.
func (e *Engine) settleKey(ctx context.Context, k accountKey) (authority, error) {
	for _, der := range [][]byte{k.Next, k.Key} {
		key, err := readAccountKey(der)
		if err != nil {
			return nil, err
		}
		a, err := e.authority(key)
		if err != nil {
			return nil, err
		}
		switch _, err = a.Account(ctx); {
		case err == nil:
			return a, e.keepKey(der)
		case !errors.Is(err, letsencrypt.ErrAccount):
			return nil, err
		}
	}
	return nil, letsencrypt.ErrAccount // closed: neither has one, and both stay
}

// keepKey makes der the account's one key.
func (e *Engine) keepKey(der []byte) error {
	return e.write(func(t *vault.Tx) error {
		return put(t, kindAccountKey, e.one(kindAccountKey), accountKey{Key: der})
	})
}

// Terms returns the address of the agreement Let's Encrypt has now, for a person to
// read and agree to. It is asked with a key that is thrown away.
func (e *Engine) Terms(ctx context.Context) (string, error) {
	key, _, err := newAccountKey()
	if err != nil {
		return "", err
	}
	a, err := e.authority(key)
	if err != nil {
		return "", err
	}
	return a.Terms(ctx)
}

// Agree opens the account, once a person agreed to the agreement at terms, or notes
// that they agreed to a newer one. What waited for this goes on.
func (e *Engine) Agree(ctx context.Context, terms string) error {
	if err := e.take(ctx); err != nil {
		return err
	}
	defer e.give()
	if !strings.HasPrefix(terms, "https://") { // nobody read those
		return letsencrypt.ErrTerms
	}
	lost, err := e.lost(ctx)
	if err != nil {
		return err
	}
	address, err := e.register(ctx, terms, lost)
	if errors.Is(err, letsencrypt.ErrAccount) && !lost {
		// The account was closed, and its key never gets another.
		address, err = e.register(ctx, terms, true)
	}
	if err != nil {
		return err
	}
	if err := e.write(func(t *vault.Tx) error {
		if err := put(t, kindAccount, e.one(kindAccount), Account{Terms: terms, Agreed: e.now(), Address: address}); err != nil {
			return err
		}
		return retry(t, NoAccount, NewTerms)
	}); err != nil {
		return err
	}
	e.rouse()
	return nil
}

// lost reports whether there was an account, and Let's Encrypt knows none for its key any
// more. Whoever has a copy of that key may have given the account another one. So the
// key is known to somebody, and no new account gets it.
func (e *Engine) lost(ctx context.Context) (bool, error) {
	var was Account
	if err := e.read(func(t *vault.Tx) error {
		a, k, _, err := e.keys(t)
		clear(k.Key)
		clear(k.Next)
		was = a
		return err
	}); err != nil || was.Address == "" {
		return false, err
	}
	a, err := e.account(ctx)
	if err == nil {
		_, err = a.Account(ctx)
	}
	if errors.Is(err, letsencrypt.ErrAccount) {
		return true, nil
	}
	return false, err
}

// register opens an account and returns its address. The key is sealed before Let's
// Encrypt sees it, so no account is one that nobody has the key of. A key that is
// there is used again, unless fresh.
func (e *Engine) register(ctx context.Context, terms string, fresh bool) (string, error) {
	var k accountKey
	defer func() { clear(k.Key); clear(k.Next) }()
	if err := e.write(func(t *vault.Tx) error {
		_, old, there, err := e.keys(t)
		if k = old; err != nil || there && !fresh {
			return err
		}
		clear(old.Key)
		clear(old.Next)
		if _, k.Key, err = newAccountKey(); err != nil {
			return err
		}
		k.Next = nil
		return errors.Join(put(t, kindAccount, e.one(kindAccount), Account{Terms: terms, Agreed: e.now()}),
			put(t, kindAccountKey, e.one(kindAccountKey), k))
	}); err != nil {
		return "", err
	}
	a, err := e.open(ctx, k)
	if err != nil {
		return "", err
	}
	if err := a.Register(ctx, terms); err != nil {
		return "", err
	}
	return a.Account(ctx)
}

// NewAccountKey gives the account another key: whoever took the old one has nothing
// any more. Both are kept until Let's Encrypt said that it has the new one.
func (e *Engine) NewAccountKey(ctx context.Context) error {
	if err := e.take(ctx); err != nil {
		return err
	}
	defer e.give()
	a, err := e.account(ctx) // ends an earlier change first
	if errors.Is(err, letsencrypt.ErrAccount) {
		return ErrNoAccount
	}
	if err != nil {
		return err
	}
	next, der, err := newAccountKey()
	defer clear(der)
	if err != nil {
		return err
	}
	if err := e.write(func(t *vault.Tx) error {
		_, k, there, err := e.keys(t)
		if err != nil || !there {
			return errors.Join(err, ErrUnavailable)
		}
		k.Next = der
		return put(t, kindAccountKey, e.one(kindAccountKey), k)
	}); err != nil {
		return err
	}
	if err := a.ChangeKey(ctx, next); err != nil {
		return err // which of the two it has is asked before the next step
	}
	return e.keepKey(der)
}
