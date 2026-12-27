package servingstore

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/denyfirst/rootwell/internal/publicinventory"
	"github.com/denyfirst/rootwell/internal/servecert"
	"github.com/denyfirst/rootwell/internal/vault"
)

const kindOwn = "serving-own"

// Own is the operator's choice of a certificate of their own (ADR 0128): the
// name people open Rootwell at, and which of the certificates kept in Rootwell
// it shows there. The key stays with that certificate. It is a record of its
// own, so neither making a new authority nor a choice touches the other.
type Own struct {
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
}

func (o Own) valid() bool {
	name, err := servecert.OwnName(o.Name)
	return err == nil && name == o.Name && publicinventory.ValidFingerprint(o.Fingerprint)
}

// LoadOwn reads the choice; ok is false when Rootwell shows only its own
// certificate.
func LoadOwn(v *vault.Store) (own Own, ok bool, err error) {
	err = v.View(func(t *vault.Tx) error {
		plain, _, err := t.Get(kindOwn, v.Index(kindOwn, "own"))
		if errors.Is(err, vault.ErrMissing) {
			return nil
		}
		if err != nil {
			return ErrUnavailable
		}
		d := json.NewDecoder(bytes.NewReader(plain))
		d.DisallowUnknownFields()
		if d.Decode(&own) != nil || d.More() || !own.valid() {
			return ErrUnavailable
		}
		ok = true
		return nil
	})
	if err != nil {
		return Own{}, false, ErrUnavailable
	}
	return own, ok, nil
}

// SaveOwn keeps the choice.
func SaveOwn(v *vault.Store, own Own) error {
	if !own.valid() {
		return ErrRefused
	}
	data, err := json.Marshal(own)
	if err != nil {
		return ErrUnavailable
	}
	if v.Update(func(t *vault.Tx) error { return t.Put(kindOwn, v.Index(kindOwn, "own"), data) }) != nil {
		return ErrUnavailable
	}
	return nil
}

// RemoveOwn goes back to Rootwell's own certificate alone. The chosen one
// stays among the certificates kept here.
func RemoveOwn(v *vault.Store) error {
	if v.Update(func(t *vault.Tx) error { return t.Delete(kindOwn, v.Index(kindOwn, "own")) }) != nil {
		return ErrUnavailable
	}
	return nil
}
