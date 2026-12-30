package certstore

// Certificates Rootwell got by itself (ADR 0135).
//
// The engine of the renewals keeps such a certificate in the same write in which
// it closes the order for it, so a crash leaves either both or neither. It names
// no generation: it is no page that could be out of date, and every page that is
// open is out of date after it.

import (
	"errors"
	"time"

	"github.com/denyfirst/rootwell/internal/certificatepair"
	"github.com/denyfirst/rootwell/internal/publicinventory"
	"github.com/denyfirst/rootwell/internal/vault"
)

// ListIn returns the certificates as t sees them, oldest first. No key is opened.
func (s *Store) ListIn(t *vault.Tx) ([]publicinventory.Record, error) {
	records, _, err := s.list(t)
	return records, err
}

// Renewed keeps, as a part of t, a certificate Rootwell got by itself, with those
// that lead to its root and the key it made for it. When older names a saved
// certificate, the new one takes its place as after a renewal by hand. It returns
// the new one's fingerprint.
func (s *Store) Renewed(t *vault.Tx, chain [][]byte, key []byte, older string) (string, error) {
	r, canonical, err := certificatepair.PrepareBundle(certificatepair.PublicPEM(chain), key, nil, "", "", "")
	defer func() { clear(canonical) }()
	if err != nil || r.KeyStatus != "matched" || len(canonical) == 0 || len(canonical) > maxKeyBytes {
		return "", certificatepair.ErrInvalid
	}
	generation, err := s.generation(t)
	if err != nil {
		return "", err
	}
	id, err := s.room(t, r.Fingerprint)
	if err != nil {
		return "", err
	}
	c := s.newRecord(r, generation+1)
	c.HasKey, c.Automatic = true, true
	if older != "" {
		took, err := s.takeOver(t, &c, older, true)
		if err != nil {
			return "", err
		}
		if took == "" {
			return "", ErrReplaced // or deleted, by a person, while this one was made
		}
	}
	if err := put(t, kindCertificate, id, c); err != nil {
		return "", err
	}
	if err := put(t, kindKey, id, keyRecord{Key: canonical}); err != nil {
		return "", err
	}
	return c.Fingerprint, s.count(t, generation+1)
}

// ForgetEnded deletes, with their keys, the certificates Rootwell got by itself
// that ended before the time before, once a newer one has their place. One that
// stays says true is left. A certificate a person added is never deleted here. It
// returns how many went.
func (s *Store) ForgetEnded(before time.Time, stays func(fingerprint string) bool) (int, error) {
	gone := func(c certificateRecord) bool {
		end, ok := ends(c)
		return c.Automatic && c.ReplacedBy != "" && ok && end.Before(before) && !stays(c.Fingerprint)
	}
	none := errors.New("nothing to delete")
	count := 0
	err := s.v.Update(func(t *vault.Tx) error {
		count = 0
		all, err := s.stored(t)
		if err != nil {
			return err
		}
		newer := map[string]string{}
		for _, c := range all {
			if gone(c) {
				newer[c.Fingerprint] = c.ReplacedBy
			}
		}
		if len(newer) == 0 {
			return none // no write, so the vault's file stays as it is
		}
		for _, c := range all {
			id := s.v.Index(kindCertificate, c.Fingerprint)
			if _, ended := newer[c.Fingerprint]; ended {
				if t.Delete(kindKey, id) != nil || t.Delete(kindCertificate, id) != nil {
					return ErrUnavailable
				}
				count++
				continue
			}
			// One that a deleted certificate had replaced stays replaced, by the one
			// that took the deleted one's place: it must not look like the newest.
			at := c.ReplacedBy
			for range len(all) {
				next, ended := newer[at]
				if !ended {
					break
				}
				at = next
			}
			if at != c.ReplacedBy {
				c.ReplacedBy = at
				if err := put(t, kindCertificate, id, c); err != nil {
					return err
				}
			}
		}
		generation, err := s.generation(t)
		if err != nil {
			return err
		}
		return s.count(t, generation+1)
	})
	if errors.Is(err, none) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return count, nil
}
