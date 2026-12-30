package letsencrypt

import (
	"context"
	"crypto/ecdsa"
	"errors"

	"golang.org/x/crypto/acme"
)

// Terms returns the address of the agreement Let's Encrypt has now.
func (c *Client) Terms(ctx context.Context) (string, error) {
	var terms string
	err := step(ctx, ErrAnswer, func(ctx context.Context) (err error) {
		terms, err = c.terms(ctx)
		return err
	})
	return terms, err
}

func (c *Client) terms(ctx context.Context) (string, error) {
	d, err := c.acme.Discover(ctx)
	if err != nil {
		return "", err
	}
	if d.ExternalAccountRequired || !readable(d.Terms) {
		return "", fail(ErrAnswer)
	}
	return d.Terms, nil
}

// readable reports whether terms is an address a person can be shown and asked to
// open.
func readable(terms string) bool {
	if len(terms) <= len("https://") || len(terms) > maxAddress || terms[:len("https://")] != "https://" {
		return false
	}
	for i := range len(terms) {
		if terms[i] <= ' ' || terms[i] > '~' {
			return false
		}
	}
	return true
}

// Register opens an account for the key, by the agreement at terms. When Let's
// Encrypt has another by now, nothing is agreed to. A key that has an account
// already keeps it. No address of the person's is sent.
func (c *Client) Register(ctx context.Context, terms string) error {
	return step(ctx, ErrAccount, func(ctx context.Context) error {
		now, err := c.terms(ctx)
		if err != nil {
			return err
		}
		if now != terms {
			return fail(ErrTerms)
		}
		_, err = c.acme.Register(ctx, &acme.Account{}, func(tos string) bool { return tos == terms })
		if err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
			return err
		}
		c.acme.KID = "" // read back below, with the account's state
		return c.account(ctx)
	})
}

// Account returns the address of the key's account, by which a CAA record can name
// it. A key without one that can be used is ErrAccount.
func (c *Client) Account(ctx context.Context) (string, error) {
	if err := step(ctx, ErrAccount, c.account); err != nil {
		return "", err
	}
	return string(c.acme.KID), nil
}

// account finds the key's account, which every request about an order names. The
// library asks for it by itself too, but goes on without one when it finds none.
func (c *Client) account(ctx context.Context) error {
	if c.acme.KID != "" {
		return nil
	}
	a, err := c.acme.GetReg(ctx, "")
	switch {
	case err != nil:
		return err
	case a.Status != acme.StatusValid:
		return fail(ErrAccount)
	case !c.address(a.URI):
		return fail(ErrAnswer)
	}
	c.acme.KID = acme.KeyID(a.URI)
	return nil
}

// ChangeKey gives the account next in place of its key. After a failure that left
// open what happened, Account says with either key which one the account has.
func (c *Client) ChangeKey(ctx context.Context, next *ecdsa.PrivateKey) error {
	if !accountKey(next) {
		return fail(ErrInput)
	}
	return step(ctx, ErrAccount, func(ctx context.Context) error {
		if err := c.account(ctx); err != nil {
			return err
		}
		return c.acme.AccountKeyRollover(ctx, next)
	})
}
