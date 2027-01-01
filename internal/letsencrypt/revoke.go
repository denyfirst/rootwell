package letsencrypt

import (
	"context"

	"golang.org/x/crypto/acme"

	"github.com/denyfirst/rootwell/internal/certinspect"
)

// Revoke has the certificate in der revoked, because somebody else may have its key:
// Let's Encrypt asks for that (https://letsencrypt.org/docs/revoking/). The account
// that got it asks, so its key is not needed. One that was revoked before is no
// failure.
func (c *Client) Revoke(ctx context.Context, der []byte) error {
	if _, err := certinspect.ParseDER(der); err != nil {
		return fail(ErrInput)
	}
	return step(ctx, ErrAnswer, func(ctx context.Context) error {
		if err := c.account(ctx); err != nil {
			return err
		}
		return c.acme.RevokeCert(ctx, nil, der, acme.CRLReasonKeyCompromise)
	})
}
