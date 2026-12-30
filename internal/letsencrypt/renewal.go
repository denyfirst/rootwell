package letsencrypt

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/denyfirst/rootwell/internal/renewalpolicy"
)

// maxDirectory bounds the directory as RenewalInfo reads it.
const maxDirectory = 64 << 10

// RenewalInfo asks when Let's Encrypt wants the certificate in der renewed
// (RFC 9773). The question needs no account and is not signed.
func (c *Client) RenewalInfo(ctx context.Context, der []byte) (renewalpolicy.Information, error) {
	var info renewalpolicy.Information
	id, err := renewalpolicy.CertificateID(der)
	if err != nil {
		return info, fail(ErrInput)
	}
	err = step(ctx, ErrAnswer, func(ctx context.Context) error {
		// The library does not read this address from the directory.
		body, _, err := c.get(ctx, c.acme.DirectoryURL, maxDirectory)
		if err != nil {
			return err
		}
		var d struct {
			RenewalInfo string `json:"renewalInfo"`
		}
		if json.Unmarshal(body, &d) != nil || !c.address(d.RenewalInfo) || strings.ContainsRune(d.RenewalInfo, '?') {
			return fail(ErrAnswer)
		}
		body, header, err := c.get(ctx, strings.TrimSuffix(d.RenewalInfo, "/")+"/"+id, renewalpolicy.MaxInformationBytes)
		if err != nil {
			return err
		}
		if info, err = renewalpolicy.ParseInformation(body, header.Values("Retry-After"), c.now()); err != nil {
			return fail(ErrAnswer)
		}
		return nil
	})
	if err != nil {
		return renewalpolicy.Information{}, err
	}
	return info, nil
}

// get reads one address that takes no signature.
func (c *Client) get(ctx context.Context, address string, most int64) ([]byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, nil, fail(ErrInput)
	}
	req.Header.Set("User-Agent", "Rootwell")
	res, err := c.http.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, most+1))
	switch {
	case err != nil:
		return nil, nil, fail(ErrDown)
	case res.StatusCode == http.StatusTooManyRequests:
		return nil, nil, fail(ErrLimit)
	case res.StatusCode >= 500:
		return nil, nil, fail(ErrDown)
	case res.StatusCode != http.StatusOK || int64(len(body)) > most:
		return nil, nil, fail(ErrAnswer)
	}
	return body, res.Header, nil
}
