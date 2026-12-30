// Package azuredns writes the records that prove a name at Azure DNS, in one public
// zone, for an application that may do nothing else there (ADR 0135).
//
// A role at Azure can be given for a single record set. What an application may do
// cannot be asked without a right of its own, so internal/dnsplace finds out: Azure
// looks at the rights first, and only then finds that the set is not the one named.
//
// Azure changes a set as a whole and gives each of its states a mark. The client names
// the mark of the set it read, and Azure refuses the change when somebody made another
// meanwhile: no value of another program is lost. A set whose last value is taken out
// stays, empty, and the internet does not see it. The role that was given for it
// would go with it.
package azuredns

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/denyfirst/rootwell/internal/dnsname"
	"github.com/denyfirst/rootwell/internal/dnsplace"
)

// Login is where an application proves who it is, and Manager where Azure is changed.
// Both are those of the public Azure, not of the ones for China and for the government
// of the United States.
const (
	Login   = "https://login.microsoftonline.com/"
	Manager = "https://management.azure.com/"
)

const (
	// version is the version of the interface that is spoken.
	version = "2018-05-01"
	// ttl is the time to live of a new set, so a proof that is gone is soon forgotten.
	ttl = 60
	// maxPass is the longest pass that is sent on.
	maxPass = 16 << 10
	// noMark is a mark no set has.
	noMark = "00000000-0000-0000-0000-000000000000"
)

// Zone is a public DNS zone, and the application that may write there. It holds no
// secret.
type Zone struct {
	Tenant string `json:"tenant"` // the directory the application is in
	App    string `json:"app"`    // the application's ID there
	// ID is the zone's address inside Azure: /subscriptions/<ID>/resourceGroups/<name>/
	// providers/Microsoft.Network/dnszones/<zone>
	ID string `json:"id"`
}

// parts reads z.ID. Azure writes its fixed words in more than one way.
func (z Zone) parts() (subscription, group, name string, ok bool) {
	p := strings.Split(z.ID, "/")
	if len(p) != 9 || p[0] != "" || !strings.EqualFold(p[1], "subscriptions") || !strings.EqualFold(p[3], "resourceGroups") ||
		!strings.EqualFold(p[5], "providers") || !strings.EqualFold(p[6], "Microsoft.Network") || !strings.EqualFold(p[7], "dnszones") {
		return "", "", "", false
	}
	name = strings.ToLower(p[8])
	return p[2], p[4], name, uuid(p[2]) && validGroup(p[4]) && dnsname.Record(name)
}

// Valid reports whether z can be asked for.
func (z Zone) Valid() bool {
	_, _, _, ok := z.parts()
	return ok && uuid(z.Tenant) && uuid(z.App)
}

func uuid(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// validGroup reports whether s can name a resource group: letters, digits and a few
// signs, and no dot at the end. Azure takes letters of every script; an address with
// them is refused here.
func validGroup(s string) bool {
	return s != "" && len(s) <= 90 && !strings.HasSuffix(s, ".") && !strings.ContainsFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("-_.()", r)
	})
}

// ValidSecret reports whether secret can be an application's.
func ValidSecret(secret string) bool {
	return len(secret) >= 16 && printable(secret, 256)
}

func printable(s string, most int) bool {
	return s != "" && len(s) <= most && !strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' })
}

type client struct {
	login  string // where a pass is asked for
	zone   *url.URL
	name   string
	calls  *dnsplace.Calls
	app    string
	secret string
	pass   string // what Azure gives for the secret, for about an hour
}

// New returns the place z, opened with the application's secret.
func New(z Zone, secret string) (*dnsplace.Place, error) {
	return NewAt(Login, Manager, z, secret, dnsplace.HTTP())
}

// NewAt returns the place z of an Azure at login and manager. Tests alone use it, for
// an Azure of their own; internal/architecture holds the program to New.
func NewAt(login, manager string, z Zone, secret string, hc *http.Client) (*dnsplace.Place, error) {
	c, err := newClient(login, manager, z, secret, hc)
	if err != nil {
		return nil, err
	}
	return dnsplace.Hold(c), nil
}

func newClient(login, manager string, z Zone, secret string, hc *http.Client) (*client, error) {
	from, err := base(login)
	if err != nil {
		return nil, err
	}
	zone, err := base(manager)
	if err != nil {
		return nil, err
	}
	if !z.Valid() || !ValidSecret(secret) || hc == nil {
		return nil, dnsplace.ErrInput
	}
	subscription, group, name, _ := z.parts()
	zone.Path += "subscriptions/" + subscription + "/resourceGroups/" + group + "/providers/Microsoft.Network/dnsZones/" + name + "/"
	from.Path += z.Tenant + "/oauth2/v2.0/token"
	return &client{login: from.String(), zone: zone, name: name, calls: dnsplace.Through(hc), app: z.App, secret: secret}, nil
}

func base(address string) (*url.URL, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !strings.HasSuffix(u.Path, "/") {
		return nil, dnsplace.ErrInput
	}
	return u, nil
}

// Name is the zone's name, which stands in its address.
func (c *client) Name(context.Context) (string, error) { return c.name, nil }

// value is one TXT record: strings that belong together.
type value struct {
	Value []string `json:"value"`
}

type address struct {
	Address string `json:"ipv4Address"`
}

// set is a record set as Azure writes and reads it: all of it that can be changed.
// Its owner's notes on it are kept as they came.
type set struct {
	Mark       string `json:"etag,omitempty"`
	Properties struct {
		TTL       int64           `json:"TTL"`
		Metadata  json.RawMessage `json:"metadata,omitempty"`
		Texts     []value         `json:"TXTRecords,omitzero"`
		Addresses []address       `json:"ARecords,omitzero"`
	} `json:"properties"`
}

// May asks to change a record set in a state that it never had.
func (c *client) May(ctx context.Context, name, kind string) (bool, error) {
	var s set
	s.Properties.TTL = ttl
	if kind == "TXT" {
		s.Properties.Texts = []value{{[]string{dnsplace.Nobodys()}}}
	} else {
		s.Properties.Addresses = []address{{"192.0.2.1"}} // it belongs to nobody (RFC 5737)
	}
	status, code, err := c.do(ctx, http.MethodPut, kind, name, noMark, s, nil)
	switch {
	case err != nil:
		return false, err
	case status == http.StatusForbidden:
		return false, nil
	case status == http.StatusPreconditionFailed || status == http.StatusNotFound && !noZone(code):
		return true, nil
	}
	return false, failure(status)
}

// Change writes each record's set anew, one after the other. When somebody else
// changed one in between, it is read again.
func (c *client) Change(ctx context.Context, sets []dnsplace.Set, add bool) error {
	for _, s := range sets {
		if err := c.changeOne(ctx, s, add); err != nil {
			return err
		}
	}
	return nil
}

func (c *client) changeOne(ctx context.Context, s dnsplace.Set, add bool) error {
	for range dnsplace.Tries {
		var old set
		status, _, err := c.do(ctx, http.MethodGet, "TXT", s.Record, "", nil, &old)
		switch {
		case err != nil:
			return err
		case status == http.StatusNotFound: // the set, or the zone: writing tells them apart
			old = set{}
			old.Properties.TTL = ttl
		case status != http.StatusOK:
			return failure(status)
		case !printable(old.Mark, 256) || old.Properties.TTL < 1:
			return dnsplace.ErrAnswer
		}
		after := old
		after.Properties.Texts = slices.Clone(old.Properties.Texts)
		changed := false
		for _, v := range s.Values {
			at := slices.IndexFunc(after.Properties.Texts, func(have value) bool { return strings.Join(have.Value, "") == v })
			if add && at < 0 {
				after.Properties.Texts, changed = append(after.Properties.Texts, value{[]string{v}}), true
			} else if !add && at >= 0 {
				after.Properties.Texts, changed = slices.Delete(after.Properties.Texts, at, at+1), true
			}
		}
		if !changed {
			return nil
		}
		after.Mark = ""
		status, _, err = c.do(ctx, http.MethodPut, "TXT", s.Record, old.Mark, after, nil)
		switch {
		case err != nil:
			return err
		case status == http.StatusOK || status == http.StatusCreated:
			return nil
		case status != http.StatusPreconditionFailed:
			return failure(status)
		}
	}
	return dnsplace.ErrRefused
}

// noZone reports whether code says that the zone, or what it stands in, is not there,
// and not only the record.
func noZone(code string) bool {
	return slices.Contains([]string{"ParentResourceNotFound", "ResourceGroupNotFound", "SubscriptionNotFound", "InvalidSubscriptionId"}, code)
}

// failure names what a status means.
func failure(status int) error {
	switch {
	case status == http.StatusUnauthorized:
		return dnsplace.ErrKey
	case status == http.StatusForbidden:
		return dnsplace.ErrElsewhere
	case status == http.StatusNotFound:
		return dnsplace.ErrNoZone
	case status == http.StatusBadRequest || status == http.StatusConflict:
		return dnsplace.ErrRefused
	case status >= 500:
		return dnsplace.ErrDown
	}
	return dnsplace.ErrAnswer
}

// enter gets a pass for the application's secret.
func (c *client) enter(ctx context.Context) error {
	form := url.Values{
		"grant_type": {"client_credentials"}, "client_id": {c.app}, "client_secret": {c.secret}, "scope": {Manager + ".default"},
	}.Encode()
	a, err := c.calls.Do(ctx, func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.login, strings.NewReader(form))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "Rootwell")
		return req, nil
	}, dnsplace.TooMany)
	if err != nil {
		return err
	}
	switch {
	case a.Status == http.StatusBadRequest || a.Status == http.StatusUnauthorized || a.Status == http.StatusForbidden:
		return dnsplace.ErrKey // no such directory, application or secret, or it ended
	case a.Status != http.StatusOK:
		return failure(a.Status)
	}
	var got struct {
		Kind string `json:"token_type"`
		Pass string `json:"access_token"`
	}
	if json.Unmarshal(a.Body, &got) != nil || !strings.EqualFold(got.Kind, "Bearer") || !printable(got.Pass, maxPass) {
		return dnsplace.ErrAnswer
	}
	c.pass = got.Pass
	return nil
}

// do sends one request about the record set of kind at name, with body when there is
// one, and reads an answer of 200 into into. A set is written only while it has mark,
// and with "" only when there is none. code is Azure's word for a refusal.
func (c *client) do(ctx context.Context, method, kind, name, mark string, body, into any) (status int, code string, err error) {
	sub, inside := dnsname.Under(name, c.name)
	if !inside {
		return 0, "", dnsplace.ErrInput
	}
	if sub == "" {
		sub = "@"
	}
	if c.pass == "" {
		if err := c.enter(ctx); err != nil {
			return 0, "", err
		}
	}
	target := *c.zone
	target.Path += kind + "/" + sub
	target.RawPath = ""
	target.RawQuery = "api-version=" + version
	var content []byte
	if body != nil {
		if content, err = json.Marshal(body); err != nil {
			return 0, "", dnsplace.ErrInput
		}
	}
	a, err := c.calls.Do(ctx, func() (*http.Request, error) {
		var reader io.Reader
		if body != nil {
			reader = bytes.NewReader(content)
		}
		req, err := http.NewRequestWithContext(ctx, method, target.String(), reader)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+c.pass)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "Rootwell")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
			if mark == "" {
				req.Header.Set("If-None-Match", "*")
			} else {
				req.Header.Set("If-Match", mark)
			}
		}
		return req, nil
	}, dnsplace.TooMany)
	switch {
	case err != nil:
		return 0, "", err
	case a.Status == http.StatusOK && into != nil && json.Unmarshal(a.Body, into) != nil:
		return 0, "", dnsplace.ErrAnswer
	case a.Status >= 400:
		var said struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		_ = json.Unmarshal(a.Body, &said) // without a code it is judged by its status
		code = said.Error.Code
	}
	return a.Status, code, nil
}
