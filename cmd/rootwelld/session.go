package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/denyfirst/rootwell/internal/account"
)

const (
	cookieName = "__Host-rootwell_session"
	// A signed-in session ends after 15 minutes without use and 8 hours at
	// most (ADR 0088).
	idleLife     = 15 * time.Minute
	absoluteLife = 8 * time.Hour
	// The phone code follows the password within five minutes; a phone being
	// confirmed during setup has fifteen.
	codeLife  = 5 * time.Minute
	setupLife = 15 * time.Minute
	// freshLife is how long a phone code lets a person show a key, delete one,
	// or change how they sign in, without being asked again.
	freshLife = 10 * time.Minute
	// maxSessions bounds the sessions kept in memory.
	maxSessions = 64
	// passkeyLife is how long a passkey challenge may be answered.
	passkeyLife = 2 * time.Minute
	// wrongCodesEnd is how many wrong codes end a session.
	wrongCodesEnd = 5
)

type stage int

const (
	// stageSetup: a setup code, a name and a password were accepted, and a
	// phone is being confirmed. Nothing is saved until it is.
	stageSetup stage = iota + 1
	// stageCode: the password was accepted, and the phone code is next.
	stageCode
	// stageReady: signed in.
	stageReady
)

type session struct {
	stage stage
	// page is the digest of the page key the session began with. Every request
	// must bring that key beside the cookie; a session without one answers to
	// nobody.
	page     [32]byte
	name     string
	revision uint64
	created  time.Time
	seen     time.Time
	fresh    time.Time
	wrong    int
	// held is the password step's attempt, still counted as a failure: it
	// pays for the first code, and a complete sign-in gives it back. So a
	// right password costs as much as a wrong one until a code follows it.
	held attempt
	// Setup and a phone replacement keep their pieces here, in memory only,
	// for the few minutes they last.
	setupCode string
	password  account.PasswordHash
	seed      string
	// A passkey ceremony under way: the challenge sent, what it is for, and
	// until when it may be answered. One answer uses it up.
	challenge      []byte
	challengeFor   string
	challengeUntil time.Time
}

func (s *session) live(now time.Time) bool {
	switch s.stage {
	case stageSetup:
		return now.Before(s.created.Add(setupLife))
	case stageCode:
		return now.Before(s.created.Add(codeLife))
	case stageReady:
		return now.Before(s.created.Add(absoluteLife)) && now.Before(s.seen.Add(idleLife))
	}
	return false
}

func (s *session) lifetime() time.Duration {
	switch s.stage {
	case stageSetup:
		return setupLife
	case stageCode:
		return codeLife
	}
	return absoluteLife
}

// sessionID reads the one session cookie. A request with two is treated as
// having none, so a cookie planted beside the real one cannot pick a session.
func sessionID(r *http.Request) ([32]byte, bool) { return cookieDigest(r, cookieName) }

// cookieDigest is the digest of the one cookie called name: 32 random bytes,
// as unpadded base64url. Two of them count as none.
func cookieDigest(r *http.Request, name string) ([32]byte, bool) {
	var value string
	count := 0
	for _, c := range r.Cookies() {
		if c.Name == name {
			value = c.Value
			count++
		}
	}
	if count != 1 || len(value) != 43 {
		return [32]byte{}, false
	}
	return sha256.Sum256([]byte(value)), true
}

// newToken is 32 random bytes as unpadded base64url, and its digest: only the
// digest is kept.
func newToken() (string, [32]byte, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", [32]byte{}, errors.New("no random bytes")
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	return token, sha256.Sum256([]byte(token)), nil
}

// currentSession finds the request's live session and returns a copy. The
// request must carry both the session's cookie and its page key: with the
// cookie alone it has no session, and learns, changes and ends nothing. touch
// counts the request as use; a page asking for its status does not.
func (g *gate) currentSession(r *http.Request, touch bool) ([32]byte, session, bool) {
	id, ok := sessionID(r)
	page, keyed := pageKey(r)
	if !ok || !keyed {
		return [32]byte{}, session{}, false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	s, ok := g.sessions[id]
	now := g.now()
	if !ok || !s.live(now) {
		delete(g.sessions, id)
		return [32]byte{}, session{}, false
	}
	if subtle.ConstantTimeCompare(page[:], s.page[:]) != 1 {
		return [32]byte{}, session{}, false
	}
	if touch && s.stage == stageReady {
		s.seen = now
	}
	return id, *s, true
}

var errTooManySessions = errors.New("too many sessions")

// issue keeps s under a new token, ending the session old (if any): a session
// gets a new token whenever it moves a stage on, and when it shows a fresh
// code. A session that carries its creation time keeps it, so a new token
// never stretches the eight hours.
func (g *gate) issue(w http.ResponseWriter, old [32]byte, s session) error {
	return g.issueFrom(w, old, s, false)
}

var errSessionGone = errors.New("the session ended")

// promote moves session old on to s under a new token, but only while old is
// still live: a session that wrong codes or a sign-out ended meanwhile is
// never brought back.
func (g *gate) promote(w http.ResponseWriter, old [32]byte, s session) error {
	return g.issueFrom(w, old, s, true)
}

func (g *gate) issueFrom(w http.ResponseWriter, old [32]byte, s session, mustHaveOld bool) error {
	token, id, err := newToken()
	if err != nil {
		return errors.New("session could not be created")
	}
	now := g.now()
	g.mu.Lock()
	previous, ok := g.sessions[old]
	if mustHaveOld && (!ok || !previous.live(now)) {
		g.mu.Unlock()
		return errSessionGone
	}
	// A signed-in session that moves to a new token keeps its start, so the
	// eight hours never begin again, whatever the caller passed.
	if ok && previous.live(now) && previous.stage == stageReady && s.stage == stageReady && previous.name == s.name &&
		(s.created.IsZero() || previous.created.Before(s.created)) {
		s.created = previous.created
	}
	delete(g.sessions, old)
	for key, value := range g.sessions {
		if !value.live(now) {
			delete(g.sessions, key)
		}
	}
	if len(g.sessions) >= maxSessions {
		// Full: one of the same account's sessions that has shown no more
		// than this one makes room, the one that has shown least first, then
		// the oldest. So sign-ins that got no further than the password never
		// end a signed-in session or a setup, and a setup always finds room:
		// it is the way back when others hold the account. Nobody else's
		// session is ever ended to make room.
		var oldest [32]byte
		found := false
		for key, value := range g.sessions {
			if s.name == "" || value.name != s.name || value.shown() > s.shown() {
				continue
			}
			if least := g.sessions[oldest]; !found || value.shown() < least.shown() ||
				(value.shown() == least.shown() && value.created.Before(least.created)) {
				oldest, found = key, true
			}
		}
		if !found {
			g.mu.Unlock()
			return errTooManySessions
		}
		delete(g.sessions, oldest)
	}
	if s.created.IsZero() {
		s.created = now
	}
	s.seen = now
	g.sessions[id] = &s
	g.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: token, Path: "/", MaxAge: int(s.lifetime() / time.Second),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	return nil
}

// update changes the live session id in place.
func (g *gate) update(id [32]byte, change func(*session)) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	s, ok := g.sessions[id]
	if !ok || !s.live(g.now()) {
		return false
	}
	change(s)
	return true
}

// shown orders what a session has shown: the password alone, then a complete
// sign-in, then a setup code, which only the server gives out.
func (s *session) shown() int {
	switch s.stage {
	case stageCode:
		return 1
	case stageReady:
		return 2
	case stageSetup:
		return 3
	}
	return 0
}

// stillSignedIn is s after a change to how its account signs in: signed in
// at the account's new revision, and still counted from the sign-in.
func stillSignedIn(s session, revision uint64) session {
	return session{stage: stageReady, page: s.page, name: s.name, revision: revision, created: s.created, fresh: s.fresh}
}

// endOthers ends an account's sessions once how it signs in changed, at
// revision: all but keep, the session that changed it, and any that began
// after the change.
//
// A setup under way stays. It rests on its setup code alone, which is checked
// again and spent when it finishes, and it is the way back when someone else
// holds the account: nothing they change there may end it.
func (g *gate) endOthers(name string, revision uint64, keep [32]byte) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for id, s := range g.sessions {
		if s.name == name && id != keep && s.stage != stageSetup && s.revision < revision {
			delete(g.sessions, id)
		}
	}
}

func (g *gate) end(w http.ResponseWriter, id [32]byte) {
	g.mu.Lock()
	delete(g.sessions, id)
	g.mu.Unlock()
	clearCookie(w)
}

func clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
}

// Sign-in limits count failures only, per account name and per source
// address, or per known device; a complete sign-in costs nothing (audit
// RW-07). After the allowed failures each further one doubles the wait, from
// one minute up to fifteen. Each kind is counted in a table of its own.
const (
	nameFailures   = 5
	sourceFailures = 20
	maxWait        = 15 * time.Minute
	forgetFailures = time.Hour
	maxLimitKeys   = 4096
)

type failures struct {
	count int
	last  time.Time
	until time.Time
	// tries numbers the tries counted here, so that one given back knows
	// whether a later one followed it.
	tries uint64
}

// limitKind is the table a key is counted in.
type limitKind uint8

const (
	// bySource is an address. A full table forgets the address whose last
	// failure is oldest among those not waiting, to make room. When every one
	// waits, a further address goes uncounted: whoever filled the table has
	// more addresses than it holds, and the names still count.
	bySource limitKind = iota
	// byName is an account name, whether or not the account exists, so that
	// the limits never tell which names do. A name's count is never forgotten
	// to make room: no flood of other names or addresses can start it again.
	byName
	// byDevice is a device the account knows. Only complete sign-ins make
	// one, so nobody else can fill this table.
	byDevice
	limitKinds
)

type limitTable struct {
	counts map[string]*failures
	// rest counts every name or device a full table has no room for, all of
	// them together: none ever goes uncounted (ADR 0112).
	rest failures
}

type limitKey struct {
	key     string
	allowed int
	kind    limitKind
}

func nameLimit(name string) limitKey {
	return limitKey{key: "name:" + name, allowed: nameFailures, kind: byName}
}

// sourceLimit is the request's address; an IPv6 address counts by its /64,
// the block one host usually holds. Every loopback address counts as one: a
// process on the server can send from any address in 127.0.0.0/8.
func sourceLimit(r *http.Request) limitKey {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return limitKey{key: "source:unknown", allowed: sourceFailures}
	}
	addr = addr.Unmap().WithZone("")
	if addr.IsLoopback() {
		return limitKey{key: "source:loopback", allowed: sourceFailures}
	}
	if addr.Is6() {
		prefix, _ := addr.Prefix(64)
		return limitKey{key: "source:" + prefix.String(), allowed: sourceFailures}
	}
	return limitKey{key: "source:" + addr.String(), allowed: sourceFailures}
}

// attempt is one try that was counted, and where. The zero attempt was
// counted nowhere.
type attempt struct {
	counts []counted
}

type counted struct {
	limitKey
	in *failures
	// try is its number there, and before when the last one before it was.
	try    uint64
	before time.Time
}

// forgotten says whether f's failures no longer count: its last was an hour
// ago, and it is not waiting.
func forgotten(now time.Time, f *failures) bool {
	return now.Sub(f.last) >= forgetFailures && !now.Before(f.until)
}

// waitLocked is how long the longest of keys must still wait; zero lets it
// through. A name or device the table does not hold waits with the rest.
func (g *gate) waitLocked(now time.Time, keys []limitKey) time.Duration {
	var longest time.Duration
	for _, k := range keys {
		t := &g.limits[k.kind]
		f, ok := t.counts[k.key]
		if !ok {
			f = &t.rest
		}
		longest = max(longest, f.until.Sub(now))
	}
	return longest
}

// countLocked counts one failure against each key.
func (g *gate) countLocked(now time.Time, keys []limitKey) attempt {
	var a attempt
	for _, k := range keys {
		t := &g.limits[k.kind]
		f, ok := t.counts[k.key]
		switch {
		case ok:
		case len(t.counts) < maxLimitKeys || t.makeRoom(now, k.kind == bySource):
			f = &failures{}
			if !forgotten(now, &t.rest) {
				// Its own failures may be among the rest's, so it starts from
				// theirs: a count of its own is never lower than what was tried.
				*f = t.rest
			}
			t.counts[k.key] = f
		case k.kind == bySource:
			continue
		default:
			f = &t.rest
		}
		if forgotten(now, f) {
			f.count = 0
		}
		c := counted{limitKey: k, in: f, try: f.tries + 1, before: f.last}
		f.count++
		f.tries++
		f.last = now
		if f.count >= k.allowed {
			f.until = now.Add(min(maxWait, time.Minute<<min(f.count-k.allowed, 4)))
		}
		a.counts = append(a.counts, c)
	}
	return a
}

// try takes one attempt against keys. It refuses while any key waits, and
// otherwise counts the attempt as a failure at once, under the same lock, so
// requests sent together cannot all pass before one is counted. A success
// gives the attempt back with refund.
func (g *gate) try(keys ...limitKey) (attempt, time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	if wait := g.waitLocked(now, keys); wait > 0 {
		return attempt{}, wait
	}
	return g.countLocked(now, keys), 0
}

// tryCode is try for a code in session id. It also refuses a session that
// ended or has had wrongCodesEnd wrong codes, and counts this one among them
// before it is checked. ok is false when the session cannot try.
//
// The password step's attempt, which the session still holds, pays for the
// first code: it goes on without a wait and without counting again.
func (g *gate) tryCode(id [32]byte, keys ...limitKey) (a attempt, wait time.Duration, ok bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	s, live := g.sessions[id]
	if !live || !s.live(now) || s.wrong >= wrongCodesEnd {
		return attempt{}, 0, false
	}
	if len(s.held.counts) > 0 {
		a, s.held = s.held, attempt{}
	} else {
		if wait := g.waitLocked(now, keys); wait > 0 {
			return attempt{}, wait, true
		}
		a = g.countLocked(now, keys)
	}
	s.wrong++
	return a, 0, true
}

// refund gives back a counted attempt, once it succeeded or failed for a
// reason that was not the person's guess. The wait it started ends with it,
// and so does the hour it began; those that a later try started stay while the
// failures left call for them. Of two tries under way at once, the earlier
// given back first, its hour stays: longer than it had to be, never shorter.
func (g *gate) refund(a attempt) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, c := range a.counts {
		// The count may have left its table meanwhile. Then this changes
		// nothing, and whatever counts the key now keeps its own.
		c.in.count = max(0, c.in.count-1)
		last := c.in.tries == c.try
		if c.in.count < c.allowed || last {
			c.in.until = time.Time{}
		}
		if last {
			c.in.tries, c.in.last = c.try-1, c.before
		}
		if t := &g.limits[c.kind]; c.in.count == 0 && t.counts[c.key] == c.in {
			delete(t.counts, c.key)
		}
	}
}

// putBack is refund for tryCode, when the code was not checked: the session
// gets its wrong code back, and keeps the attempt to pay for its next one.
func (g *gate) putBack(id [32]byte, a attempt) {
	g.update(id, func(live *session) {
		live.wrong = max(0, live.wrong-1)
		live.held = a
	})
}

// spent ends session id once it has had wrongCodesEnd wrong codes, and says
// whether it did.
func (g *gate) spent(w http.ResponseWriter, id [32]byte) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	s, ok := g.sessions[id]
	if ok && s.wrong < wrongCodesEnd {
		return false
	}
	delete(g.sessions, id)
	clearCookie(w)
	return true
}

// makeRoom makes room in a full table, under the gate's lock. Counts that are
// forgotten anyway go first. Failing that, and only if evict, the count whose
// last failure is oldest among those not waiting goes.
func (t *limitTable) makeRoom(now time.Time, evict bool) bool {
	before := len(t.counts)
	var oldest string
	for key, f := range t.counts {
		switch {
		case now.Before(f.until):
		case forgotten(now, f):
			delete(t.counts, key)
		case evict && (oldest == "" || f.last.Before(t.counts[oldest].last)):
			oldest = key
		}
	}
	if len(t.counts) < before {
		return true
	}
	if oldest == "" {
		return false
	}
	delete(t.counts, oldest)
	return true
}

// succeed forgets a name's failures once it signs in completely, or shows a
// fresh code.
func (g *gate) succeed(name string) {
	g.mu.Lock()
	delete(g.limits[byName].counts, nameLimit(name).key)
	g.mu.Unlock()
}

// passkeyName is the WebAuthn relying party for the request's host: its DNS
// name. Browsers allow no passkeys on an IP address.
func passkeyName(host string) (string, bool) {
	name, _, err := net.SplitHostPort(host)
	if err != nil || name == "" {
		return "", false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return "", false
	}
	return name, true
}
