package limits

import (
	"fmt"
	"hash/maphash"
	"math"
	"sync"
	"time"
)

// Rule is a token bucket: PerMinute tokens are added each minute, up to
// Burst.
type Rule struct {
	PerMinute float64 `yaml:"per_minute" json:"per_minute"`
	Burst     int     `yaml:"burst" json:"burst"`
}

// Validate checks a rule.
func (r Rule) Validate() error {
	if !(r.PerMinute > 0) || r.PerMinute > 1e9 || math.IsInf(r.PerMinute, 0) {
		return fmt.Errorf("per_minute must be above 0")
	}
	if r.Burst < 1 || r.Burst > 1_000_000 {
		return fmt.Errorf("burst must be between 1 and 1000000")
	}
	return nil
}

// Names of the rate limits. Each is keyed as server.md section 5 says.
const (
	IPAccountCreate   = "ip_account_create"
	IPAuth            = "ip_auth"
	IPStatus          = "ip_status"
	IPPairing         = "ip_pairing"
	IPPairingJoin     = "ip_pairing_join"
	IPInviteLookup    = "ip_invite_lookup"
	IPRequest         = "ip_request"
	Device            = "device"
	LiveFrame         = "live_frame"
	AccountPush       = "account_push"
	AccountBlobUpload = "account_blob_upload"
	AccountInvite     = "account_invite"
	Mailbox           = "mailbox"

	AccountUsernameLookup = "account_username_lookup"
	IPUsernameLookup      = "ip_username_lookup"
	AccountUsernameChange = "account_username_change"
	AccountFriendRequest  = "account_friend_request"
	AccountLetter         = "account_letter"

	ServerAuth        = "server_auth"
	ServerPairingOpen = "server_pairing_open"
)

// DefaultRules are generous for real use and tight for scripts. Each can be
// overridden in configuration under rate_limits.
var DefaultRules = map[string]Rule{
	// A person makes an account once per device family; a few retries.
	IPAccountCreate: {PerMinute: 5.0 / 60, Burst: 5},
	// Challenge plus session is two requests per login; sessions last an
	// hour, so even a household behind one address logs in rarely.
	IPAuth: {PerMinute: 30, Burst: 30},
	// A status page polls about once a minute; leave room for a few.
	IPStatus: {PerMinute: 30, Burst: 20},
	// Every pairing request. One pairing is two devices, often behind one
	// address, each posting a few messages and reading in long polls of up
	// to 20 s: a few dozen requests over a few minutes.
	IPPairing: {PerMinute: 60, Burst: 40},
	// Joining a mailbox, on top of ip_pairing. A person joins once per
	// pairing; this is what makes guessing 40-bit mailbox codes hopeless.
	IPPairingJoin: {PerMinute: 5, Burst: 5},
	// Opening an invite link is one lookup.
	IPInviteLookup: {PerMinute: 10, Burst: 10},
	// Every request that presents a session token, counted per address
	// before the token is looked up, so random tokens cannot become
	// unbounded database lookups. Generous: a household of devices behind
	// one address stays far below it.
	IPRequest: {PerMinute: 1200, Burst: 300},
	// Every authenticated request of one device: sync, chain, keys.
	Device: {PerMinute: 600, Burst: 120},
	// Clock, self and mls frames on one device's live connection. Presence
	// is every 30 s while playing and on each change, to its own devices and
	// to friends, and a room's state every 10 s; a held seek button or a
	// volume slider is throttled by the app.
	LiveFrame: {PerMinute: 120, Burst: 60},
	// Pushes are batched up to 500 ops; a busy library still pushes rarely.
	AccountPush: {PerMinute: 120, Burst: 60},
	// Covers and pictures change rarely.
	AccountBlobUpload: {PerMinute: 20, Burst: 20},
	// Friends are added one by one.
	AccountInvite: {PerMinute: 5, Burst: 10},
	// A person types a name and maybe corrects it a few times. Names are
	// matched exactly, so a script guessing them gets nowhere at this rate.
	AccountUsernameLookup: {PerMinute: 10, Burst: 20},
	// The same for one address with many accounts, with room for a
	// household.
	IPUsernameLookup: {PerMinute: 20, Burst: 30},
	// Ten tries at a free name, then ten a day. Each change holds the old
	// name for 30 days, so this is also what keeps one account from sitting
	// on many names.
	AccountUsernameChange: {PerMinute: 10.0 / (24 * 60), Burst: 10},
	// Asking a few people in a row, by name or invite. Each request is put
	// before someone else, so no more than that.
	AccountFriendRequest: {PerMinute: 2, Burst: 20},
	// A changed profile goes to every friend at once, one letter each, and
	// a plan allows 200 friends by default. Apart from that people send a
	// song now and then.
	AccountLetter: {PerMinute: 60, Burst: 250},
	// Posts to one mailbox. A pairing exchange is under ten messages, and
	// a mailbox takes 16 at most.
	Mailbox: {PerMinute: 30, Burst: 20},
	// Service-wide ceiling on signature checks for logins, so a flood from
	// many addresses cannot turn into unbounded verification work.
	ServerAuth: {PerMinute: 6000, Burst: 1000},
	// Service-wide ceiling on new mailboxes, so a flood from many
	// addresses cannot fill the database with them. Each lives 10 minutes.
	ServerPairingOpen: {PerMinute: 600, Burst: 200},
}

// maxKeys bounds the memory of one limiter. A full limiter first drops
// buckets that have refilled (they are the same as absent ones); if every
// bucket is still in use it refuses new keys, failing closed.
const maxKeys = 200_000

type bucket struct {
	tokens float64
	last   time.Time
}

const shards = 32

type shard struct {
	mu        sync.Mutex
	buckets   map[string]*bucket
	lastSweep time.Time
}

// Limiter is a set of token buckets under one rule.
type Limiter struct {
	rule   Rule
	seed   maphash.Seed
	shards [shards]shard
}

// NewLimiter returns a limiter for rule.
func NewLimiter(rule Rule) *Limiter {
	l := &Limiter{rule: rule, seed: maphash.MakeSeed()}
	for i := range l.shards {
		l.shards[i].buckets = make(map[string]*bucket)
	}
	return l
}

func (l *Limiter) refill(b *bucket, now time.Time) {
	elapsed := now.Sub(b.last)
	if elapsed > 0 {
		b.tokens = math.Min(float64(l.rule.Burst), b.tokens+elapsed.Minutes()*l.rule.PerMinute)
		b.last = now
	}
}

// Allow takes one token for key. When none is left it reports how long until
// one is.
func (l *Limiter) Allow(key string, now time.Time) (bool, time.Duration) {
	s := &l.shards[maphash.String(l.seed, key)%shards]
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.buckets[key]
	if !ok {
		if len(s.buckets) >= maxKeys/shards {
			// Sweeping a full shard is linear; doing it at most once a
			// second keeps a flood of new keys from turning into CPU work.
			if now.Sub(s.lastSweep) >= time.Second {
				s.lastSweep = now
				l.sweep(s, now)
			}
			if len(s.buckets) >= maxKeys/shards {
				return false, time.Minute
			}
		}
		b = &bucket{tokens: float64(l.rule.Burst), last: now}
		s.buckets[key] = b
	}
	l.refill(b, now)
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	wait := time.Duration((1 - b.tokens) / l.rule.PerMinute * float64(time.Minute))
	if wait < time.Millisecond {
		wait = time.Millisecond
	}
	return false, wait
}

// sweep drops full buckets from a locked shard.
func (l *Limiter) sweep(s *shard, now time.Time) {
	for k, b := range s.buckets {
		l.refill(b, now)
		if b.tokens >= float64(l.rule.Burst) {
			delete(s.buckets, k)
		}
	}
}

// Sweep drops full buckets everywhere. Called periodically.
func (l *Limiter) Sweep(now time.Time) {
	for i := range l.shards {
		s := &l.shards[i]
		s.mu.Lock()
		l.sweep(s, now)
		s.mu.Unlock()
	}
}

// Len returns the number of buckets held, for tests.
func (l *Limiter) Len() int {
	n := 0
	for i := range l.shards {
		s := &l.shards[i]
		s.mu.Lock()
		n += len(s.buckets)
		s.mu.Unlock()
	}
	return n
}

// Set is the server's named limiters.
type Set struct {
	limiters map[string]*Limiter
}

// NewSet builds every named limiter, applying overrides on top of the
// defaults. Unknown names are an error.
func NewSet(overrides map[string]Rule) (*Set, error) {
	s := &Set{limiters: make(map[string]*Limiter, len(DefaultRules))}
	for name := range overrides {
		if _, ok := DefaultRules[name]; !ok {
			return nil, fmt.Errorf("rate_limits: unknown limit %q", name)
		}
	}
	for name, rule := range DefaultRules {
		if o, ok := overrides[name]; ok {
			rule = o
		}
		if err := rule.Validate(); err != nil {
			return nil, fmt.Errorf("rate_limits.%s: %w", name, err)
		}
		s.limiters[name] = NewLimiter(rule)
	}
	return s, nil
}

// Allow takes a token from the named limiter. An unknown name panics: it is
// a programming error, caught by tests.
func (s *Set) Allow(name, key string, now time.Time) (bool, time.Duration) {
	l, ok := s.limiters[name]
	if !ok {
		panic("limits: unknown limiter " + name)
	}
	return l.Allow(key, now)
}

// Sweep sweeps every limiter.
func (s *Set) Sweep(now time.Time) {
	for _, l := range s.limiters {
		l.Sweep(now)
	}
}
