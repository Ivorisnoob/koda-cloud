// Package auth authenticates devices to the server (security.md section 8,
// spec/v1/auth.md).
//
// A device asks for a challenge, signs it with its DSK, and receives a session
// token. The server keeps no state for a challenge it hands out: the nonce is
// a ticket MACed with a server secret, so anyone can ask for any device's
// challenge without filling a table or learning whether the device exists.
// A nonce is recorded only when it is spent, in the same transaction that
// creates the session, which makes it single use.
//
// Session tokens are 256-bit random values. The server stores only their
// SHA-256 and compares hashes in constant time.
package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"time"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/sig"
	"github.com/Ivorisnoob/koda-cloud/server/internal/store"
)

const (
	// NonceSize is the size of a challenge nonce.
	NonceSize = 32
	// TokenSize is the size of a session token before encoding.
	TokenSize = 32
	// TokenTextSize is the length of a token in base64url without padding.
	TokenTextSize = 43
	// ChallengeTTL is how long a challenge may be answered.
	ChallengeTTL = 60 * time.Second
	// SessionTTL is how long a session lasts. It does not slide.
	SessionTTL = time.Hour
	// clockSkew tolerates servers sharing a database with clocks slightly
	// apart.
	clockSkew = 5 * time.Second

	serverIDContext = "koda-cloud/v1/server-id"
	ticketContext   = "koda-cloud/v1/challenge-ticket"
	// SecretName names the ticket MAC key in the store.
	SecretName = "challenge-ticket-key"
)

// Purposes a challenge may be issued for. Each is MACed into the ticket and
// has its own signing context, so a signature for one is useless for another.
const (
	PurposeSession byte = 1
	// PurposeRecovery tickets are bound to a recovery public key, not a
	// device (spec/v1/recovery.md).
	PurposeRecovery byte = 2
	// PurposeDelete tickets confirm an account's deletion.
	PurposeDelete byte = 3
)

// ServerID is SHA-256("koda-cloud/v1/server-id" || 0x00 || origin), where
// origin is the canonical origin of the server's public URL
// (config.Origin).
func ServerID(origin string) [32]byte {
	return sha256.Sum256(sig.Message(serverIDContext, []byte(origin)))
}

// SessionMessage is what a device signs to open a session:
// server_id (32) || account_id (16) || device_id (16) || nonce (32).
func SessionMessage(serverID [32]byte, accountID, deviceID ids.ID, nonce []byte) []byte {
	out := make([]byte, 0, 32+16+16+NonceSize)
	out = append(out, serverID[:]...)
	out = append(out, accountID[:]...)
	out = append(out, deviceID[:]...)
	return append(out, nonce...)
}

// RegistrationMessage is what the AIK signs when an account is created:
// server_id (32) || genesis link hash (32) || recovery public key (32) ||
// SHA-256(wrapped recovery bundle) (32).
func RegistrationMessage(serverID [32]byte, genesisHash [32]byte, recoveryPublic, bundle []byte) []byte {
	bh := sha256.Sum256(bundle)
	out := make([]byte, 0, 128)
	out = append(out, serverID[:]...)
	out = append(out, genesisHash[:]...)
	out = append(out, recoveryPublic...)
	return append(out, bh[:]...)
}

// HashToken returns the SHA-256 of a token's raw bytes.
func HashToken(raw []byte) []byte {
	h := sha256.Sum256(raw)
	return h[:]
}

// NewToken returns a fresh token as text and its hash.
func NewToken() (string, []byte) {
	raw := make([]byte, TokenSize)
	rand.Read(raw)
	return base64.RawURLEncoding.EncodeToString(raw), HashToken(raw)
}

// ParseBearer extracts the token hash from an Authorization header value.
func ParseBearer(header string) ([]byte, bool) {
	tok, ok := strings.CutPrefix(header, "Bearer ")
	if !ok {
		return nil, false
	}
	return ParseToken(tok)
}

// ParseToken returns the hash of a token as text, as auth.md issues it.
func ParseToken(tok string) ([]byte, bool) {
	if len(tok) != TokenTextSize {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(tok)
	if err != nil || len(raw) != TokenSize {
		return nil, false
	}
	return HashToken(raw), true
}

// Authenticator issues challenges and sessions.
type Authenticator struct {
	db  *store.DB
	key []byte
	// serverIDs holds the identity of public_url first, then one for
	// each alias; hosts maps an alias's host[:port] to its index.
	serverIDs [][32]byte
	hosts     map[string]int
	now       func() time.Time
	// dummy is verified against when a device is unknown, so an unknown
	// device costs the same as a known one.
	dummy ed25519.PublicKey
}

// New returns an Authenticator. key is the ticket MAC key (store.Secret).
// origin is the canonical origin of public_url; aliases are the canonical
// origins of public_url_aliases, other addresses of this same server that
// devices may have been configured with.
func New(db *store.DB, key []byte, origin string, now func() time.Time, aliases ...string) *Authenticator {
	if now == nil {
		now = time.Now
	}
	seed := sha256.Sum256([]byte("koda-cloud/v1 unknown-device dummy key"))
	dummy := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
	a := &Authenticator{db: db, key: key, serverIDs: [][32]byte{ServerID(origin)}, hosts: map[string]int{}, now: now, dummy: dummy}
	for _, o := range aliases {
		a.hosts[hostOf(o)] = len(a.serverIDs)
		a.serverIDs = append(a.serverIDs, ServerID(o))
	}
	return a
}

// hostOf is the host[:port] of a canonical origin.
func hostOf(origin string) string {
	_, h, _ := strings.Cut(origin, "://")
	return h
}

// ServerID returns the server identity: that of public_url.
func (a *Authenticator) ServerID() [32]byte { return a.serverIDs[0] }

// ServerIDs returns every identity this server accepts signatures for:
// public_url's first, then the aliases'.
func (a *Authenticator) ServerIDs() [][32]byte { return a.serverIDs }

// ServerIDFor returns the identity a challenge carries for a request to
// host (the Host header): an alias's when host is that alias, and
// public_url's otherwise. The header only picks among this server's own
// identities, so a forged one can only make a client refuse the challenge.
func (a *Authenticator) ServerIDFor(host string) [32]byte {
	h := strings.TrimSuffix(strings.ToLower(host), ":443")
	if i, ok := a.hosts[h]; ok {
		return a.serverIDs[i]
	}
	return a.serverIDs[0]
}

// VerifyAny reports whether signature is pub's over msg(id) for any of
// this server's identities. Every identity is tried, so the cost does not
// depend on which one matched.
func (a *Authenticator) VerifyAny(pub []byte, context string, msg func(serverID [32]byte) []byte, signature []byte) bool {
	ok := false
	for _, id := range a.serverIDs {
		if sig.Verify(pub, context, msg(id), signature) {
			ok = true
		}
	}
	return ok
}

func (a *Authenticator) ticketMAC(purpose byte, deviceID ids.ID, head []byte) []byte {
	m := hmac.New(sha256.New, a.key)
	m.Write([]byte(ticketContext))
	m.Write([]byte{0, purpose})
	m.Write(deviceID[:])
	m.Write(head)
	return m.Sum(nil)[:16]
}

// Challenge returns a nonce for deviceID: issued_ms (8, big endian) ||
// random (8) || MAC (16). Well-formed device ids always get one.
func (a *Authenticator) Challenge(purpose byte, deviceID ids.ID) (nonce []byte, expires time.Time) {
	now := a.now()
	nonce = make([]byte, NonceSize)
	binary.BigEndian.PutUint64(nonce[0:8], uint64(now.UnixMilli()))
	rand.Read(nonce[8:16])
	copy(nonce[16:], a.ticketMAC(purpose, deviceID, nonce[:16]))
	return nonce, now.Add(ChallengeTTL)
}

// spentRetention is how long past its acceptance deadline a spent nonce is
// kept. It exceeds the longest any request can run (the handler deadline),
// so cleanup never deletes a spent nonce while a request carrying it could
// still commit.
const spentRetention = 2 * time.Minute

// checkTicket verifies a nonce's MAC and age and returns the last moment it
// may be spent.
func (a *Authenticator) checkTicket(purpose byte, deviceID ids.ID, nonce []byte) (int64, bool) {
	if len(nonce) != NonceSize {
		return 0, false
	}
	if !hmac.Equal(nonce[16:], a.ticketMAC(purpose, deviceID, nonce[:16])) {
		return 0, false
	}
	issued := int64(binary.BigEndian.Uint64(nonce[0:8]))
	now := a.now().UnixMilli()
	if issued > now+clockSkew.Milliseconds() || now >= issued+ChallengeTTL.Milliseconds() {
		return 0, false
	}
	return issued + ChallengeTTL.Milliseconds(), true
}

func badSig(reason string) error { return apierr.New(apierr.BadSignature, reason) }

// CreateSession checks a signed challenge and opens a session. Every failure
// is bad_signature except a valid signature from a removed device, which is
// device_removed: only the key's holder can learn that.
func (a *Authenticator) CreateSession(ctx context.Context, deviceIDBytes, nonce, signature []byte) (string, time.Time, error) {
	deviceID, err := ids.FromBytes(deviceIDBytes)
	if err != nil {
		return "", time.Time{}, apierr.New(apierr.Malformed, "device id")
	}
	if len(nonce) != NonceSize || len(signature) != sig.SignatureSize {
		return "", time.Time{}, apierr.New(apierr.Malformed, "nonce or signature size")
	}
	acceptUntil, ok := a.checkTicket(PurposeSession, deviceID, nonce)
	if !ok {
		return "", time.Time{}, badSig("ticket")
	}
	dev, err := a.db.Device(ctx, deviceID)
	if errors.Is(err, store.ErrNotFound) {
		a.VerifyAny(a.dummy, sig.ContextAuthSession, func(sid [32]byte) []byte { return SessionMessage(sid, ids.ID{}, deviceID, nonce) }, signature)
		return "", time.Time{}, badSig("unknown device")
	}
	if err != nil {
		return "", time.Time{}, err
	}
	msg := func(sid [32]byte) []byte { return SessionMessage(sid, dev.AccountID, deviceID, nonce) }
	if !a.VerifyAny(dev.DSK, sig.ContextAuthSession, msg, signature) {
		return "", time.Time{}, badSig("signature")
	}
	if dev.Removed {
		return "", time.Time{}, apierr.New(apierr.DeviceRemoved, "removed")
	}
	token, hash := NewToken()
	now := a.now()
	expires := now.Add(SessionTTL)
	nonceHash := sha256.Sum256(nonce)
	err = a.db.CreateSession(ctx, store.NewSession{
		TokenHash: hash, NonceHash: nonceHash[:],
		AcceptUntilMs:  acceptUntil,
		NonceExpiresMs: acceptUntil + clockSkew.Milliseconds() + spentRetention.Milliseconds(),
		Now:            func() int64 { return a.now().UnixMilli() },
		AccountID:      dev.AccountID, DeviceID: deviceID,
		CreatedMs: now.UnixMilli(), ExpiresMs: expires.UnixMilli(),
	})
	switch {
	case errors.Is(err, store.ErrReplay), errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrExpired):
		return "", time.Time{}, badSig("replay")
	case errors.Is(err, store.ErrDeviceRemoved):
		return "", time.Time{}, apierr.New(apierr.DeviceRemoved, "removed")
	case err != nil:
		return "", time.Time{}, err
	}
	return token, expires, nil
}

// Session is an authenticated caller.
type Session struct {
	TokenHash []byte
	AccountID ids.ID
	DeviceID  ids.ID
	ExpiresMs int64
}

// Authenticate resolves an Authorization header to a session.
func (a *Authenticator) Authenticate(ctx context.Context, header string) (Session, error) {
	hash, ok := ParseBearer(header)
	if !ok {
		return Session{}, apierr.New(apierr.SessionExpired, "no token")
	}
	return a.authenticate(ctx, hash)
}

// AuthenticateToken resolves a token as text, as a live connection's hello
// carries it, to a session, exactly as Authenticate does a header.
func (a *Authenticator) AuthenticateToken(ctx context.Context, token string) (Session, error) {
	hash, ok := ParseToken(token)
	if !ok {
		return Session{}, apierr.New(apierr.SessionExpired, "no token")
	}
	return a.authenticate(ctx, hash)
}

func (a *Authenticator) authenticate(ctx context.Context, hash []byte) (Session, error) {
	s, err := a.db.Session(ctx, hash)
	if errors.Is(err, store.ErrNotFound) {
		return Session{}, apierr.New(apierr.SessionExpired, "unknown token")
	}
	if err != nil {
		return Session{}, err
	}
	// The row was found by its hash; compare again in constant time so the
	// check never rests on the database's comparison alone.
	if subtle.ConstantTimeCompare(s.TokenHash, hash) != 1 {
		return Session{}, apierr.New(apierr.SessionExpired, "mismatch")
	}
	if a.now().UnixMilli() >= s.ExpiresMs {
		return Session{}, apierr.New(apierr.SessionExpired, "expired")
	}
	if s.DeviceRemoved {
		return Session{}, apierr.New(apierr.DeviceRemoved, "removed")
	}
	return Session{TokenHash: hash, AccountID: s.AccountID, DeviceID: s.DeviceID, ExpiresMs: s.ExpiresMs}, nil
}

// Logout revokes a session.
func (a *Authenticator) Logout(ctx context.Context, s Session) error {
	return a.db.DeleteSession(ctx, s.TokenHash)
}
