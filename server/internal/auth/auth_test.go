package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/chain"
	"github.com/Ivorisnoob/koda-cloud/server/internal/chain/chaintest"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/sig"
	"github.com/Ivorisnoob/koda-cloud/server/internal/store"
)

var update = flag.Bool("update", false, "rewrite spec/vectors/v1/auth_session.json")

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

type fixture struct {
	db    *store.DB
	a     *Authenticator
	clk   *clock
	acct  *chaintest.Account
	first *chaintest.Device
}

func setup(t *testing.T) *fixture {
	t.Helper()
	db, err := store.OpenSQLite(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	clk := &clock{t: time.UnixMilli(chaintest.BaseTimeMs)}
	key, err := db.Secret(context.Background(), SecretName)
	if err != nil {
		t.Fatal(err)
	}
	first := chaintest.NewDevice("auth/first")
	acct, g := chaintest.NewAccount("auth", first)
	gl, err := chain.VerifyGenesis(acct.ID, g)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateAccount(context.Background(), store.NewAccount{Genesis: gl, RecoveryPublic: append(ids.New().Bytes(), ids.New().Bytes()...), RecoveryBundle: []byte("b"), NowMs: 1}); err != nil {
		t.Fatal(err)
	}
	return &fixture{db: db, a: New(db, key, "https://cloud.example.org", clk.now), clk: clk, acct: acct, first: first}
}

func (f *fixture) sign(d *chaintest.Device, nonce []byte) []byte {
	return sig.Sign(d.DSK, sig.ContextAuthSession, SessionMessage(f.a.ServerID(), f.acct.ID, d.ID, nonce))
}

func (f *fixture) login(t *testing.T, d *chaintest.Device) (string, error) {
	t.Helper()
	nonce, _ := f.a.Challenge(PurposeSession, d.ID)
	tok, _, err := f.a.CreateSession(context.Background(), d.ID.Bytes(), nonce, f.sign(d, nonce))
	return tok, err
}

func wantCode(t *testing.T, err error, code apierr.Code) {
	t.Helper()
	if got := apierr.CodeOf(err); err == nil || got != code {
		t.Fatalf("got %v, want %s", err, code)
	}
}

func TestLoginAndAuthenticate(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	tok, err := f.login(t, f.first)
	if err != nil {
		t.Fatal(err)
	}
	s, err := f.a.Authenticate(ctx, "Bearer "+tok)
	if err != nil || s.DeviceID != f.first.ID || s.AccountID != f.acct.ID {
		t.Fatalf("%+v %v", s, err)
	}
	for _, h := range []string{"", tok, "bearer " + tok, "Bearer " + tok + "=", "Bearer " + strings.ToUpper(tok[:1]) + tok[1:], "Bearer  " + tok} {
		if h == "Bearer "+tok {
			continue
		}
		if _, err := f.a.Authenticate(ctx, h); apierr.CodeOf(err) != apierr.SessionExpired {
			t.Errorf("header %q: %v", h, err)
		}
	}
	// Expiry does not slide.
	f.clk.t = f.clk.t.Add(SessionTTL)
	_, err = f.a.Authenticate(ctx, "Bearer "+tok)
	wantCode(t, err, apierr.SessionExpired)

	// Logout revokes.
	f.clk.t = f.clk.t.Add(time.Minute)
	tok, err = f.login(t, f.first)
	if err != nil {
		t.Fatal(err)
	}
	s, _ = f.a.Authenticate(ctx, "Bearer "+tok)
	if err := f.a.Logout(ctx, s); err != nil {
		t.Fatal(err)
	}
	_, err = f.a.Authenticate(ctx, "Bearer "+tok)
	wantCode(t, err, apierr.SessionExpired)
}

func TestReplayedChallenge(t *testing.T) {
	f := setup(t)
	nonce, _ := f.a.Challenge(PurposeSession, f.first.ID)
	s := f.sign(f.first, nonce)
	if _, _, err := f.a.CreateSession(context.Background(), f.first.ID.Bytes(), nonce, s); err != nil {
		t.Fatal(err)
	}
	_, _, err := f.a.CreateSession(context.Background(), f.first.ID.Bytes(), nonce, s)
	wantCode(t, err, apierr.BadSignature)
}

func TestExpiredAndFutureChallenge(t *testing.T) {
	f := setup(t)
	nonce, _ := f.a.Challenge(PurposeSession, f.first.ID)
	s := f.sign(f.first, nonce)
	f.clk.t = f.clk.t.Add(ChallengeTTL)
	_, _, err := f.a.CreateSession(context.Background(), f.first.ID.Bytes(), nonce, s)
	wantCode(t, err, apierr.BadSignature)

	f.clk.t = f.clk.t.Add(-ChallengeTTL - time.Minute)
	_, _, err = f.a.CreateSession(context.Background(), f.first.ID.Bytes(), nonce, s)
	wantCode(t, err, apierr.BadSignature)
}

func TestTicketBoundToDeviceAndServer(t *testing.T) {
	f := setup(t)
	second := chaintest.NewDevice("auth/second")
	// A ticket issued for another device id.
	nonce, _ := f.a.Challenge(PurposeSession, second.ID)
	_, _, err := f.a.CreateSession(context.Background(), f.first.ID.Bytes(), nonce, f.sign(f.first, nonce))
	wantCode(t, err, apierr.BadSignature)

	// A forged ticket.
	nonce, _ = f.a.Challenge(PurposeSession, f.first.ID)
	nonce[20] ^= 1
	_, _, err = f.a.CreateSession(context.Background(), f.first.ID.Bytes(), nonce, f.sign(f.first, nonce))
	wantCode(t, err, apierr.BadSignature)

	// A signature for another server.
	nonce, _ = f.a.Challenge(PurposeSession, f.first.ID)
	other := ServerID("https://other.example.org")
	s := sig.Sign(f.first.DSK, sig.ContextAuthSession, SessionMessage(other, f.acct.ID, f.first.ID, nonce))
	_, _, err = f.a.CreateSession(context.Background(), f.first.ID.Bytes(), nonce, s)
	wantCode(t, err, apierr.BadSignature)

	// A signature under another context.
	nonce, _ = f.a.Challenge(PurposeSession, f.first.ID)
	s = sig.Sign(f.first.DSK, sig.ContextChainLink, SessionMessage(f.a.ServerID(), f.acct.ID, f.first.ID, nonce))
	_, _, err = f.a.CreateSession(context.Background(), f.first.ID.Bytes(), nonce, s)
	wantCode(t, err, apierr.BadSignature)
}

func TestUnknownAndRemovedDevice(t *testing.T) {
	f := setup(t)
	stranger := chaintest.NewDevice("auth/stranger")
	_, err := f.login(t, stranger)
	wantCode(t, err, apierr.BadSignature)

	second := chaintest.NewDevice("auth/second")
	add := f.acct.Add(second)
	ctx := context.Background()
	firstTok, err := f.login(t, f.first)
	if err != nil {
		t.Fatal(err)
	}
	firstHash, _ := ParseBearer("Bearer " + firstTok)
	now := f.clk.t.UnixMilli()
	if _, err := f.db.AppendLink(ctx, f.acct.ID, f.first.ID, firstHash, now, nil, nil, func(ctx context.Context, h chain.Head, _ string, led chain.Ledger) (*chain.Result, error) {
		return chain.VerifyAppend(ctx, h, add, 10, led)
	}); err != nil {
		t.Fatal(err)
	}
	tok, err := f.login(t, second)
	if err != nil {
		t.Fatal(err)
	}
	rm := f.acct.Remove(second)
	if _, err := f.db.AppendLink(ctx, f.acct.ID, f.first.ID, firstHash, now, chaintest.Bundle(rm), []store.KeyUpdate{{DeviceID: f.first.ID, Sealed: []byte("key update")}}, func(ctx context.Context, h chain.Head, _ string, led chain.Ledger) (*chain.Result, error) {
		return chain.VerifyAppend(ctx, h, rm, 10, led)
	}); err != nil {
		t.Fatal(err)
	}
	// Its session is gone and it cannot log in again; it learns why only
	// because it proved it holds the key.
	_, err = f.a.Authenticate(ctx, "Bearer "+tok)
	wantCode(t, err, apierr.SessionExpired)
	_, err = f.login(t, second)
	wantCode(t, err, apierr.DeviceRemoved)
	nonce, _ := f.a.Challenge(PurposeSession, second.ID)
	_, _, err = f.a.CreateSession(ctx, second.ID.Bytes(), nonce, make([]byte, 64))
	wantCode(t, err, apierr.BadSignature)
}

func TestMalformed(t *testing.T) {
	f := setup(t)
	_, _, err := f.a.CreateSession(context.Background(), []byte{1}, make([]byte, 32), make([]byte, 64))
	wantCode(t, err, apierr.Malformed)
	_, _, err = f.a.CreateSession(context.Background(), f.first.ID.Bytes(), make([]byte, 31), make([]byte, 64))
	wantCode(t, err, apierr.Malformed)
}

func FuzzParseBearer(f *testing.F) {
	tok, _ := NewToken()
	f.Add("Bearer " + tok)
	f.Add("Bearer ")
	f.Fuzz(func(t *testing.T, h string) {
		hash, ok := ParseBearer(h)
		if ok && len(hash) != 32 {
			t.Fatal("bad hash size")
		}
	})
}

// Vectors: the byte layout clients must produce for a session signature.

type authVector struct {
	Comment       string `json:"comment"`
	Context       string `json:"context"`
	Origin        string `json:"origin"`
	ServerID      string `json:"server_id"`
	AccountID     string `json:"account_id"`
	DeviceID      string `json:"device_id"`
	DSKSeed       string `json:"dsk_seed"`
	DSKPublic     string `json:"dsk_public"`
	Nonce         string `json:"nonce"`
	SignedMessage string `json:"signed_message"`
	Signature     string `json:"signature"`
	TokenText     string `json:"token_text"`
	TokenSHA256   string `json:"token_sha256"`

	Registration registrationVector `json:"registration"`
	// spec/v1/recovery.md
	Recovery      signedVector `json:"recovery"`
	ReplaceKey    signedVector `json:"replace_recovery_key"`
	DeleteAccount signedVector `json:"delete_account"`
}

// signedVector is one signature: its context, the signing key, the message
// fields named in spec/v1/recovery.md, the exact bytes signed and the result.
type signedVector struct {
	Context       string            `json:"context"`
	SignerSeed    string            `json:"signer_seed"`
	SignerPublic  string            `json:"signer_public"`
	Fields        map[string]string `json:"fields"`
	SignedMessage string            `json:"signed_message"`
	Signature     string            `json:"signature"`
}

func newSigned(context string, key ed25519.PrivateKey, fields map[string]string, msg []byte) signedVector {
	return signedVector{
		Context: context, SignerSeed: hex.EncodeToString(key.Seed()),
		SignerPublic:  hex.EncodeToString(key.Public().(ed25519.PublicKey)),
		Fields:        fields,
		SignedMessage: hex.EncodeToString(sig.Message(context, msg)),
		Signature:     hex.EncodeToString(sig.Sign(key, context, msg)),
	}
}

type registrationVector struct {
	Context         string `json:"context"`
	AIKSeed         string `json:"aik_seed"`
	AIKPublic       string `json:"aik_public"`
	GenesisLinkHash string `json:"genesis_link_hash"`
	RecoveryPublic  string `json:"recovery_public_key"`
	WrappedBundle   string `json:"wrapped_recovery_bundle"`
	SignedMessage   string `json:"signed_message"`
	Signature       string `json:"signature"`
}

func TestVectors(t *testing.T) {
	d := chaintest.NewDevice("vectors-auth")
	acctID := chaintest.ID("account/vectors-auth")
	origin := "https://cloud.example.org"
	sid := ServerID(origin)
	nonce, _ := hex.DecodeString("0000019ab2c8f00011223344556677880123456789abcdef0123456789abcdef")
	msg := SessionMessage(sid, acctID, d.ID, nonce)
	tokRaw := make([]byte, 32)
	for i := range tokRaw {
		tokRaw[i] = byte(i)
	}
	regAcct, genesis := chaintest.NewAccount("vectors-auth", d)
	genesisHash := chain.LinkHash(genesis.SignedPayload)
	recovery := chaintest.Ed25519Key("recovery/vectors-auth").Public().(ed25519.PublicKey)
	bundle := []byte("wrapped recovery bundle (opaque to the server)")
	regMsg := RegistrationMessage(sid, genesisHash, recovery, bundle)
	rsk := chaintest.Ed25519Key("recovery/vectors-auth")
	newRSK := chaintest.Ed25519Key("recovery/vectors-auth/replaced")
	newRecovery := newRSK.Public().(ed25519.PublicKey)
	newBundle := []byte("bundle sealed to the new recovery key")
	newBundleHash := sha256.Sum256(newBundle)
	h := hex.EncodeToString
	want := authVector{
		Comment:       "Session signature for protocol v1. See spec/v1/auth.md. The nonce is opaque to clients; this one is fixed for the vector.",
		Context:       sig.ContextAuthSession,
		Origin:        origin,
		ServerID:      hex.EncodeToString(sid[:]),
		AccountID:     hex.EncodeToString(acctID[:]),
		DeviceID:      hex.EncodeToString(d.ID[:]),
		DSKSeed:       hex.EncodeToString(d.DSK.Seed()),
		DSKPublic:     hex.EncodeToString(d.DSKPublic()),
		Nonce:         hex.EncodeToString(nonce),
		SignedMessage: hex.EncodeToString(sig.Message(sig.ContextAuthSession, msg)),
		Signature:     hex.EncodeToString(sig.Sign(d.DSK, sig.ContextAuthSession, msg)),
		TokenText:     "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
		TokenSHA256:   hex.EncodeToString(HashToken(tokRaw)),
		Registration: registrationVector{
			Context:         sig.ContextRegistration,
			AIKSeed:         hex.EncodeToString(regAcct.AIK.Seed()),
			AIKPublic:       hex.EncodeToString(regAcct.AIKPublic()),
			GenesisLinkHash: hex.EncodeToString(genesisHash[:]),
			RecoveryPublic:  hex.EncodeToString(recovery),
			WrappedBundle:   hex.EncodeToString(bundle),
			SignedMessage:   hex.EncodeToString(sig.Message(sig.ContextRegistration, regMsg)),
			Signature:       hex.EncodeToString(sig.Sign(regAcct.AIK, sig.ContextRegistration, regMsg)),
		},
		Recovery: newSigned(sig.ContextRecoverySession, rsk,
			map[string]string{"server_id": h(sid[:]), "recovery_public_key": h(recovery), "nonce": h(nonce)},
			RecoveryMessage(sid, recovery, nonce)),
		ReplaceKey: newSigned(sig.ContextRecoveryReplace, regAcct.AIK,
			map[string]string{"server_id": h(sid[:]), "account_id": h(regAcct.ID[:]), "current_recovery_public_key": h(recovery),
				"recovery_public_key": h(newRecovery), "wrapped_recovery_bundle": h(newBundle), "wrapped_recovery_bundle_sha256": h(newBundleHash[:])},
			ReplaceMessage(sid, regAcct.ID, recovery, newRecovery, newBundle)),
		DeleteAccount: newSigned(sig.ContextAccountDelete, d.DSK,
			map[string]string{"server_id": h(sid[:]), "account_id": h(acctID[:]), "device_id": h(d.ID[:]), "nonce": h(nonce)},
			DeleteMessage(sid, acctID, d.ID, nonce)),
	}
	path := filepath.Join("..", "..", "..", "spec", "vectors", "v1", "auth_session.json")
	b, _ := json.MarshalIndent(want, "", "  ")
	b = append(b, '\n')
	if *update {
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read vectors (run with -update): %v", err)
	}
	if string(got) != string(b) {
		t.Fatal("spec/vectors/v1/auth_session.json is out of date; run with -update")
	}
	// The token text decodes to the raw bytes.
	if h, ok := ParseBearer("Bearer " + want.TokenText); !ok || hex.EncodeToString(h) != want.TokenSHA256 {
		t.Fatal("token vector inconsistent")
	}
	if !sig.Verify(d.DSKPublic(), sig.ContextAuthSession, msg, mustHex(t, want.Signature)) {
		t.Fatal("signature vector does not verify")
	}
}

func mustHex(t *testing.T, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
