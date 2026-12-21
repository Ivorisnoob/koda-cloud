package httpapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/auth"
	"github.com/Ivorisnoob/koda-cloud/server/internal/chain"
	"github.com/Ivorisnoob/koda-cloud/server/internal/chain/chaintest"
	"github.com/Ivorisnoob/koda-cloud/server/internal/sig"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

const aliasOrigin = "https://alias.example.net"

// newAliasEnv is newEnv with aliasOrigin as a public_url alias.
func newAliasEnv(t *testing.T) *env {
	e := newEnv(t)
	key, err := e.db.Secret(context.Background(), auth.SecretName)
	if err != nil {
		t.Fatal(err)
	}
	e.authn = auth.New(e.db, key, origin, nil, aliasOrigin)
	e.deps.Auth = e.authn
	e.h = New(e.deps)
	return e
}

// callHost is env.call to the given Host.
func (e *env) callHost(host, path string, in, out proto.Message) resp {
	e.t.Helper()
	body, err := proto.Marshal(in)
	if err != nil {
		e.t.Fatal(err)
	}
	req := httptest.NewRequest("POST", path, bytes.NewReader(body))
	req.Host = host
	req.RemoteAddr = "192.0.2.10:5555"
	req.Header.Set("Content-Type", ProtobufType)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	b, _ := io.ReadAll(rec.Body)
	r := resp{code: rec.Code, hdr: rec.Header(), body: b}
	if r.code == 200 && out != nil {
		if err := proto.Unmarshal(b, out); err != nil {
			e.t.Fatal(err)
		}
	}
	return r
}

func createReqFor(o string, acct *chaintest.Account, g *cloudv1.ChainLink) *cloudv1.CreateAccountRequest {
	req := &cloudv1.CreateAccountRequest{
		AccountId:             acct.ID.Bytes(),
		Genesis:               g,
		RecoveryPublicKey:     recoveryKeyFor(acct).Public().(ed25519.PublicKey),
		WrappedRecoveryBundle: []byte("wrapped bundle"),
	}
	msg := auth.RegistrationMessage(auth.ServerID(o), chain.LinkHash(g.SignedPayload), req.RecoveryPublicKey, req.WrappedRecoveryBundle)
	req.RegistrationSignature = sig.Sign(acct.AIK, sig.ContextRegistration, msg)
	return req
}

// An account made by a device configured with an alias registers, gets
// challenges carrying the alias's identity at the alias's host, and signs
// in with it; an origin that is neither is still refused.
func TestPublicURLAlias(t *testing.T) {
	e := newAliasEnv(t)

	first := chaintest.NewDevice("alias/first")
	acct, g := chaintest.NewAccount("alias", first)
	want(t, e.call("POST", "/v1/accounts", "", createReqFor(aliasOrigin, acct, g), nil), http.StatusCreated, "")

	other := chaintest.NewDevice("other/first")
	oacct, og := chaintest.NewAccount("other", other)
	want(t, e.call("POST", "/v1/accounts", "", createReqFor("https://elsewhere.example", oacct, og), nil), 400, apierr.BadSignature)

	for _, c := range []struct {
		host string
		o    string
	}{
		{"alias.example.net", aliasOrigin},
		{"ALIAS.example.net:443", aliasOrigin},
		{"cloud.example.org", origin},
		{"unknown.example", origin},
	} {
		var ch cloudv1.ChallengeResponse
		want(t, e.callHost(c.host, "/v1/auth/challenge", &cloudv1.ChallengeRequest{DeviceId: first.ID.Bytes()}, &ch), 200, "")
		if want := auth.ServerID(c.o); !bytes.Equal(ch.ServerId, want[:]) {
			t.Fatalf("host %s: server id is not %s's", c.host, c.o)
		}
		s := sig.Sign(first.DSK, sig.ContextAuthSession, auth.SessionMessage(auth.ServerID(c.o), acct.ID, first.ID, ch.Nonce))
		var out cloudv1.SessionResponse
		want(t, e.callHost(c.host, "/v1/auth/session", &cloudv1.SessionRequest{DeviceId: first.ID.Bytes(), Nonce: ch.Nonce, Signature: s}, &out), 200, "")
	}

	var ch cloudv1.ChallengeResponse
	want(t, e.callHost("alias.example.net", "/v1/auth/challenge", &cloudv1.ChallengeRequest{DeviceId: first.ID.Bytes()}, &ch), 200, "")
	s := sig.Sign(first.DSK, sig.ContextAuthSession, auth.SessionMessage(auth.ServerID("https://elsewhere.example"), acct.ID, first.ID, ch.Nonce))
	want(t, e.callHost("alias.example.net", "/v1/auth/session", &cloudv1.SessionRequest{DeviceId: first.ID.Bytes(), Nonce: ch.Nonce, Signature: s}, nil), 400, apierr.BadSignature)
}

// Without aliases, the Host header changes nothing.
func TestNoAliasIgnoresHost(t *testing.T) {
	e := newEnv(t)
	first := chaintest.NewDevice("noalias/first")
	var ch cloudv1.ChallengeResponse
	want(t, e.callHost("alias.example.net", "/v1/auth/challenge", &cloudv1.ChallengeRequest{DeviceId: first.ID.Bytes()}, &ch), 200, "")
	if want := auth.ServerID(origin); !bytes.Equal(ch.ServerId, want[:]) {
		t.Fatal("server id is not public_url's")
	}
	acct, g := chaintest.NewAccount("noalias", first)
	want(t, e.call("POST", "/v1/accounts", "", createReqFor(aliasOrigin, acct, g), nil), 400, apierr.BadSignature)
}
