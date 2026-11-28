package httpapi

import (
	"strings"
	"testing"
	"time"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/auth"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/limits"
	"github.com/Ivorisnoob/koda-cloud/server/internal/pairing"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

func withPairing(wait time.Duration) option {
	return func(d *Deps) {
		d.Pairing = pairing.New(d.DB, d.Now)
		d.Pairing.SetMaxWait(wait)
	}
}

func mailboxPath(id []byte, suffix string) string {
	mid, _ := ids.FromBytes(id)
	return "/v1/pairing/" + mid.String() + suffix
}

func TestPairingFlow(t *testing.T) {
	e := newEnv(t, withPairing(100*time.Millisecond))
	var o cloudv1.OpenPairingResponse
	want(t, e.call("POST", "/v1/pairing", "", nil, &o), 201, "")
	if len(o.MailboxId) != 16 || len(o.Code) != 8 || o.Token == "" {
		t.Fatalf("open: %v", &o)
	}
	msgs := mailboxPath(o.MailboxId, "/messages")

	var p cloudv1.PostPairingMessageResponse
	want(t, e.call("PUT", msgs, o.Token, &cloudv1.PostPairingMessageRequest{Seq: 1, Body: []byte("m_n")}, &p), 200, "")
	if p.N != 1 {
		t.Fatalf("n %d", p.N)
	}
	// A retry is accepted and changes nothing.
	want(t, e.call("PUT", msgs, o.Token, &cloudv1.PostPairingMessageRequest{Seq: 1, Body: []byte("m_n")}, &p), 200, "")
	want(t, e.call("PUT", msgs, o.Token, &cloudv1.PostPairingMessageRequest{Seq: 1, Body: []byte("other")}, nil), 409, apierr.SequenceConflict)

	joinToken, _ := auth.NewToken()
	var j cloudv1.JoinPairingResponse
	want(t, e.call("POST", "/v1/pairing/join", "", &cloudv1.JoinPairingRequest{MailboxId: o.MailboxId, Token: joinToken}, &j), 200, "")
	if string(j.MailboxId) != string(o.MailboxId) || j.Token != joinToken || j.ExpiresMs != o.ExpiresMs {
		t.Fatalf("join: %v", &j)
	}

	var g cloudv1.GetPairingMessagesResponse
	want(t, e.call("GET", msgs, j.Token, nil, &g), 200, "")
	if len(g.Messages) != 1 || string(g.Messages[0].Body) != "m_n" || !g.PeerJoined {
		t.Fatalf("joiner reads: %v", &g)
	}
	want(t, e.call("PUT", msgs, j.Token, &cloudv1.PostPairingMessageRequest{Seq: 1, Body: []byte("bundle")}, &p), 200, "")
	g.Reset()
	want(t, e.call("GET", msgs+"?after=1", o.Token, nil, &g), 200, "")
	if len(g.Messages) != 1 || g.Messages[0].N != 2 || string(g.Messages[0].Body) != "bundle" {
		t.Fatalf("opener reads: %v", &g)
	}
	// Nothing after 2: an empty answer once the wait ends.
	g.Reset()
	want(t, e.call("GET", msgs+"?after=2", o.Token, nil, &g), 200, "")
	if len(g.Messages) != 0 {
		t.Fatalf("expected none: %v", &g)
	}

	// A retried join with the same token is answered again; a third
	// device cannot join, and the pairing carries on.
	want(t, e.call("POST", "/v1/pairing/join", "", &cloudv1.JoinPairingRequest{Code: o.Code, Token: joinToken}, nil), 200, "")
	other, _ := auth.NewToken()
	want(t, e.call("POST", "/v1/pairing/join", "", &cloudv1.JoinPairingRequest{Code: o.Code, Token: other}, nil), 404, apierr.NotFound)
	want(t, e.call("GET", msgs+"?after=2", o.Token, nil, nil), 200, "")
	want(t, e.call("DELETE", mailboxPath(o.MailboxId, ""), j.Token, nil, nil), 204, "")
	want(t, e.call("GET", msgs, o.Token, nil, nil), 404, apierr.NotFound)
}

// noLimits lifts every rate limit, for tests that send many requests.
func noLimits(d *Deps) {
	rules := map[string]limits.Rule{}
	for name := range limits.DefaultRules {
		rules[name] = limits.Rule{PerMinute: 1e9, Burst: 1_000_000}
	}
	d.Limits, _ = limits.NewSet(rules)
}

func TestPairingRefusals(t *testing.T) {
	e := newEnv(t, withPairing(50*time.Millisecond), noLimits)
	var o cloudv1.OpenPairingResponse
	want(t, e.call("POST", "/v1/pairing", "", &cloudv1.OpenPairingRequest{}, &o), 201, "")
	msgs := mailboxPath(o.MailboxId, "/messages")
	body := &cloudv1.PostPairingMessageRequest{Seq: 1, Body: []byte("x")}

	// Not being a participant, in every form, is not_found.
	want(t, e.call("GET", msgs, "", nil, nil), 404, apierr.NotFound)
	want(t, e.call("GET", msgs, "not-a-token", nil, nil), 404, apierr.NotFound)
	want(t, e.call("GET", msgs, strings.Repeat("A", 43), nil, nil), 404, apierr.NotFound)
	want(t, e.call("PUT", msgs, strings.Repeat("A", 43), body, nil), 404, apierr.NotFound)
	want(t, e.call("GET", "/v1/pairing/NOT-AN-ID/messages", o.Token, nil, nil), 404, apierr.NotFound)
	want(t, e.call("GET", mailboxPath(ids.New().Bytes(), "/messages"), o.Token, nil, nil), 404, apierr.NotFound)
	want(t, e.call("DELETE", mailboxPath(o.MailboxId, ""), strings.Repeat("A", 43), nil, nil), 404, apierr.NotFound)

	// Queries and join requests are parsed strictly.
	for _, q := range []string{"?after=-1", "?after=01", "?after=4294967296", "?after=1&after=2", "?x=1", "?after=%zz"} {
		want(t, e.call("GET", msgs+q, o.Token, nil, nil), 400, apierr.Malformed)
	}
	for _, req := range []*cloudv1.JoinPairingRequest{
		{},
		{Code: o.Code, MailboxId: o.MailboxId},
		{Code: strings.ToUpper(o.Code)},
		{Code: "abc"},
		{MailboxId: []byte{1, 2, 3}},
		{MailboxId: make([]byte, 16)},
	} {
		want(t, e.call("POST", "/v1/pairing/join", "", req, nil), 400, apierr.Malformed)
	}
	fresh, _ := auth.NewToken()
	want(t, e.call("POST", "/v1/pairing/join", "", &cloudv1.JoinPairingRequest{Code: "aaaaaaaa", Token: fresh}, nil), 404, apierr.NotFound)
	want(t, e.call("POST", "/v1/pairing/join", "", &cloudv1.JoinPairingRequest{Code: o.Code}, nil), 400, apierr.Malformed)
	want(t, e.call("POST", "/v1/pairing/join", "", &cloudv1.JoinPairingRequest{Code: o.Code, Token: "short"}, nil), 400, apierr.Malformed)

	// Sizes.
	big := &cloudv1.PostPairingMessageRequest{Seq: 1, Body: make([]byte, pairing.MaxMessage+1)}
	want(t, e.call("PUT", msgs, o.Token, big, nil), 400, apierr.Malformed)
	huge := &cloudv1.PostPairingMessageRequest{Seq: 1, Body: make([]byte, pairing.MaxMessage+1024)}
	want(t, e.call("PUT", msgs, o.Token, huge, nil), 413, apierr.TooLarge)
	want(t, e.call("PUT", msgs, o.Token, &cloudv1.PostPairingMessageRequest{Seq: 1}, nil), 400, apierr.Malformed)

	// Methods.
	want(t, e.call("GET", "/v1/pairing", "", nil, nil), 405, apierr.MethodNotAllowed)
	want(t, e.call("POST", msgs, o.Token, body, nil), 405, apierr.MethodNotAllowed)

	// The opener can end it.
	want(t, e.call("DELETE", mailboxPath(o.MailboxId, ""), o.Token, nil, nil), 204, "")
	want(t, e.call("PUT", msgs, o.Token, body, nil), 404, apierr.NotFound)
}

func TestPairingJoinRateLimit(t *testing.T) {
	e := newEnv(t, withPairing(0), func(d *Deps) {
		d.Limits, _ = limits.NewSet(map[string]limits.Rule{limits.IPPairingJoin: {PerMinute: 1, Burst: 3}})
	})
	guessToken, _ := auth.NewToken()
	guess := &cloudv1.JoinPairingRequest{Code: "aaaaaaaa", Token: guessToken}
	for range 3 {
		want(t, e.call("POST", "/v1/pairing/join", "", guess, nil), 404, apierr.NotFound)
	}
	want(t, e.call("POST", "/v1/pairing/join", "", guess, nil), 429, apierr.RateLimited)
}

func TestPairingMailboxRateLimit(t *testing.T) {
	e := newEnv(t, withPairing(0), func(d *Deps) {
		d.Limits, _ = limits.NewSet(map[string]limits.Rule{limits.Mailbox: {PerMinute: 1, Burst: 2}})
	})
	var o cloudv1.OpenPairingResponse
	want(t, e.call("POST", "/v1/pairing", "", nil, &o), 201, "")
	msgs := mailboxPath(o.MailboxId, "/messages")
	for seq := uint32(1); seq <= 2; seq++ {
		want(t, e.call("PUT", msgs, o.Token, &cloudv1.PostPairingMessageRequest{Seq: seq, Body: []byte("x")}, nil), 200, "")
	}
	want(t, e.call("PUT", msgs, o.Token, &cloudv1.PostPairingMessageRequest{Seq: 3, Body: []byte("x")}, nil), 429, apierr.RateLimited)
}

func TestPairingNothingSecretInLogs(t *testing.T) {
	e := newEnv(t, withPairing(0))
	var o cloudv1.OpenPairingResponse
	want(t, e.call("POST", "/v1/pairing", "", nil, &o), 201, "")
	logToken, _ := auth.NewToken()
	var j cloudv1.JoinPairingResponse
	want(t, e.call("POST", "/v1/pairing/join", "", &cloudv1.JoinPairingRequest{Code: o.Code, Token: logToken}, &j), 200, "")
	msgs := mailboxPath(o.MailboxId, "/messages")
	e.call("PUT", msgs, o.Token, &cloudv1.PostPairingMessageRequest{Seq: 1, Body: []byte("sealed-body")}, nil)
	e.call("GET", msgs, j.Token, nil, nil)
	e.call("POST", "/v1/pairing/join", "", &cloudv1.JoinPairingRequest{Code: o.Code, Token: logToken}, nil)
	mid, _ := ids.FromBytes(o.MailboxId)
	out := e.log.String()
	for _, s := range []string{o.Token, j.Token, o.Code, mid.String(), "sealed-body", "192.0.2.10"} {
		if strings.Contains(out, s) {
			t.Fatalf("log contains %q:\n%s", s, out)
		}
	}
	if !strings.Contains(out, `"route":"PUT /v1/pairing/{id}/messages"`) {
		t.Fatalf("access log missing route pattern:\n%s", out)
	}
}

func TestPairingMaintenance(t *testing.T) {
	e := newEnv(t, withPairing(0))
	e.maint = true
	want(t, e.call("POST", "/v1/pairing", "", nil, nil), 503, apierr.Maintenance)
}
