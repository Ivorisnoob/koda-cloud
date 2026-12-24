package httpapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/auth"
	"github.com/Ivorisnoob/koda-cloud/server/internal/chain"
	"github.com/Ivorisnoob/koda-cloud/server/internal/chain/chaintest"
	"github.com/Ivorisnoob/koda-cloud/server/internal/config"
	"github.com/Ivorisnoob/koda-cloud/server/internal/health"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/limits"
	"github.com/Ivorisnoob/koda-cloud/server/internal/sig"
	"github.com/Ivorisnoob/koda-cloud/server/internal/store"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

const origin = "https://cloud.example.org"

// logBuf captures the JSON log for the leak checks.
type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type env struct {
	t     testing.TB
	h     http.Handler
	db    *store.DB
	authn *auth.Authenticator
	log   *logBuf
	maint bool
	deps  Deps
}

type option func(*Deps)

func newEnv(t testing.TB, opts ...option) *env {
	t.Helper()
	db, err := store.OpenSQLite(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	key, err := db.Secret(context.Background(), auth.SecretName)
	if err != nil {
		t.Fatal(err)
	}
	lb := &logBuf{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(lb, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	// Tests create many accounts from one address; TestRateLimit covers
	// the limiter itself.
	lim, err := limits.NewSet(map[string]limits.Rule{limits.IPAccountCreate: {PerMinute: 1000, Burst: 1000}})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, db: db, log: lb}
	plans := limits.DefaultPlans()
	_, plan := plans.For("")
	authn := auth.New(db, key, origin, nil)
	e.authn = authn
	d := Deps{
		DB: db, Auth: authn, Limits: lim, Plans: plans,
		Status:       health.NewStatus(health.Info{Version: "test", StartedAt: time.Now(), Registration: "open", DefaultPlan: plan}, db, func() bool { return e.maint }),
		Registration: config.RegistrationOpen,
		HSTS:         true,
		Maintenance:  func() bool { return e.maint },
	}
	for _, o := range opts {
		o(&d)
	}
	e.deps = d
	e.h = New(d)
	return e
}

type resp struct {
	code int
	hdr  http.Header
	body []byte
}

func (r resp) errCode() apierr.Code {
	var b errorBody
	json.Unmarshal(r.body, &b)
	return b.Code
}

func (e *env) do(method, path string, body []byte, hdr map[string]string) resp {
	e.t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.RemoteAddr = "192.0.2.10:5555"
	if body != nil {
		req.Header.Set("Content-Type", ProtobufType)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	b, _ := io.ReadAll(rec.Body)
	return resp{code: rec.Code, hdr: rec.Header(), body: b}
}

func (e *env) call(method, path, token string, in proto.Message, out proto.Message) resp {
	e.t.Helper()
	var body []byte
	if in != nil {
		var err error
		body, err = proto.Marshal(in)
		if err != nil {
			e.t.Fatal(err)
		}
	}
	hdr := map[string]string{}
	if token != "" {
		hdr["Authorization"] = "Bearer " + token
	}
	r := e.do(method, path, body, hdr)
	if out != nil && r.code < 300 {
		if err := proto.Unmarshal(r.body, out); err != nil {
			e.t.Fatalf("%s %s: decode: %v", method, path, err)
		}
	}
	return r
}

func want(t testing.TB, r resp, code int, ec apierr.Code) {
	t.Helper()
	if r.code != code {
		t.Fatalf("status %d (%s), want %d %s", r.code, r.body, code, ec)
	}
	if ec != "" && r.errCode() != ec {
		t.Fatalf("code %s, want %s", r.errCode(), ec)
	}
}

// recoveryKeyFor is the recovery signing key of a test account: recovery
// keys are unique per account.
func recoveryKeyFor(acct *chaintest.Account) ed25519.PrivateKey {
	return chaintest.Ed25519Key("recovery/" + acct.ID.String())
}

func createReq(acct *chaintest.Account, g *cloudv1.ChainLink) *cloudv1.CreateAccountRequest {
	req := &cloudv1.CreateAccountRequest{
		AccountId:             acct.ID.Bytes(),
		Genesis:               g,
		RecoveryPublicKey:     recoveryKeyFor(acct).Public().(ed25519.PublicKey),
		WrappedRecoveryBundle: []byte("wrapped bundle"),
	}
	signRegistration(acct, req)
	return req
}

func signRegistration(acct *chaintest.Account, req *cloudv1.CreateAccountRequest) {
	msg := auth.RegistrationMessage(auth.ServerID(origin), chain.LinkHash(req.Genesis.SignedPayload),
		req.RecoveryPublicKey, req.WrappedRecoveryBundle)
	req.RegistrationSignature = sig.Sign(acct.AIK, sig.ContextRegistration, msg)
}

func (e *env) createAccount(label string) (*chaintest.Account, *chaintest.Device) {
	e.t.Helper()
	first := chaintest.NewDevice(label + "/first")
	acct, g := chaintest.NewAccount(label, first)
	var out cloudv1.CreateAccountResponse
	r := e.call("POST", "/v1/accounts", "", createReq(acct, g), &out)
	want(e.t, r, http.StatusCreated, "")
	return acct, first
}

func (e *env) login(acct *chaintest.Account, d *chaintest.Device) (string, resp) {
	e.t.Helper()
	var ch cloudv1.ChallengeResponse
	want(e.t, e.call("POST", "/v1/auth/challenge", "", &cloudv1.ChallengeRequest{DeviceId: d.ID.Bytes()}, &ch), 200, "")
	var sid [32]byte
	copy(sid[:], ch.ServerId)
	if sid != auth.ServerID(origin) {
		e.t.Fatal("server id mismatch")
	}
	s := sig.Sign(d.DSK, sig.ContextAuthSession, auth.SessionMessage(sid, acct.ID, d.ID, ch.Nonce))
	var out cloudv1.SessionResponse
	r := e.call("POST", "/v1/auth/session", "", &cloudv1.SessionRequest{DeviceId: d.ID.Bytes(), Nonce: ch.Nonce, Signature: s}, &out)
	return out.Token, r
}

func TestFullFlow(t *testing.T) {
	e := newEnv(t)
	acct, first := e.createAccount("flow")

	tok1, r := e.login(acct, first)
	want(t, r, 200, "")

	var info cloudv1.AccountInfo
	want(t, e.call("GET", "/v1/account", tok1, nil, &info), 200, "")
	if info.Plan != "free" || info.Limits.GetDevices() != 3 || info.Usage.GetDevices() != 1 || info.ReadOnly {
		t.Fatalf("%v", &info)
	}
	if len(info.Devices) != 1 || !bytes.Equal(info.Devices[0].DeviceId, first.ID.Bytes()) || info.Devices[0].LastSeenMs <= 0 {
		t.Fatalf("devices %v", info.Devices)
	}

	second := chaintest.NewDevice("flow/second")
	var ap cloudv1.AppendChainResponse
	want(t, e.call("POST", "/v1/chain", tok1, &cloudv1.AppendChainRequest{Link: acct.Add(second)}, &ap), 200, "")
	if ap.HeadSeq != 1 {
		t.Fatalf("head %d", ap.HeadSeq)
	}

	tok2, r := e.login(acct, second)
	want(t, r, 200, "")

	want(t, e.call("GET", "/v1/account", tok2, nil, &info), 200, "")
	if len(info.Devices) != 2 || !bytes.Equal(info.Devices[0].DeviceId, first.ID.Bytes()) ||
		!bytes.Equal(info.Devices[1].DeviceId, second.ID.Bytes()) || info.Devices[1].LastSeenMs <= 0 {
		t.Fatalf("devices %v", info.Devices)
	}

	var ch cloudv1.GetChainResponse
	want(t, e.call("GET", "/v1/chain", tok2, nil, &ch), 200, "")
	if len(ch.Links) != 2 || ch.HeadSeq != 1 || ch.HasMore {
		t.Fatalf("chain %d links head %d", len(ch.Links), ch.HeadSeq)
	}
	want(t, e.call("GET", "/v1/chain?after=0", tok2, nil, &ch), 200, "")
	if len(ch.Links) != 1 {
		t.Fatalf("after=0 gave %d links", len(ch.Links))
	}
	for _, q := range []string{"?after=", "?after=-1", "?after=01", "?after=x", "?after=1&after=2", "?other=1"} {
		want(t, e.call("GET", "/v1/chain"+q, tok2, nil, nil), 400, apierr.Malformed)
	}
	want(t, e.call("GET", "/v1/chain?after=18446744073709551615", tok2, nil, &ch), 200, "")

	// Both devices have key updates waiting only once a link that changes
	// the secrets carries them.
	var ku cloudv1.GetKeyUpdatesResponse
	want(t, e.call("GET", "/v1/key-updates", tok1, nil, &ku), 200, "")
	if len(ku.Updates) != 0 || ku.HasMore {
		t.Fatalf("key updates before any: %v", &ku)
	}
	for _, q := range []string{"?after=", "?after=-1", "?after=01", "?after=1&after=2", "?other=1"} {
		want(t, e.call("GET", "/v1/key-updates"+q, tok1, nil, nil), 400, apierr.Malformed)
	}

	// The second device removes the first. It must send the re-sealed
	// recovery bundle with the removal, and a key update for exactly the
	// devices that remain, itself included.
	saved := *acct
	want(t, e.call("POST", "/v1/chain", tok2, &cloudv1.AppendChainRequest{Link: acct.Remove(first)}, nil), 400, apierr.Malformed)
	*acct = saved
	rm := acct.Remove(first)
	update := func(d *chaintest.Device, sealed string) *cloudv1.KeyUpdate {
		return &cloudv1.KeyUpdate{DeviceId: d.ID.Bytes(), Sealed: []byte(sealed)}
	}
	for name, updates := range map[string][]*cloudv1.KeyUpdate{
		"none":            nil,
		"for the removed": {update(first, "a")},
		"also removed":    {update(second, "a"), update(first, "b")},
		"twice":           {update(second, "a"), update(second, "b")},
		"empty":           {update(second, "")},
		"too large":       {update(second, string(make([]byte, maxKeyUpdate+1)))},
		"unknown device":  {update(chaintest.NewDevice("flow/nobody"), "a")},
	} {
		r := e.call("POST", "/v1/chain", tok2, &cloudv1.AppendChainRequest{Link: rm, WrappedRecoveryBundle: chaintest.Bundle(rm), KeyUpdates: updates}, nil)
		if r.code != 400 {
			t.Fatalf("key updates %s: status %d", name, r.code)
		}
		want(t, r, 400, apierr.Malformed)
	}
	sealed := "sealed to the second device"
	want(t, e.call("POST", "/v1/chain", tok2, &cloudv1.AppendChainRequest{Link: rm, WrappedRecoveryBundle: chaintest.Bundle(rm), KeyUpdates: []*cloudv1.KeyUpdate{update(second, sealed)}}, &ap), 200, "")
	want(t, e.call("GET", "/v1/account", tok1, nil, nil), 401, apierr.SessionExpired)
	_, r = e.login(acct, first)
	want(t, r, 401, apierr.DeviceRemoved)

	// The remaining device fetches its own key update, after any seq below
	// the removal's.
	want(t, e.call("GET", "/v1/key-updates", tok2, nil, &ku), 200, "")
	if len(ku.Updates) != 1 || ku.Updates[0].Seq != 2 || string(ku.Updates[0].Sealed) != sealed || ku.HasMore {
		t.Fatalf("key updates %v", &ku)
	}
	want(t, e.call("GET", "/v1/key-updates?after=1", tok2, nil, &ku), 200, "")
	if len(ku.Updates) != 1 {
		t.Fatalf("after=1: %v", &ku)
	}
	want(t, e.call("GET", "/v1/key-updates?after=2", tok2, nil, &ku), 200, "")
	if len(ku.Updates) != 0 {
		t.Fatalf("after=2: %v", &ku)
	}

	// Logout.
	want(t, e.call("POST", "/v1/auth/logout", tok2, nil, nil), 204, "")
	want(t, e.call("GET", "/v1/account", tok2, nil, nil), 401, apierr.SessionExpired)
}

func TestChainAdversarial(t *testing.T) {
	e := newEnv(t)
	acct, first := e.createAccount("adv")
	tok, _ := e.login(acct, first)

	// A forged link: right shape, signed by a key that is not the AIK.
	p := acct.Next()
	p.Body = &cloudv1.ChainLinkPayload_AddDevice{AddDevice: &cloudv1.AddDevice{
		Device: chaintest.Entry(acct.ID, acct.AIKPublic(), chaintest.NewDevice("adv/evil"), nil)}}
	forged := chaintest.SignLink(chaintest.Ed25519Key("evil"), chaintest.Marshal(p))
	want(t, e.call("POST", "/v1/chain", tok, &cloudv1.AppendChainRequest{Link: forged}, nil), 400, apierr.BadSignature)

	// Wrong sequence.
	p = acct.Next()
	p.Seq = 5
	p.Body = &cloudv1.ChainLinkPayload_RotateEpoch{RotateEpoch: &cloudv1.RotateEpoch{Epoch: 1}}
	want(t, e.call("POST", "/v1/chain", tok, &cloudv1.AppendChainRequest{Link: acct.Sign(p)}, nil), 409, apierr.ChainConflict)

	// An identical retry succeeds without a second effect, whatever key
	// updates it carries.
	l := acct.Rotate()
	own := []*cloudv1.KeyUpdate{{DeviceId: first.ID.Bytes(), Sealed: []byte("k")}}
	want(t, e.call("POST", "/v1/chain", tok, &cloudv1.AppendChainRequest{Link: l, WrappedRecoveryBundle: chaintest.Bundle(l), KeyUpdates: own}, nil), 200, "")
	want(t, e.call("POST", "/v1/chain", tok, &cloudv1.AppendChainRequest{Link: l, WrappedRecoveryBundle: chaintest.Bundle(l)}, nil), 200, "")
	var ku cloudv1.GetKeyUpdatesResponse
	want(t, e.call("GET", "/v1/key-updates", tok, nil, &ku), 200, "")
	if len(ku.Updates) != 1 {
		t.Fatalf("retry stored key updates again: %v", &ku)
	}
	// Key updates travel only with a link that changes the secrets.
	saved0 := *acct
	want(t, e.call("POST", "/v1/chain", tok, &cloudv1.AppendChainRequest{Link: acct.Add(chaintest.NewDevice("adv/ku")), KeyUpdates: own}, nil), 400, apierr.Malformed)
	*acct = saved0
	var info cloudv1.AccountInfo
	e.call("GET", "/v1/account", tok, nil, &info)
	if info.Epoch != 1 || info.HeadSeq != 1 {
		t.Fatalf("retry repeated its effect: epoch %d head %d", info.Epoch, info.HeadSeq)
	}

	// A bundle travels only with a link that changes the secrets, and is
	// bounded.
	saved := *acct
	want(t, e.call("POST", "/v1/chain", tok, &cloudv1.AppendChainRequest{Link: acct.Add(chaintest.NewDevice("adv/b")), WrappedRecoveryBundle: []byte("b")}, nil), 400, apierr.Malformed)
	*acct = saved
	big := acct.Rotate()
	want(t, e.call("POST", "/v1/chain", tok, &cloudv1.AppendChainRequest{Link: big, WrappedRecoveryBundle: make([]byte, maxRecoveryBundle+1)}, nil), 400, apierr.Malformed)
	*acct = saved

	// The device limit.
	for i := range 2 {
		d := chaintest.NewDevice("adv/extra" + string(rune('a'+i)))
		want(t, e.call("POST", "/v1/chain", tok, &cloudv1.AppendChainRequest{Link: acct.Add(d)}, nil), 200, "")
	}
	saved = *acct
	r := e.call("POST", "/v1/chain", tok, &cloudv1.AppendChainRequest{Link: acct.Add(chaintest.NewDevice("adv/fourth"))}, nil)
	want(t, r, 403, apierr.LimitReached)
	var eb errorBody
	json.Unmarshal(r.body, &eb)
	if eb.Limit != "devices" {
		t.Fatalf("limit %q", eb.Limit)
	}
	*acct = saved

	// Another account's session cannot touch this chain: the link is
	// verified against the caller's own account.
	other, otherFirst := e.createAccount("adv-other")
	otherTok, _ := e.login(other, otherFirst)
	want(t, e.call("POST", "/v1/chain", otherTok, &cloudv1.AppendChainRequest{Link: acct.Rotate()}, nil), 400, apierr.BadSignature)
}

func TestAccountCreationRules(t *testing.T) {
	e := newEnv(t)
	first := chaintest.NewDevice("rules/first")
	acct, g := chaintest.NewAccount("rules", first)
	want(t, e.call("POST", "/v1/accounts", "", createReq(acct, g), nil), 201, "")
	want(t, e.call("POST", "/v1/accounts", "", createReq(acct, g), nil), 409, apierr.AccountExists)

	// The same first device in another account.
	acct2, g2 := chaintest.NewAccount("rules2", first)
	want(t, e.call("POST", "/v1/accounts", "", createReq(acct2, g2), nil), 409, apierr.ChainConflict)

	// Account id that does not match the genesis.
	acct3, g3 := chaintest.NewAccount("rules3", chaintest.NewDevice("rules3"))
	req := createReq(acct3, g3)
	req.AccountId = chaintest.ID("account/else").Bytes()
	want(t, e.call("POST", "/v1/accounts", "", req, nil), 400, apierr.Malformed)

	req = createReq(acct3, g3)
	req.RecoveryPublicKey = make([]byte, 32)
	want(t, e.call("POST", "/v1/accounts", "", req, nil), 400, apierr.Malformed)

	req = createReq(acct3, g3)
	req.WrappedRecoveryBundle = nil
	want(t, e.call("POST", "/v1/accounts", "", req, nil), 400, apierr.Malformed)

	// A genesis seen elsewhere, registered with someone else's recovery
	// data: the registration signature does not cover it.
	req = createReq(acct3, g3)
	req.RecoveryPublicKey = chaintest.Ed25519Key("attacker").Public().(ed25519.PublicKey)
	want(t, e.call("POST", "/v1/accounts", "", req, nil), 400, apierr.BadSignature)
	req = createReq(acct3, g3)
	req.WrappedRecoveryBundle = []byte("attacker bundle")
	want(t, e.call("POST", "/v1/accounts", "", req, nil), 400, apierr.BadSignature)
	req = createReq(acct3, g3)
	req.RegistrationSignature = nil
	want(t, e.call("POST", "/v1/accounts", "", req, nil), 400, apierr.BadSignature)
	// Signed for another server.
	req = createReq(acct3, g3)
	other := auth.RegistrationMessage(auth.ServerID("https://other.example.org"), chain.LinkHash(g3.SignedPayload),
		req.RecoveryPublicKey, req.WrappedRecoveryBundle)
	req.RegistrationSignature = sig.Sign(acct3.AIK, sig.ContextRegistration, other)
	want(t, e.call("POST", "/v1/accounts", "", req, nil), 400, apierr.BadSignature)
	want(t, e.call("POST", "/v1/accounts", "", createReq(acct3, g3), nil), 201, "")
}

func TestRegistrationModes(t *testing.T) {
	e := newEnv(t, func(d *Deps) { d.Registration = config.RegistrationClosed })
	acct, g := chaintest.NewAccount("closed", chaintest.NewDevice("closed"))
	want(t, e.call("POST", "/v1/accounts", "", createReq(acct, g), nil), 403, apierr.RegistrationClosed)

	e = newEnv(t, func(d *Deps) { d.Registration = config.RegistrationInvite })
	want(t, e.call("POST", "/v1/accounts", "", createReq(acct, g), nil), 403, apierr.RegistrationClosed)
	code := "abcdefghijklmnopqrstuvwx"
	h := sha256Sum([]byte(code))
	if err := e.db.CreateRegistrationCode(context.Background(), h, 1, time.Now().Add(time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	req := createReq(acct, g)
	req.RegistrationCode = code
	want(t, e.call("POST", "/v1/accounts", "", req, nil), 201, "")
	acct2, g2 := chaintest.NewAccount("invite2", chaintest.NewDevice("invite2"))
	req = createReq(acct2, g2)
	req.RegistrationCode = code
	want(t, e.call("POST", "/v1/accounts", "", req, nil), 403, apierr.RegistrationClosed)
}

func TestBodiesAndRoutes(t *testing.T) {
	e := newEnv(t)
	want(t, e.do("POST", "/v1/auth/challenge", make([]byte, maxBodyAuth+1), nil), 413, apierr.TooLarge)
	want(t, e.do("POST", "/v1/accounts", make([]byte, maxBodyAccount+1), nil), 413, apierr.TooLarge)
	want(t, e.do("POST", "/v1/auth/challenge", []byte{0x0a, 0x10}, map[string]string{"Content-Type": "application/json"}), 400, apierr.Malformed)
	want(t, e.do("POST", "/v1/auth/challenge", []byte{0xff, 0xff}, nil), 400, apierr.Malformed)
	want(t, e.do("GET", "/v1/nothing", nil, nil), 404, apierr.NotFound)
	want(t, e.do("DELETE", "/v1/chain", nil, nil), 405, apierr.MethodNotAllowed)
	want(t, e.do("GET", "/v1/auth/challenge", nil, nil), 405, apierr.MethodNotAllowed)
	want(t, e.do("GET", "/v1/account", nil, nil), 401, apierr.SessionExpired)
	want(t, e.do("GET", "/v1/account", nil, map[string]string{"Authorization": "Bearer nope"}), 401, apierr.SessionExpired)

	// A challenge for a device that does not exist looks like any other.
	var ch cloudv1.ChallengeResponse
	want(t, e.call("POST", "/v1/auth/challenge", "", &cloudv1.ChallengeRequest{DeviceId: chaintest.ID("ghost").Bytes()}, &ch), 200, "")
	if len(ch.Nonce) != 32 {
		t.Fatal("no nonce")
	}
	want(t, e.call("POST", "/v1/auth/challenge", "", &cloudv1.ChallengeRequest{DeviceId: []byte{1, 2}}, nil), 400, apierr.Malformed)
}

func TestHeadersPingStatus(t *testing.T) {
	e := newEnv(t)
	r := e.do("GET", "/ping", nil, nil)
	if r.code != 200 || string(r.body) != "pong" {
		t.Fatalf("ping %d %q", r.code, r.body)
	}
	for _, path := range []string{"/ping", "/v1/status", "/v1/nothing"} {
		r := e.do("GET", path, nil, nil)
		for k, v := range map[string]string{
			"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
			"Strict-Transport-Security": "max-age=63072000; includeSubDomains",
		} {
			if r.hdr.Get(k) != v {
				t.Errorf("%s: %s = %q", path, k, r.hdr.Get(k))
			}
		}
		if r.hdr.Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s: CORS header set", path)
		}
	}
	r = e.do("GET", "/v1/status", nil, nil)
	var rep health.Report
	if err := json.Unmarshal(r.body, &rep); err != nil || rep.Status != "ok" || rep.Checks["database"].Status != "ok" {
		t.Fatalf("status %s", r.body)
	}
	if strings.Contains(e.log.String(), `"/ping"`) || strings.Contains(e.log.String(), "pong") {
		t.Fatal("/ping was logged")
	}

	// Maintenance: the API refuses, /ping and /v1/status still answer.
	e.maint = true
	want(t, e.do("POST", "/v1/auth/challenge", nil, nil), 503, apierr.Maintenance)
	if e.do("GET", "/ping", nil, nil).code != 200 {
		t.Fatal("ping failed in maintenance")
	}
	r = e.do("GET", "/v1/status", nil, nil)
	json.Unmarshal(r.body, &rep)
	if rep.Status != "maintenance" {
		t.Fatalf("status %s", r.body)
	}
}

func TestActivity(t *testing.T) {
	act := &Activity{}
	e := newEnv(t, func(d *Deps) { d.Activity = act })
	e.do("GET", "/ping", nil, nil)
	e.do("HEAD", "/ping", nil, nil)
	if n := act.Count(); n != 0 {
		t.Fatalf("/ping counted: %d", n)
	}
	e.do("GET", "/v1/status", nil, nil)
	e.do("GET", "/v1/nothing", nil, nil)
	e.do("POST", "/v1/auth/challenge", nil, nil)
	if n := act.Count(); n != 3 {
		t.Fatalf("count %d, want 3", n)
	}
	// Without one, nothing is counted and nothing breaks.
	var none *Activity
	none.add()
	if none.Count() != 0 || newEnv(t).do("GET", "/v1/status", nil, nil).code != 200 {
		t.Fatal("nil activity")
	}
}

func TestRateLimit(t *testing.T) {
	e := newEnv(t, func(d *Deps) {
		d.Limits, _ = limits.NewSet(map[string]limits.Rule{limits.IPAuth: {PerMinute: 1, Burst: 2}})
	})
	body, _ := proto.Marshal(&cloudv1.ChallengeRequest{DeviceId: chaintest.ID("x").Bytes()})
	want(t, e.do("POST", "/v1/auth/challenge", body, nil), 200, "")
	want(t, e.do("POST", "/v1/auth/challenge", body, nil), 200, "")
	r := e.do("POST", "/v1/auth/challenge", body, nil)
	want(t, r, 429, apierr.RateLimited)
	var eb errorBody
	json.Unmarshal(r.body, &eb)
	if eb.RetryAfterMs < 1000 || r.hdr.Get("Retry-After") == "" {
		t.Fatalf("retry hint %d %q", eb.RetryAfterMs, r.hdr.Get("Retry-After"))
	}
	// A forged X-Forwarded-For from an untrusted peer changes nothing.
	r = e.do("POST", "/v1/auth/challenge", body, map[string]string{"X-Forwarded-For": "198.51.100.7"})
	want(t, r, 429, apierr.RateLimited)
}

func TestNothingSecretInLogs(t *testing.T) {
	e := newEnv(t)
	acct, first := e.createAccount("logs")
	tok, _ := e.login(acct, first)
	e.call("GET", "/v1/account", tok, nil, nil)
	e.do("GET", "/v1/account", nil, map[string]string{"Authorization": "Bearer " + tok + "x"})
	out := e.log.String()
	for _, s := range []string{tok, "192.0.2.10", acct.ID.String(), first.ID.String(), "wrapped bundle"} {
		if strings.Contains(out, s) {
			t.Fatalf("log contains %q:\n%s", s, out)
		}
	}
	if !strings.Contains(out, `"route":"GET /v1/account"`) {
		t.Fatalf("access log missing route:\n%s", out)
	}
}

func TestPanicRecovery(t *testing.T) {
	lb := &logBuf{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(lb, nil)))
	defer slog.SetDefault(prev)
	h := observe(time.Second, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("secret-token-in-panic")
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/x", nil))
	if rec.Code != 500 || !strings.Contains(rec.Body.String(), `"internal"`) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if strings.Contains(lb.String(), "secret-token-in-panic") {
		t.Fatal("panic value logged")
	}
}

func TestClientIP(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	cases := []struct {
		remote, xff, want string
	}{
		{"192.0.2.1:1", "", "192.0.2.1"},
		{"192.0.2.1:1", "198.51.100.1", "192.0.2.1"},                // untrusted peer: header ignored
		{"10.0.0.1:1", "198.51.100.1", "198.51.100.1"},              // trusted proxy
		{"10.0.0.1:1", "203.0.113.9, 198.51.100.1", "198.51.100.1"}, // client cannot prepend
		{"10.0.0.1:1", "198.51.100.1, 10.0.0.2", "198.51.100.1"},    // chain of proxies
		{"10.0.0.1:1", "garbage, 198.51.100.1", "198.51.100.1"},
		{"10.0.0.1:1", "198.51.100.1, garbage", "10.0.0.1"},
		{"[::ffff:192.0.2.1]:1", "", "192.0.2.1"},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		if got := clientIP(r, trusted); got.String() != c.want {
			t.Errorf("%s %q: got %s want %s", c.remote, c.xff, got, c.want)
		}
	}
	if k := ipKey(netip.MustParseAddr("2001:db8:1:2:3:4:5:6")); k != "2001:db8:1:2::/64" {
		t.Errorf("ipv6 key %s", k)
	}
}

func sha256Sum(b []byte) []byte { return auth.HashToken(b) }

func FuzzClientIP(f *testing.F) {
	f.Add("10.0.0.1:1", "198.51.100.1, 10.0.0.2")
	f.Fuzz(func(t *testing.T, remote, xff string) {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = remote
		r.Header.Set("X-Forwarded-For", xff)
		clientIP(r, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	})
}

func FuzzParseSeq(f *testing.F) {
	f.Add("0")
	f.Add("18446744073709551615")
	f.Fuzz(func(t *testing.T, s string) {
		v, ok := parseSeq(s)
		if ok && s != strings.TrimLeft(s, "+- ") {
			t.Fatalf("accepted %q as %d", s, v)
		}
	})
}

// FuzzRequests posts arbitrary bodies to every endpoint that parses one,
// authenticated where needed. Nothing may panic or answer 500.
func FuzzRequests(f *testing.F) {
	e := newEnv(f, func(d *Deps) {
		rules := map[string]limits.Rule{}
		for name := range limits.DefaultRules {
			rules[name] = limits.Rule{PerMinute: 1e9, Burst: 1_000_000}
		}
		d.Limits, _ = limits.NewSet(rules)
	})
	acct, first := e.createAccount("fuzz")
	tok, _ := e.login(acct, first)
	var mb cloudv1.OpenPairingResponse
	want(f, e.call("POST", "/v1/pairing", "", nil, &mb), 201, "")
	msgs := mailboxPath(mb.MailboxId, "/messages")
	rec, _ := e.recover(recoveryKeyFor(acct))
	grantTok := rec.Token
	var snap cloudv1.CreateSnapshotResponse
	want(f, e.call("POST", "/v1/sync/snapshots", tok, &cloudv1.CreateSnapshotRequest{Collection: "likes", Size: 64, Parts: 1}, &snap), 201, "")
	friend, me := e.person("fuzz-friend"), &person{e: e, acct: acct, dev: first, tok: tok, genesis: acct.AIKPublic()}
	befriend(friend, me)
	groupID := ids.New().Bytes()
	group := at("/v1/mls/groups/{}", groupID)
	want(f, me.call("POST", "/v1/mls/groups", &cloudv1.CreateGroupRequest{GroupId: groupID, Kind: cloudv1.GroupKind_GROUP_KIND_PLAYLIST}, nil), 204, "")
	routes := []struct {
		method, path string
		token        string
	}{
		{"POST", "/v1/accounts", ""},
		{"POST", "/v1/auth/challenge", ""},
		{"POST", "/v1/auth/session", ""},
		{"POST", "/v1/chain", tok},
		{"GET", "/v1/chain", tok},
		{"POST", "/v1/auth/logout", ""},
		{"POST", "/v1/pairing", ""},
		{"POST", "/v1/pairing/join", ""},
		{"PUT", msgs, mb.Token},
		{"POST", "/v1/sync/push", tok},
		{"POST", "/v1/sync/ack", tok},
		{"POST", "/v1/sync/snapshots", tok},
		{"PUT", partPath(snap.SnapshotId, 1), tok},
		{"POST", "/v1/recovery/challenge", ""},
		{"POST", "/v1/recovery/bundle", ""},
		{"PUT", "/v1/recovery/bundle", tok},
		{"POST", "/v1/recovery/device", grantTok},
		{"DELETE", "/v1/account", tok},
		{"PUT", "/v1/card", tok},
		{"PUT", "/v1/username", tok},
		{"POST", "/v1/usernames/lookup", tok},
		{"POST", "/v1/invites", tok},
		{"POST", "/v1/friend-requests", tok},
		{"POST", at("/v1/friend-requests/{}/accept", friend.id()), tok},
		{"PUT", at("/v1/friends/{}/hello", friend.id()), tok},
		{"POST", "/v1/letters", tok},
		{"POST", "/v1/mail/ack", tok},
		{"POST", "/v1/mls/key-packages", tok},
		{"POST", "/v1/mls/key-packages/claim", tok},
		{"POST", "/v1/mls/groups", tok},
		{"POST", group + "/commit", tok},
		{"POST", group + "/messages", tok},
		{"PUT", group + "/owner", tok},
	}
	add := func(path string, m proto.Message) {
		for i, rt := range routes {
			if rt.path == path {
				b, _ := proto.Marshal(m)
				f.Add(uint8(i), b)
			}
		}
	}
	add("/v1/card", signCard(me.card(), acct.AIK))
	add("/v1/friend-requests", byName(friend, "friend"))
	add("/v1/letters", &cloudv1.SendLetterRequest{LetterId: ids.New().Bytes(), ToAccountId: friend.id(),
		Copies: []*cloudv1.LetterCopy{{ToDeviceId: friend.dev.ID.Bytes(), Sealed: []byte("x")}}})
	add("/v1/mls/key-packages", &cloudv1.PutKeyPackagesRequest{OneTime: [][]byte{[]byte("x")}, LastResort: []byte("y")})
	add("/v1/mls/groups", &cloudv1.CreateGroupRequest{GroupId: ids.New().Bytes(), Kind: cloudv1.GroupKind_GROUP_KIND_PLAYLIST})
	add(group+"/commit", &cloudv1.CommitRequest{Commit: []byte("c"), AddedDeviceIds: [][]byte{friend.dev.ID.Bytes()}, Welcome: []byte("w")})
	add(group+"/messages", &cloudv1.GroupMessageRequest{Message: []byte("m"), Slot: 1})
	seed, _ := proto.Marshal(&cloudv1.AppendChainRequest{Link: acct.Rotate()})
	f.Add(uint8(3), seed)
	g1, _ := proto.Marshal(createReq(chaintest.NewAccount("fuzz-seed", chaintest.NewDevice("fuzz-seed"))))
	f.Add(uint8(0), g1)
	f.Add(uint8(1), []byte{0x0a, 0x10, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
	fuzzJoin, _ := auth.NewToken()
	join, _ := proto.Marshal(&cloudv1.JoinPairingRequest{Code: mb.Code, Token: fuzzJoin})
	f.Add(uint8(7), join)
	msg, _ := proto.Marshal(&cloudv1.PostPairingMessageRequest{Seq: 1, Body: []byte("m")})
	f.Add(uint8(8), msg)
	push, _ := proto.Marshal(ops("likes", 1, "x"))
	f.Add(uint8(9), push)
	ack, _ := proto.Marshal(&cloudv1.AckRequest{Heads: []*cloudv1.FeedHead{{DeviceId: first.ID.Bytes(), Collection: "likes", Seq: 1}}})
	f.Add(uint8(10), ack)
	cs, _ := proto.Marshal(&cloudv1.CreateSnapshotRequest{Collection: "likes", Size: 1, Parts: 1})
	f.Add(uint8(11), cs)
	part, _ := proto.Marshal(&cloudv1.SnapshotPart{Data: make([]byte, 64)})
	f.Add(uint8(12), part)
	f.Fuzz(func(t *testing.T, route uint8, body []byte) {
		rt := routes[int(route)%len(routes)]
		req := httptest.NewRequest(rt.method, rt.path, bytes.NewReader(body))
		req.RemoteAddr = "192.0.2.10:5555"
		req.Header.Set("Content-Type", ProtobufType)
		if rt.token != "" {
			req.Header.Set("Authorization", "Bearer "+rt.token)
		}
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		if rec.Code >= 500 {
			t.Fatalf("%s %s: %d %s", rt.method, rt.path, rec.Code, rec.Body)
		}
	})
}
