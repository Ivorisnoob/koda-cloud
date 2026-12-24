package live

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"google.golang.org/protobuf/proto"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/auth"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

// fakeAuth maps tokens to sessions.
type fakeAuth struct {
	mu       sync.Mutex
	sessions map[string]auth.Session
}

func (f *fakeAuth) AuthenticateToken(_ context.Context, tok string) (auth.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.sessions[tok]
	if !ok {
		return auth.Session{}, apierr.New(apierr.SessionExpired, "unknown")
	}
	return s, nil
}

func (f *fakeAuth) add(account, device ids.ID, expires time.Time) (string, auth.Session) {
	f.mu.Lock()
	defer f.mu.Unlock()
	tok := ids.New().String()
	s := auth.Session{TokenHash: []byte(tok), AccountID: account, DeviceID: device, ExpiresMs: expires.UnixMilli()}
	f.sessions[tok] = s
	return tok, s
}

// fakeLimits refuses frames of the names in deny.
type fakeLimits struct{ deny map[string]bool }

func (f *fakeLimits) Allow(name, _ string, _ time.Time) (bool, time.Duration) {
	return !f.deny[name], time.Second
}

type harness struct {
	t    *testing.T
	hub  *Hub
	auth *fakeAuth
	lim  *fakeLimits
	url  string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, auth: &fakeAuth{sessions: map[string]auth.Session{}}, lim: &fakeLimits{deny: map[string]bool{}}}
	h.hub = New(h.auth, h.lim, time.Now)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !h.hub.Reserve() {
			http.Error(w, "full", http.StatusServiceUnavailable)
			return
		}
		h.hub.Serve(w, r)
	}))
	t.Cleanup(func() {
		h.hub.Shutdown()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		h.hub.Wait(ctx)
		srv.Close()
	})
	h.url = "ws" + strings.TrimPrefix(srv.URL, "http")
	return h
}

type client struct {
	t  *testing.T
	ws *websocket.Conn
}

func (h *harness) dial() *client {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, h.url, nil)
	if err != nil {
		h.t.Fatal(err)
	}
	ws.SetReadLimit(MaxFrame)
	h.t.Cleanup(func() { ws.CloseNow() })
	return &client{t: h.t, ws: ws}
}

// connect dials and says hello as a new device of account.
func (h *harness) connect(account ids.ID) (*client, auth.Session, *cloudv1.Welcome) {
	h.t.Helper()
	tok, s := h.auth.add(account, ids.New(), time.Now().Add(time.Hour))
	c := h.dial()
	c.hello(tok)
	var w cloudv1.Welcome
	c.expect(cloudv1.FrameType_FRAME_TYPE_WELCOME, &w)
	return c, s, &w
}

func (c *client) send(t cloudv1.FrameType, body proto.Message) {
	c.t.Helper()
	b, _ := proto.Marshal(body)
	f, _ := proto.Marshal(&cloudv1.LiveFrame{Type: t, Body: b})
	c.raw(f)
}

func (c *client) raw(b []byte) {
	c.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.ws.Write(ctx, websocket.MessageBinary, b); err != nil {
		c.t.Fatal(err)
	}
}

func (c *client) hello(tok string) {
	c.t.Helper()
	c.send(cloudv1.FrameType_FRAME_TYPE_HELLO, &cloudv1.Hello{SessionToken: tok, ProtocolVersion: ProtocolVersion})
}

// next reads the next frame.
func (c *client) next() (*cloudv1.LiveFrame, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, data, err := c.ws.Read(ctx)
	if err != nil {
		return nil, err
	}
	var f cloudv1.LiveFrame
	if err := proto.Unmarshal(data, &f); err != nil {
		c.t.Fatal(err)
	}
	return &f, nil
}

func (c *client) expect(t cloudv1.FrameType, body proto.Message) {
	c.t.Helper()
	f, err := c.next()
	if err != nil {
		c.t.Fatalf("waiting for %v: %v", t, err)
	}
	if f.GetType() != t {
		c.t.Fatalf("got %v, want %v", f.GetType(), t)
	}
	if err := proto.Unmarshal(f.GetBody(), body); err != nil {
		c.t.Fatal(err)
	}
}

func (c *client) expectError(code apierr.Code) {
	c.t.Helper()
	var e cloudv1.ErrorFrame
	c.expect(cloudv1.FrameType_FRAME_TYPE_ERROR, &e)
	if e.GetError().GetCode() != string(code) {
		c.t.Fatalf("error %q, want %q", e.GetError().GetCode(), code)
	}
}

func (c *client) expectBye(reason string) {
	c.t.Helper()
	var b cloudv1.Bye
	c.expect(cloudv1.FrameType_FRAME_TYPE_BYE, &b)
	if b.GetReason() != reason {
		c.t.Fatalf("bye %q, want %q", b.GetReason(), reason)
	}
	c.expectClosed()
}

func (c *client) expectClosed() {
	c.t.Helper()
	if f, err := c.next(); err == nil {
		c.t.Fatalf("still open, got %v", f.GetType())
	}
}

func (c *client) expectPeers(want ...ids.ID) {
	c.t.Helper()
	var p cloudv1.Peers
	c.expect(cloudv1.FrameType_FRAME_TYPE_PEERS, &p)
	if !sameIDs(p.GetOnlineDeviceIds(), want) {
		c.t.Fatalf("peers %x, want %v", p.GetOnlineDeviceIds(), want)
	}
}

func sameIDs(got [][]byte, want []ids.ID) bool {
	if len(got) != len(want) {
		return false
	}
	for _, w := range want {
		found := false
		for _, g := range got {
			found = found || bytes.Equal(g, w.Bytes())
		}
		if !found {
			return false
		}
	}
	return true
}

func TestWelcomeAndPeers(t *testing.T) {
	h := newHarness(t)
	acct := ids.New()
	a, sa, wa := h.connect(acct)
	if len(wa.GetOnlineDeviceIds()) != 0 || !bytes.Equal(wa.GetDeviceId(), sa.DeviceID.Bytes()) || wa.GetSessionExpiresMs() != sa.ExpiresMs {
		t.Fatalf("welcome %v", wa)
	}
	b, sb, wb := h.connect(acct)
	if !sameIDs(wb.GetOnlineDeviceIds(), []ids.ID{sa.DeviceID}) {
		t.Fatalf("second welcome %v", wb)
	}
	a.expectPeers(sb.DeviceID)

	// Another account's device is nobody's peer.
	h.connect(ids.New())

	b.ws.Close(websocket.StatusNormalClosure, "")
	a.expectPeers()
	if n := h.hub.Online(); n != 2 {
		t.Fatalf("online %d", n)
	}
}

func TestSelfRouting(t *testing.T) {
	h := newHarness(t)
	acct := ids.New()
	a, sa, _ := h.connect(acct)
	b, sb, _ := h.connect(acct)
	a.expectPeers(sb.DeviceID)
	c, sc, _ := h.connect(acct)
	a.expectPeers(sb.DeviceID, sc.DeviceID)
	b.expectPeers(sa.DeviceID, sc.DeviceID)
	stranger, _, _ := h.connect(ids.New())

	// To everyone else of the account.
	a.send(cloudv1.FrameType_FRAME_TYPE_SELF, &cloudv1.SelfFrame{Ciphertext: []byte("sealed")})
	for _, r := range []*client{b, c} {
		var m cloudv1.SelfFrame
		r.expect(cloudv1.FrameType_FRAME_TYPE_SELF, &m)
		if string(m.GetCiphertext()) != "sealed" || !bytes.Equal(m.GetFromDeviceId(), sa.DeviceID.Bytes()) || len(m.GetToDeviceIds()) != 0 {
			t.Fatalf("delivered %v", &m)
		}
	}

	// To one device; an offline id and another account's device are
	// skipped. c receives nothing, which the clock answer after shows.
	a.send(cloudv1.FrameType_FRAME_TYPE_SELF, &cloudv1.SelfFrame{
		Ciphertext:  []byte("for c"),
		ToDeviceIds: [][]byte{sc.DeviceID.Bytes(), ids.New().Bytes()},
	})
	var m cloudv1.SelfFrame
	c.expect(cloudv1.FrameType_FRAME_TYPE_SELF, &m)
	if string(m.GetCiphertext()) != "for c" {
		t.Fatalf("delivered %v", &m)
	}
	b.send(cloudv1.FrameType_FRAME_TYPE_CLOCK, &cloudv1.Clock{T0: 7})
	var k cloudv1.Clock
	b.expect(cloudv1.FrameType_FRAME_TYPE_CLOCK, &k)
	if k.GetT0() != 7 || k.GetT1() == 0 || k.GetT2() < k.GetT1() {
		t.Fatalf("clock %v", &k)
	}
	stranger.send(cloudv1.FrameType_FRAME_TYPE_CLOCK, &cloudv1.Clock{T0: 1})
	stranger.expect(cloudv1.FrameType_FRAME_TYPE_CLOCK, &k)
}

func TestRefusals(t *testing.T) {
	h := newHarness(t)
	acct := ids.New()
	_, other := h.auth.add(acct, ids.New(), time.Now().Add(time.Hour))
	cases := []struct {
		name  string
		frame func(c *client)
		code  apierr.Code
	}{
		{"not a frame", func(c *client) { c.raw([]byte{0xff, 0xff}) }, apierr.Malformed},
		{"no hello", func(c *client) { c.send(cloudv1.FrameType_FRAME_TYPE_CLOCK, &cloudv1.Clock{}) }, apierr.Malformed},
		{"version", func(c *client) {
			c.send(cloudv1.FrameType_FRAME_TYPE_HELLO, &cloudv1.Hello{SessionToken: "x", ProtocolVersion: 2})
		}, apierr.Malformed},
		{"token", func(c *client) { c.hello("nobody's") }, apierr.SessionExpired},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := h.dial()
			c.t = t
			tc.frame(c)
			c.expectError(tc.code)
			c.expectClosed()
		})
	}

	// After welcome: a frame a device may not send, a bad self frame, and
	// a hello for another device.
	bad := []func(c *client, self ids.ID){
		func(c *client, _ ids.ID) { c.send(cloudv1.FrameType_FRAME_TYPE_SYNC_HINT, &cloudv1.SyncHint{}) },
		func(c *client, _ ids.ID) { c.send(cloudv1.FrameType_FRAME_TYPE_MLS, &cloudv1.SyncHint{}) },
		func(c *client, _ ids.ID) { c.send(cloudv1.FrameType_FRAME_TYPE_SELF, &cloudv1.SelfFrame{}) },
		func(c *client, self ids.ID) {
			c.send(cloudv1.FrameType_FRAME_TYPE_SELF, &cloudv1.SelfFrame{Ciphertext: []byte("x"), ToDeviceIds: [][]byte{self.Bytes()}})
		},
		func(c *client, _ ids.ID) {
			c.send(cloudv1.FrameType_FRAME_TYPE_SELF, &cloudv1.SelfFrame{Ciphertext: []byte("x"), FromDeviceId: ids.New().Bytes()})
		},
		func(c *client, _ ids.ID) {
			c.send(cloudv1.FrameType_FRAME_TYPE_SELF, &cloudv1.SelfFrame{Ciphertext: make([]byte, MaxSelfCiphertext+1)})
		},
	}
	for _, f := range bad {
		c, s, _ := h.connect(ids.New())
		f(c, s.DeviceID)
		c.expectError(apierr.Malformed)
		c.expectClosed()
	}
	c, _, _ := h.connect(acct)
	for tok, s := range h.auth.sessions {
		if s.DeviceID == other.DeviceID {
			c.hello(tok)
		}
	}
	c.expectError(apierr.SessionExpired)
	c.expectClosed()
}

func TestRateLimited(t *testing.T) {
	h := newHarness(t)
	c, _, _ := h.connect(ids.New())
	h.lim.deny["live_frame"] = true
	c.send(cloudv1.FrameType_FRAME_TYPE_CLOCK, &cloudv1.Clock{T0: 1})
	c.expectError(apierr.RateLimited)
	// The connection stays open.
	h.lim.deny["live_frame"] = false
	c.send(cloudv1.FrameType_FRAME_TYPE_CLOCK, &cloudv1.Clock{T0: 2})
	var k cloudv1.Clock
	c.expect(cloudv1.FrameType_FRAME_TYPE_CLOCK, &k)
}

func TestByes(t *testing.T) {
	h := newHarness(t)
	acct := ids.New()

	// The same device again supersedes the first connection.
	tok, s := h.auth.add(acct, ids.New(), time.Now().Add(time.Hour))
	first := h.dial()
	first.hello(tok)
	first.expect(cloudv1.FrameType_FRAME_TYPE_WELCOME, &cloudv1.Welcome{})
	second := h.dial()
	second.hello(tok)
	second.expect(cloudv1.FrameType_FRAME_TYPE_WELCOME, &cloudv1.Welcome{})
	first.expectBye(ReasonSuperseded)

	// Hints reach every device but the one named.
	other, so, _ := h.connect(acct)
	second.expectPeers(so.DeviceID)
	h.hub.SyncHint(acct, s.DeviceID)
	other.expect(cloudv1.FrameType_FRAME_TYPE_SYNC_HINT, &cloudv1.SyncHint{})
	h.hub.ChainHint(acct, ids.ID{}, 9)
	for _, c := range []*client{second, other} {
		var hint cloudv1.ChainHint
		c.expect(cloudv1.FrameType_FRAME_TYPE_CHAIN_HINT, &hint)
		if hint.GetSeq() != 9 {
			t.Fatalf("hint %v", &hint)
		}
	}

	// Removal, then logout of the session in force.
	h.hub.DeviceRemoved(acct, so.DeviceID)
	other.expectBye(ReasonDeviceRemoved)
	second.expectPeers()
	h.hub.LoggedOut(auth.Session{AccountID: acct, DeviceID: s.DeviceID, TokenHash: []byte("not it")})
	h.hub.LoggedOut(s)
	second.expectBye(ReasonSessionExpired)

	// A session reaching its end, unless a new hello moved it on.
	tok, _ = h.auth.add(acct, ids.New(), time.Now().Add(300*time.Millisecond))
	c := h.dial()
	c.hello(tok)
	c.expect(cloudv1.FrameType_FRAME_TYPE_WELCOME, &cloudv1.Welcome{})
	c.expectBye(ReasonSessionExpired)

	dev := ids.New()
	short, _ := h.auth.add(acct, dev, time.Now().Add(300*time.Millisecond))
	long, _ := h.auth.add(acct, dev, time.Now().Add(time.Hour))
	c = h.dial()
	c.hello(short)
	c.expect(cloudv1.FrameType_FRAME_TYPE_WELCOME, &cloudv1.Welcome{})
	c.hello(long)
	c.expect(cloudv1.FrameType_FRAME_TYPE_WELCOME, &cloudv1.Welcome{})
	time.Sleep(500 * time.Millisecond)
	c.send(cloudv1.FrameType_FRAME_TYPE_CLOCK, &cloudv1.Clock{T0: 3})
	c.expect(cloudv1.FrameType_FRAME_TYPE_CLOCK, &cloudv1.Clock{})

	// Account deletion, and shutdown with maintenance.
	d, sd, _ := h.connect(acct)
	c.expectPeers(sd.DeviceID)
	h.hub.AccountDeleted(acct)
	d.expectBye(ReasonDeviceRemoved)
	c.expectBye(ReasonDeviceRemoved)

	e, _, _ := h.connect(ids.New())
	h.hub.Shutdown()
	e.expectBye(ReasonMaintenance)
	if h.hub.Reserve() {
		t.Fatal("reserved while shutting down")
	}
}

func TestTextFramesClose(t *testing.T) {
	h := newHarness(t)
	c := h.dial()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.ws.Write(ctx, websocket.MessageText, []byte("hi")); err != nil {
		t.Fatal(err)
	}
	c.expectClosed()
}

func TestFull(t *testing.T) {
	h := newHarness(t)
	h.hub.open.Store(MaxConnections)
	defer h.hub.open.Store(0)
	if h.hub.Reserve() {
		t.Fatal("reserved past the ceiling")
	}
}

// FuzzFrames runs the decoding and checks every frame from a device goes
// through, without a network.
func FuzzFrames(f *testing.F) {
	self, _ := proto.Marshal(&cloudv1.SelfFrame{Ciphertext: []byte("x"), ToDeviceIds: [][]byte{ids.New().Bytes()}})
	frameBytes, _ := proto.Marshal(&cloudv1.LiveFrame{Type: cloudv1.FrameType_FRAME_TYPE_SELF, Body: self})
	f.Add(frameBytes)
	group, _ := proto.Marshal(&cloudv1.GroupFrame{GroupId: ids.New().Bytes(), Message: []byte("x")})
	groupBytes, _ := proto.Marshal(&cloudv1.LiveFrame{Type: cloudv1.FrameType_FRAME_TYPE_MLS, Body: group})
	f.Add(groupBytes)
	f.Add([]byte{})
	sender := ids.New()
	f.Fuzz(func(t *testing.T, b []byte) {
		var fr cloudv1.LiveFrame
		if !decode(b, &fr) {
			return
		}
		var m cloudv1.SelfFrame
		if decode(fr.GetBody(), &m) && validSelf(&m, sender) {
			if len(m.GetCiphertext()) == 0 || len(m.GetCiphertext()) > MaxSelfCiphertext || len(m.GetToDeviceIds()) > MaxRecipients {
				t.Fatal("an unbounded self frame passed")
			}
		}
		var g cloudv1.GroupFrame
		if decode(fr.GetBody(), &g) && validGroup(&g) {
			if _, err := ids.FromBytes(g.GetGroupId()); err != nil || len(g.GetMessage()) > MaxGroupMessage {
				t.Fatal("a malformed group frame passed")
			}
		}
		decode(fr.GetBody(), &cloudv1.Hello{})
		decode(fr.GetBody(), &cloudv1.Clock{})
	})
}
