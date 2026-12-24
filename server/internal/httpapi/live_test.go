package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"google.golang.org/protobuf/proto"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/chain/chaintest"
	"github.com/Ivorisnoob/koda-cloud/server/internal/live"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

type liveClient struct {
	t  *testing.T
	ws *websocket.Conn
}

// liveServer serves the env's API with the server's own short request
// deadlines, so a connection that kept them would die within a second.
func liveServer(t *testing.T) (*env, string) {
	t.Helper()
	var hub *live.Hub
	e := newEnv(t, func(d *Deps) {
		hub = live.New(d.Auth, d.Limits, time.Now)
		d.Live = hub
	})
	e.db.Watch(hub.Changed)
	if err := hub.UseGroups(context.Background(), e.db); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(e.h)
	srv.Config.ReadTimeout = time.Second
	srv.Config.WriteTimeout = time.Second
	srv.Start()
	t.Cleanup(func() {
		hub.Shutdown()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		hub.Wait(ctx)
		srv.Close()
	})
	return e, "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1/live"
}

func dialLive(t *testing.T, url, token string) *liveClient {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ws.CloseNow() })
	c := &liveClient{t: t, ws: ws}
	c.send(cloudv1.FrameType_FRAME_TYPE_HELLO, &cloudv1.Hello{SessionToken: token, ProtocolVersion: live.ProtocolVersion})
	c.expect(cloudv1.FrameType_FRAME_TYPE_WELCOME, &cloudv1.Welcome{})
	return c
}

func (c *liveClient) send(t cloudv1.FrameType, body proto.Message) {
	c.t.Helper()
	b, _ := proto.Marshal(body)
	f, _ := proto.Marshal(&cloudv1.LiveFrame{Type: t, Body: b})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.ws.Write(ctx, websocket.MessageBinary, f); err != nil {
		c.t.Fatal(err)
	}
}

func (c *liveClient) expect(t cloudv1.FrameType, body proto.Message) {
	c.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, data, err := c.ws.Read(ctx)
	if err != nil {
		c.t.Fatalf("waiting for %v: %v", t, err)
	}
	var f cloudv1.LiveFrame
	if err := proto.Unmarshal(data, &f); err != nil || f.GetType() != t {
		c.t.Fatalf("got %v (%v), want %v", f.GetType(), err, t)
	}
	if err := proto.Unmarshal(f.GetBody(), body); err != nil {
		c.t.Fatal(err)
	}
}

func (c *liveClient) expectBye(reason string) {
	c.t.Helper()
	var b cloudv1.Bye
	c.expect(cloudv1.FrameType_FRAME_TYPE_BYE, &b)
	if b.GetReason() != reason {
		c.t.Fatalf("bye %q, want %q", b.GetReason(), reason)
	}
}

func TestLive(t *testing.T) {
	e, url := liveServer(t)
	acct, first := e.createAccount("live")
	tok1, _ := e.login(acct, first)
	second := chaintest.NewDevice("live/second")
	want(t, e.call("POST", "/v1/chain", tok1, &cloudv1.AppendChainRequest{Link: acct.Add(second)}, nil), 200, "")
	tok2, _ := e.login(acct, second)

	a := dialLive(t, url, tok1)
	b := dialLive(t, url, tok2)
	a.expect(cloudv1.FrameType_FRAME_TYPE_PEERS, &cloudv1.Peers{})

	// The connection outlives the server's request deadlines.
	time.Sleep(1500 * time.Millisecond)
	a.send(cloudv1.FrameType_FRAME_TYPE_SELF, &cloudv1.SelfFrame{Ciphertext: []byte("sealed")})
	var m cloudv1.SelfFrame
	b.expect(cloudv1.FrameType_FRAME_TYPE_SELF, &m)
	if string(m.GetCiphertext()) != "sealed" || string(m.GetFromDeviceId()) != string(first.ID.Bytes()) {
		t.Fatalf("delivered %v", &m)
	}

	// A push from one device hints the other.
	want(t, e.call("POST", "/v1/sync/push", tok2, ops("likes", 1, "x"), nil), 200, "")
	a.expect(cloudv1.FrameType_FRAME_TYPE_SYNC_HINT, &cloudv1.SyncHint{})

	// A new link hints every device but its submitter.
	third := chaintest.NewDevice("live/third")
	want(t, e.call("POST", "/v1/chain", tok1, &cloudv1.AppendChainRequest{Link: acct.Add(third)}, nil), 200, "")
	var hint cloudv1.ChainHint
	b.expect(cloudv1.FrameType_FRAME_TYPE_CHAIN_HINT, &hint)
	if hint.GetSeq() != 2 {
		t.Fatalf("hint %v", &hint)
	}

	// Removing a device ends its connection; the others hear of the link
	// and that it left.
	rm := acct.Remove(second)
	kept := []*cloudv1.KeyUpdate{{DeviceId: first.ID.Bytes(), Sealed: []byte("k")}, {DeviceId: third.ID.Bytes(), Sealed: []byte("k")}}
	want(t, e.call("POST", "/v1/chain", tok1, &cloudv1.AppendChainRequest{Link: rm, WrappedRecoveryBundle: chaintest.Bundle(rm), KeyUpdates: kept}, nil), 200, "")
	b.expectBye(live.ReasonDeviceRemoved)
	a.expect(cloudv1.FrameType_FRAME_TYPE_PEERS, &cloudv1.Peers{})

	// Logging out ends the connection of that session.
	want(t, e.call("POST", "/v1/auth/logout", tok1, nil, nil), 204, "")
	a.expectBye(live.ReasonSessionExpired)

	// A logged-out token cannot connect.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	c := &liveClient{t: t, ws: ws}
	c.send(cloudv1.FrameType_FRAME_TYPE_HELLO, &cloudv1.Hello{SessionToken: tok1, ProtocolVersion: live.ProtocolVersion})
	var ef cloudv1.ErrorFrame
	c.expect(cloudv1.FrameType_FRAME_TYPE_ERROR, &ef)
	if ef.GetError().GetCode() != string(apierr.SessionExpired) {
		t.Fatalf("error %v", &ef)
	}
}

func TestLiveRefusesOtherOrigins(t *testing.T) {
	_, url := liveServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, r, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: http.Header{"Origin": {"https://evil.example"}}})
	if err == nil || r == nil || r.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin upgrade: %v %v", r, err)
	}
}

func TestLiveWithoutHub(t *testing.T) {
	e := newEnv(t)
	want(t, e.do("GET", "/v1/live", nil, nil), 404, apierr.NotFound)
}
