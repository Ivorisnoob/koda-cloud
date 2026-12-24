// Package live is the live connection (spec/v1/live.md): one WebSocket per
// device, which devices of an account are online, hints that something
// changed, and frames routed as opaque ciphertext: self frames between an
// account's devices, mls frames between a group's. Nothing a connection
// carries is stored.
package live

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"google.golang.org/protobuf/proto"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/auth"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/limits"
	"github.com/Ivorisnoob/koda-cloud/server/internal/strictpb"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

// The bounds of spec/v1/live.md.
const (
	ProtocolVersion   = 1
	MaxFrame          = 64 << 10
	MaxConnections    = 10_000
	MaxRecipients     = 64
	MaxSelfCiphertext = 48 << 10

	helloTimeout = 10 * time.Second
	authTimeout  = 10 * time.Second
	pingInterval = 25 * time.Second
	missedPings  = 3
	writeTimeout = 10 * time.Second
	outQueue     = 64
)

// Reasons a bye gives.
const (
	ReasonSuperseded     = "superseded"
	ReasonSessionExpired = "session_expired"
	ReasonDeviceRemoved  = "device_removed"
	ReasonMaintenance    = "maintenance"
)

// Authenticator resolves a hello's token to a session.
type Authenticator interface {
	AuthenticateToken(ctx context.Context, token string) (auth.Session, error)
}

// Limits is the server's rate limiter.
type Limits interface {
	Allow(name, key string, now time.Time) (bool, time.Duration)
}

// Hub holds the server's live connections. A nil *Hub accepts every event
// and does nothing, so the API runs without one.
type Hub struct {
	auth   Authenticator
	limits Limits
	now    func() time.Time

	// open counts reservations: connections being set up and connected.
	open atomic.Int64

	mu       sync.Mutex
	accounts map[ids.ID]map[ids.ID]*conn
	closing  bool

	// MLS groups (groups.go), guarded by mu as well. regrouped counts
	// changes of membership; hosts holds the accounts that may own a room.
	groups    Groups
	members   map[ids.ID]members
	regrouped uint64
	hosts     map[ids.ID]*host
	// grace is hostGrace, shorter in tests.
	grace time.Duration
}

// New returns a hub.
func New(a Authenticator, l Limits, now func() time.Time) *Hub {
	return &Hub{
		auth: a, limits: l, now: now, accounts: map[ids.ID]map[ids.ID]*conn{},
		members: map[ids.ID]members{}, hosts: map[ids.ID]*host{}, grace: hostGrace,
	}
}

// Reserve takes a place for a new connection; false when the server holds
// MaxConnections or is shutting down. Serve gives it back.
func (h *Hub) Reserve() bool {
	h.mu.Lock()
	closing := h.closing
	h.mu.Unlock()
	if closing {
		return false
	}
	if h.open.Add(1) > MaxConnections {
		h.open.Add(-1)
		return false
	}
	return true
}

// Online reports how many devices are connected, for metrics and tests.
func (h *Hub) Online() int {
	if h == nil {
		return 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, devs := range h.accounts {
		n += len(devs)
	}
	return n
}

// out is one frame waiting to be written; close, when set, closes the
// connection with that status after it.
type out struct {
	data   []byte
	close  websocket.StatusCode
	reason string
}

type conn struct {
	h      *Hub
	ws     *websocket.Conn
	out    chan out
	cancel context.CancelFunc
	// closing is set once a frame that closes the connection is queued.
	closing atomic.Bool

	// Guarded by h.mu.
	sess   auth.Session
	joined bool
	timer  *time.Timer
	ending bool
}

// Serve upgrades the request and runs the connection until it ends. The
// caller has called Reserve.
func (h *Hub) Serve(w http.ResponseWriter, r *http.Request) {
	defer h.open.Add(-1)
	// The server's request deadlines would otherwise stay on the hijacked
	// connection and cut it after 30 seconds.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return // Accept has answered
	}
	ws.SetReadLimit(MaxFrame)
	// The request's context ends with its handler timeout; the connection
	// outlives it.
	ctx, cancel := context.WithCancel(context.WithoutCancel(r.Context()))
	c := &conn{h: h, ws: ws, out: make(chan out, outQueue), cancel: cancel}
	written := make(chan struct{})
	go func() {
		defer close(written)
		c.writeLoop(ctx)
	}()
	go c.pingLoop(ctx)
	c.readLoop(ctx)

	// The device is offline from here; a bye or error already queued is
	// still written before the connection closes.
	h.leave(c)
	if c.closing.Load() {
		select {
		case <-written:
		case <-time.After(2 * writeTimeout):
		}
	}
	cancel()
	<-written
	ws.CloseNow()
}

func (c *conn) readLoop(ctx context.Context) {
	for {
		rctx := ctx
		var stop context.CancelFunc = func() {}
		if !c.joinedNow() {
			rctx, stop = context.WithTimeout(ctx, helloTimeout)
		}
		typ, data, err := c.ws.Read(rctx)
		stop()
		if err != nil {
			return
		}
		if typ != websocket.MessageBinary {
			c.ws.Close(websocket.StatusUnsupportedData, "binary frames only")
			return
		}
		var f cloudv1.LiveFrame
		if proto.Unmarshal(data, &f) != nil {
			c.refuse(apierr.New(apierr.Malformed, "frame"))
			return
		}
		if !c.handle(ctx, &f) {
			return
		}
	}
}

func (c *conn) joinedNow() bool {
	c.h.mu.Lock()
	defer c.h.mu.Unlock()
	return c.joined
}

// handle acts on one frame; false ends the read loop.
func (c *conn) handle(ctx context.Context, f *cloudv1.LiveFrame) bool {
	if c.closing.Load() {
		return true // the close is on its way; nothing more is acted on
	}
	if f.GetType() == cloudv1.FrameType_FRAME_TYPE_HELLO {
		return c.hello(ctx, f.GetBody())
	}
	if !c.joinedNow() {
		c.refuse(apierr.New(apierr.Malformed, "hello first"))
		return false
	}
	switch f.GetType() {
	case cloudv1.FrameType_FRAME_TYPE_CLOCK:
		t1 := c.h.now().UnixMilli()
		var m cloudv1.Clock
		if !decode(f.GetBody(), &m) {
			c.refuse(apierr.New(apierr.Malformed, "clock"))
			return false
		}
		if !c.allowFrame() {
			return true
		}
		c.send(frame(cloudv1.FrameType_FRAME_TYPE_CLOCK, &cloudv1.Clock{T0: m.GetT0(), T1: t1, T2: c.h.now().UnixMilli()}))
		return true
	case cloudv1.FrameType_FRAME_TYPE_SELF:
		var m cloudv1.SelfFrame
		if !decode(f.GetBody(), &m) || !validSelf(&m, c.device()) {
			c.refuse(apierr.New(apierr.Malformed, "self"))
			return false
		}
		if !c.allowFrame() {
			return true
		}
		c.h.route(c, &m)
		return true
	case cloudv1.FrameType_FRAME_TYPE_MLS:
		var m cloudv1.GroupFrame
		if !decode(f.GetBody(), &m) || !validGroup(&m) {
			c.refuse(apierr.New(apierr.Malformed, "mls"))
			return false
		}
		if !c.allowFrame() {
			return true
		}
		c.h.routeGroup(ctx, c, &m)
		return true
	default:
		c.refuse(apierr.New(apierr.Malformed, "type"))
		return false
	}
}

// allowFrame applies live_frame; a refused frame is answered and dropped.
func (c *conn) allowFrame() bool {
	if c.h.limits == nil {
		return true
	}
	ok, wait := c.h.limits.Allow(limits.LiveFrame, c.device().String(), c.h.now())
	if !ok {
		c.send(errorFrame(apierr.RateLimit(wait)))
	}
	return ok
}

func (c *conn) device() ids.ID {
	c.h.mu.Lock()
	defer c.h.mu.Unlock()
	return c.sess.DeviceID
}

func (c *conn) hello(ctx context.Context, body []byte) bool {
	var m cloudv1.Hello
	if !decode(body, &m) || m.GetProtocolVersion() != ProtocolVersion {
		c.refuse(apierr.New(apierr.Malformed, "hello"))
		return false
	}
	actx, cancel := context.WithTimeout(ctx, authTimeout)
	s, err := c.h.auth.AuthenticateToken(actx, m.GetSessionToken())
	cancel()
	if err != nil {
		c.refuse(err)
		return false
	}
	if c.h.limits != nil {
		if ok, wait := c.h.limits.Allow(limits.Device, s.DeviceID.String(), c.h.now()); !ok {
			c.refuse(apierr.RateLimit(wait))
			return false
		}
	}
	return c.h.join(c, s)
}

// join makes s the connection's session: on the first hello it registers
// the device, superseding an older connection of it; on a later one it
// must be the same device's.
func (h *Hub) join(c *conn, s auth.Session) bool {
	h.mu.Lock()
	if c.joined && (c.sess.AccountID != s.AccountID || c.sess.DeviceID != s.DeviceID) {
		h.mu.Unlock()
		c.refuse(apierr.New(apierr.SessionExpired, "another device"))
		return false
	}
	if c.ending {
		h.mu.Unlock()
		return false
	}
	if h.closing {
		h.mu.Unlock()
		c.refuse(&apierr.Error{Code: apierr.Maintenance, RetryAfter: time.Second})
		return false
	}
	first := !c.joined
	var old *conn
	if first {
		devs := h.accounts[s.AccountID]
		if devs == nil {
			devs = map[ids.ID]*conn{}
			h.accounts[s.AccountID] = devs
		}
		old = devs[s.DeviceID]
		devs[s.DeviceID] = c
		c.joined = true
		h.hostBackLocked(s.AccountID)
	}
	c.sess = s
	if c.timer != nil {
		c.timer.Stop()
	}
	wait := time.Duration(s.ExpiresMs-h.now().UnixMilli()) * time.Millisecond
	c.timer = time.AfterFunc(max(wait, 0), func() { h.expire(c, s.TokenHash) })
	others := h.othersLocked(s.AccountID, s.DeviceID)
	c.send(frame(cloudv1.FrameType_FRAME_TYPE_WELCOME, &cloudv1.Welcome{
		DeviceId: s.DeviceID.Bytes(), ServerMs: h.now().UnixMilli(), SessionExpiresMs: s.ExpiresMs, OnlineDeviceIds: others,
	}))
	if old != nil {
		old.byeLocked(ReasonSuperseded)
	} else if first {
		h.peersLocked(s.AccountID, s.DeviceID)
	}
	h.mu.Unlock()
	return true
}

// expire ends a connection whose session in force reached its end.
func (h *Hub) expire(c *conn, tokenHash []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if bytes.Equal(c.sess.TokenHash, tokenHash) {
		c.byeLocked(ReasonSessionExpired)
	}
}

// leave removes a connection that ended.
func (h *Hub) leave(c *conn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	c.ending = true
	if c.timer != nil {
		c.timer.Stop()
	}
	h.dropLocked(c)
}

// dropLocked takes a connection out of its account's online devices and
// tells the others, if it still holds its device's place.
func (h *Hub) dropLocked(c *conn) {
	if !c.joined {
		return
	}
	devs := h.accounts[c.sess.AccountID]
	if devs[c.sess.DeviceID] != c {
		return // superseded: the newer connection holds the place
	}
	delete(devs, c.sess.DeviceID)
	if len(devs) == 0 {
		delete(h.accounts, c.sess.AccountID)
		h.hostLeftLocked(c.sess.AccountID)
		return
	}
	h.peersLocked(c.sess.AccountID, c.sess.DeviceID)
}

// othersLocked lists the account's connected devices but one, in byte order.
func (h *Hub) othersLocked(account, except ids.ID) [][]byte {
	devs := h.accounts[account]
	out := make([][]byte, 0, len(devs))
	for id := range devs {
		if id != except {
			out = append(out, id.Bytes())
		}
	}
	slices.SortFunc(out, bytes.Compare)
	return out
}

// peersLocked tells the account's devices other than changed who is online.
func (h *Hub) peersLocked(account, changed ids.ID) {
	for id, c := range h.accounts[account] {
		if id != changed {
			c.send(frame(cloudv1.FrameType_FRAME_TYPE_PEERS, &cloudv1.Peers{OnlineDeviceIds: h.othersLocked(account, id)}))
		}
	}
}

// route delivers a self frame within the sender's account.
func (h *Hub) route(from *conn, m *cloudv1.SelfFrame) {
	h.mu.Lock()
	defer h.mu.Unlock()
	acct, dev := from.sess.AccountID, from.sess.DeviceID
	data := frame(cloudv1.FrameType_FRAME_TYPE_SELF, &cloudv1.SelfFrame{Ciphertext: m.GetCiphertext(), FromDeviceId: dev.Bytes()})
	devs := h.accounts[acct]
	if len(m.GetToDeviceIds()) == 0 {
		for id, c := range devs {
			if id != dev {
				c.send(data)
			}
		}
		return
	}
	for _, b := range m.GetToDeviceIds() {
		id, _ := ids.FromBytes(b) // validSelf checked the length
		if c := devs[id]; c != nil {
			c.send(data)
		}
	}
}

// validSelf checks a self frame as a device sends it.
func validSelf(m *cloudv1.SelfFrame, sender ids.ID) bool {
	n := len(m.GetCiphertext())
	if n == 0 || n > MaxSelfCiphertext || len(m.GetFromDeviceId()) != 0 || len(m.GetToDeviceIds()) > MaxRecipients {
		return false
	}
	seen := make(map[ids.ID]bool, len(m.GetToDeviceIds()))
	for _, b := range m.GetToDeviceIds() {
		id, err := ids.FromBytes(b)
		if err != nil || id == sender || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

// SyncHint tells the account's connected devices but one that new ops wait.
func (h *Hub) SyncHint(account, except ids.ID) {
	h.toAccount(account, except, frame(cloudv1.FrameType_FRAME_TYPE_SYNC_HINT, &cloudv1.SyncHint{}))
}

// ChainHint tells the account's connected devices but one that link seq
// was stored. except may be the zero id when no device of the account
// appended it.
func (h *Hub) ChainHint(account, except ids.ID, seq uint64) {
	h.toAccount(account, except, frame(cloudv1.FrameType_FRAME_TYPE_CHAIN_HINT, &cloudv1.ChainHint{Seq: seq}))
}

func (h *Hub) toAccount(account, except ids.ID, data []byte) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, c := range h.accounts[account] {
		if id != except {
			c.send(data)
		}
	}
}

// DeviceRemoved ends a removed device's connection.
func (h *Hub) DeviceRemoved(account, device ids.ID) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if c := h.accounts[account][device]; c != nil {
		c.byeLocked(ReasonDeviceRemoved)
	}
}

// AccountDeleted ends every connection of a deleted account.
func (h *Hub) AccountDeleted(account ids.ID) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	// Out of the hub first, so no device hears the others leave.
	devs := h.accounts[account]
	delete(h.accounts, account)
	h.forgetHostLocked(account)
	for _, c := range devs {
		c.byeLocked(ReasonDeviceRemoved)
	}
}

// LoggedOut ends the connection whose session in force was logged out.
func (h *Hub) LoggedOut(s auth.Session) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if c := h.accounts[s.AccountID][s.DeviceID]; c != nil && bytes.Equal(c.sess.TokenHash, s.TokenHash) {
		c.byeLocked(ReasonSessionExpired)
	}
}

// Shutdown refuses new connections and ends every one with a maintenance
// bye. It returns once the byes are queued; their connections close as
// they are written.
func (h *Hub) Shutdown() {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closing = true
	for id := range h.hosts {
		h.forgetHostLocked(id)
	}
	all := h.accounts
	h.accounts = map[ids.ID]map[ids.ID]*conn{}
	for _, devs := range all {
		for _, c := range devs {
			c.byeLocked(ReasonMaintenance)
		}
	}
}

// Wait returns once every connection has ended, or ctx ends.
func (h *Hub) Wait(ctx context.Context) {
	if h == nil {
		return
	}
	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	for h.open.Load() > 0 {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// byeLocked queues a bye and the close after it. Called with h.mu held.
func (c *conn) byeLocked(reason string) {
	if c.ending {
		return
	}
	c.ending = true
	if c.timer != nil {
		c.timer.Stop()
	}
	// The device is offline from the moment it is told to go, not once the
	// close handshake finishes.
	h := c.h
	h.dropLocked(c)
	c.push(out{data: frame(cloudv1.FrameType_FRAME_TYPE_BYE, &cloudv1.Bye{Reason: reason}), close: websocket.StatusNormalClosure, reason: reason})
}

// refuse answers with an error frame and closes with 1008.
func (c *conn) refuse(err error) {
	c.push(out{data: errorFrame(err), close: websocket.StatusPolicyViolation, reason: "refused"})
}

// send queues a frame. It never blocks: a connection whose queue is full
// is too far behind and is ended.
func (c *conn) send(data []byte) { c.push(out{data: data}) }

func (c *conn) push(o out) {
	if o.close != 0 && !c.closing.CompareAndSwap(false, true) {
		return // already closing
	}
	select {
	case c.out <- o:
	default:
		c.cancel()
	}
}

func (c *conn) writeLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case o := <-c.out:
			wctx, cancel := context.WithTimeout(ctx, writeTimeout)
			err := c.ws.Write(wctx, websocket.MessageBinary, o.data)
			cancel()
			if err != nil {
				c.cancel()
				return
			}
			if o.close != 0 {
				c.ws.Close(o.close, o.reason)
				c.cancel()
				return
			}
		}
	}
}

// pingLoop pings every pingInterval and ends a connection that answered
// none of the last missedPings.
func (c *conn) pingLoop(ctx context.Context) {
	t := time.NewTicker(pingInterval)
	defer t.Stop()
	missed := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			pctx, cancel := context.WithTimeout(ctx, pingInterval)
			err := c.ws.Ping(pctx)
			cancel()
			if err == nil {
				missed = 0
				continue
			}
			if missed++; missed >= missedPings || ctx.Err() != nil {
				c.cancel()
				return
			}
		}
	}
}

var unmarshal = proto.UnmarshalOptions{RecursionLimit: strictpb.MaxDepth}

func decode(b []byte, m proto.Message) bool { return unmarshal.Unmarshal(b, m) == nil }

func frame(t cloudv1.FrameType, body proto.Message) []byte {
	b, err := proto.Marshal(body)
	if err != nil {
		panic(err) // our own messages always marshal
	}
	f, err := proto.Marshal(&cloudv1.LiveFrame{Type: t, Body: b})
	if err != nil {
		panic(err)
	}
	return f
}

// errorFrame turns an error into an error frame. Errors that are not the
// API's are internal: their text stays in the server.
func errorFrame(err error) []byte {
	e := &cloudv1.Error{Code: string(apierr.Internal)}
	var ae *apierr.Error
	if errors.As(err, &ae) {
		e.Code = string(ae.Code)
		e.Limit = ae.Limit
		if ae.Code == apierr.RateLimited || ae.Code == apierr.Maintenance {
			e.RetryAfterMs = max(ae.RetryAfter.Milliseconds(), 1)
		}
	}
	return frame(cloudv1.FrameType_FRAME_TYPE_ERROR, &cloudv1.ErrorFrame{Error: e})
}
