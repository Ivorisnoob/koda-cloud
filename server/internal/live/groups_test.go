package live

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/auth"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/store"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

// fakeGroups is a store of groups. during, when set, runs inside each
// lookup of members, after they were read.
type fakeGroups struct {
	mu      sync.Mutex
	members map[ids.ID][]store.DeviceRef
	owners  []ids.ID
	reads   int
	during  func()
	fail    int
	ended   chan ids.ID
}

func (g *fakeGroups) GroupMembers(_ context.Context, id ids.ID) ([]store.DeviceRef, error) {
	g.mu.Lock()
	g.reads++
	out, during := g.members[id], g.during
	g.mu.Unlock()
	if during != nil {
		during()
	}
	return out, nil
}

func (g *fakeGroups) RoomOwners(context.Context) ([]ids.ID, error) { return g.owners, nil }

func (g *fakeGroups) EndRooms(_ context.Context, owner ids.ID, _ int64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.fail > 0 {
		g.fail--
		return errors.New("database gone")
	}
	g.ended <- owner
	return nil
}

func (g *fakeGroups) set(id ids.ID, members ...auth.Session) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.members[id] = nil
	for _, s := range members {
		g.members[id] = append(g.members[id], store.DeviceRef{Account: s.AccountID, Device: s.DeviceID})
	}
}

func (h *harness) groups(owners ...ids.ID) *fakeGroups {
	h.t.Helper()
	g := &fakeGroups{members: map[ids.ID][]store.DeviceRef{}, owners: owners, ended: make(chan ids.ID, 8)}
	if err := h.hub.UseGroups(context.Background(), g); err != nil {
		h.t.Fatal(err)
	}
	return g
}

func TestGroupFrames(t *testing.T) {
	h := newHarness(t)
	g := h.groups()
	a, sa, _ := h.connect(ids.New())
	b, sb, _ := h.connect(ids.New())
	c, _, _ := h.connect(ids.New())
	id := ids.New()
	g.set(id, sa, sb)
	send := func(from *client, text string) {
		from.send(cloudv1.FrameType_FRAME_TYPE_MLS, &cloudv1.GroupFrame{GroupId: id.Bytes(), Message: []byte(text)})
	}
	gets := func(c *client, from auth.Session, text string) {
		t.Helper()
		var m cloudv1.GroupFrame
		c.expect(cloudv1.FrameType_FRAME_TYPE_MLS, &m)
		if string(m.GetMessage()) != text || !bytes.Equal(m.GetFromDeviceId(), from.DeviceID[:]) || !bytes.Equal(m.GetGroupId(), id[:]) {
			t.Fatalf("got %v, want %q", &m, text)
		}
	}
	send(a, "one")
	gets(b, sa, "one")
	send(b, "two")
	gets(a, sb, "two")
	if g.reads != 1 {
		t.Fatalf("members read %d times", g.reads)
	}

	// A stranger is refused and stays connected; nothing reaches the group.
	send(c, "intruder")
	c.expectError(apierr.NotAMember)
	send(c, "again")
	c.expectError(apierr.NotAMember)
	send(a, "three")
	gets(b, sa, "three")

	// A change of members counts from the frame after it.
	g.set(id, sa)
	h.hub.Changed(store.Change{Groups: []ids.ID{id}})
	send(b, "after leaving")
	b.expectError(apierr.NotAMember)

	// A lookup that a change overtook is not kept.
	g.set(id, sa, sb)
	h.hub.Changed(store.Change{Groups: []ids.ID{id}})
	g.mu.Lock()
	g.during = func() {
		g.mu.Lock()
		g.during = nil
		g.mu.Unlock()
		g.set(id, sa)
		h.hub.Changed(store.Change{Groups: []ids.ID{id}})
	}
	g.mu.Unlock()
	send(b, "in flight")
	gets(a, sb, "in flight")
	send(b, "too late")
	b.expectError(apierr.NotAMember)

	h.lim.deny["live_frame"] = true
	send(a, "too many")
	a.expectError(apierr.RateLimited)
}

func TestGroupFramesMalformed(t *testing.T) {
	h := newHarness(t)
	h.groups()
	id := ids.New().Bytes()
	for name, m := range map[string]*cloudv1.GroupFrame{
		"a short group id": {GroupId: id[:8], Message: []byte("x")},
		"no message":       {GroupId: id},
		"a long message":   {GroupId: id, Message: []byte(strings.Repeat("x", MaxGroupMessage+1))},
		"a sender":         {GroupId: id, Message: []byte("x"), FromDeviceId: id},
	} {
		c, _, _ := h.connect(ids.New())
		c.send(cloudv1.FrameType_FRAME_TYPE_MLS, m)
		t.Log("a frame with", name)
		c.expectError(apierr.Malformed)
		c.expectClosed()
	}
}

func TestChangeHints(t *testing.T) {
	h := newHarness(t)
	acct := ids.New()
	a, sa, _ := h.connect(acct)
	b, _, _ := h.connect(acct)
	a.expect(cloudv1.FrameType_FRAME_TYPE_PEERS, &cloudv1.Peers{})

	// Mail is for one device, friends for the whole account but the device
	// that made the change, once however often the account is named.
	h.hub.Changed(store.Change{
		By:      sa.DeviceID,
		Mail:    []store.DeviceRef{{Account: acct, Device: sa.DeviceID}, {Account: ids.New(), Device: ids.New()}},
		Friends: []ids.ID{acct, ids.New(), acct},
	})
	h.hub.SyncHint(acct, ids.ID{})
	a.expect(cloudv1.FrameType_FRAME_TYPE_MAIL_HINT, &cloudv1.MailHint{})
	a.expect(cloudv1.FrameType_FRAME_TYPE_SYNC_HINT, &cloudv1.SyncHint{})
	b.expect(cloudv1.FrameType_FRAME_TYPE_FRIENDS_HINT, &cloudv1.FriendsHint{})
	b.expect(cloudv1.FrameType_FRAME_TYPE_SYNC_HINT, &cloudv1.SyncHint{})

	var none *Hub
	none.Changed(store.Change{Friends: []ids.ID{acct}})
}

// A room outlives its owner's last connection by the grace period, and no
// longer.
func TestRoomsEndWithTheirHost(t *testing.T) {
	h := newHarness(t)
	h.hub.grace = 150 * time.Millisecond
	left := ids.New() // had a room when the server stopped
	g := h.groups(left)
	ends := func(who ids.ID) {
		t.Helper()
		select {
		case got := <-g.ended:
			if got != who {
				t.Fatalf("ended the rooms of %s, want %s", got, who)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the rooms did not end")
		}
	}
	quiet := func() {
		t.Helper()
		select {
		case got := <-g.ended:
			t.Fatalf("ended the rooms of %s", got)
		case <-time.After(3 * h.hub.grace):
		}
	}
	ends(left)

	host := ids.New()
	c, s, _ := h.connect(host)
	h.hub.Changed(store.Change{Hosts: []ids.ID{host}})
	quiet()

	// Back within the grace period, the room goes on.
	c.ws.CloseNow()
	for h.hub.Online() > 0 {
		time.Sleep(5 * time.Millisecond)
	}
	tok, _ := h.auth.add(host, s.DeviceID, time.Now().Add(time.Hour))
	c = h.dial()
	c.hello(tok)
	c.expect(cloudv1.FrameType_FRAME_TYPE_WELCOME, &cloudv1.Welcome{})
	quiet()

	// Gone for good, it ends, also when the first try fails.
	g.mu.Lock()
	g.fail = 1
	g.mu.Unlock()
	c.ws.CloseNow()
	ends(host)

	// An account that owns no room costs nothing when it leaves.
	other, _, _ := h.connect(ids.New())
	other.ws.CloseNow()
	quiet()
}
