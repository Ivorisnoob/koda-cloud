package live

import (
	"context"
	"log/slog"
	"time"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/store"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

const (
	// MaxGroupMessage bounds the MLS message in an mls frame.
	MaxGroupMessage = 48 << 10

	// hostGrace is how long a room outlives its owner's last connection
	// (spec/v1/friends.md, "Rooms").
	hostGrace = 2 * time.Minute

	// Members are read once and kept while frames flow. A change made by
	// this process clears them; membersLife bounds how long one made by
	// another, such as the admin console, goes unseen.
	maxCachedGroups = 10_000
	membersLife     = 30 * time.Second

	storeTimeout = 10 * time.Second
)

// Groups is what the hub asks of the store about MLS groups.
type Groups interface {
	GroupMembers(ctx context.Context, id ids.ID) ([]store.DeviceRef, error)
	RoomOwners(ctx context.Context) ([]ids.ID, error)
	EndRooms(ctx context.Context, owner ids.ID, nowMs int64) error
}

// members are the devices of one group.
type members struct {
	devices []store.DeviceRef
	until   time.Time
}

// host is an account that may own a room. timer runs while none of its
// devices is connected.
type host struct{ timer *time.Timer }

// UseGroups lets devices send mls frames to the groups in g, and ends the
// rooms whose owner is gone, those a restart left behind included. Call it
// before the hub serves.
func (h *Hub) UseGroups(ctx context.Context, g Groups) error {
	owners, err := g.RoomOwners(ctx)
	if err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.groups = g
	for _, id := range owners {
		h.hostLocked(id)
	}
	return nil
}

// Changed tells connected devices what a transaction did: mail_hint to those
// it mailed, friends_hint to the accounts it concerns.
func (h *Hub) Changed(c store.Change) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(c.Groups) > 0 {
		h.regrouped++
		for _, id := range c.Groups {
			delete(h.members, id)
		}
	}
	for _, id := range c.Hosts {
		h.hostLocked(id)
	}
	if len(c.Mail) > 0 {
		hint := frame(cloudv1.FrameType_FRAME_TYPE_MAIL_HINT, &cloudv1.MailHint{})
		for _, to := range c.Mail {
			if conn := h.accounts[to.Account][to.Device]; conn != nil {
				conn.send(hint)
			}
		}
	}
	if len(c.Friends) > 0 {
		hint := frame(cloudv1.FrameType_FRAME_TYPE_FRIENDS_HINT, &cloudv1.FriendsHint{})
		told := make(map[ids.ID]bool, len(c.Friends))
		for _, acct := range c.Friends {
			if told[acct] {
				continue
			}
			told[acct] = true
			for id, conn := range h.accounts[acct] {
				if id != c.By {
					conn.send(hint)
				}
			}
		}
	}
}

// validGroup checks an mls frame as a device sends it.
func validGroup(m *cloudv1.GroupFrame) bool {
	n := len(m.GetMessage())
	return len(m.GetGroupId()) == ids.Size && n > 0 && n <= MaxGroupMessage && len(m.GetFromDeviceId()) == 0
}

// routeGroup delivers an mls frame to the group's other connected devices.
// The store is asked without h.mu held.
func (h *Hub) routeGroup(ctx context.Context, from *conn, m *cloudv1.GroupFrame) {
	id, _ := ids.FromBytes(m.GetGroupId()) // validGroup checked the length
	devices, err := h.membersOf(ctx, id)
	if err != nil {
		if ctx.Err() == nil {
			slog.Error("group members", "error", err.Error())
		}
		from.send(errorFrame(err))
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	me := store.DeviceRef{Account: from.sess.AccountID, Device: from.sess.DeviceID}
	member := false
	for _, d := range devices {
		member = member || d == me
	}
	if !member {
		from.send(errorFrame(apierr.New(apierr.NotAMember, "mls")))
		return
	}
	data := frame(cloudv1.FrameType_FRAME_TYPE_MLS, &cloudv1.GroupFrame{GroupId: id.Bytes(), Message: m.GetMessage(), FromDeviceId: me.Device.Bytes()})
	for _, d := range devices {
		if c := h.accounts[d.Account][d.Device]; c != nil && d != me {
			c.send(data)
		}
	}
}

// membersOf returns a group's devices, none when there is no such group.
func (h *Hub) membersOf(ctx context.Context, id ids.ID) ([]store.DeviceRef, error) {
	now := h.now()
	h.mu.Lock()
	groups, seen := h.groups, h.regrouped
	m, ok := h.members[id]
	h.mu.Unlock()
	if ok && now.Before(m.until) {
		return m.devices, nil
	}
	if groups == nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	devices, err := groups.GroupMembers(ctx, id)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	// What was read may be older than a change made meanwhile. It serves
	// this frame, as if the frame had come first, but is not kept.
	if h.regrouped == seen {
		if len(h.members) >= maxCachedGroups {
			clear(h.members)
		}
		h.members[id] = members{devices: devices, until: now.Add(membersLife)}
	}
	return devices, nil
}

// hostLocked notes that an account owns a room, and starts its grace period
// when it is not connected.
func (h *Hub) hostLocked(id ids.ID) {
	if h.hosts[id] == nil {
		h.hosts[id] = &host{}
	}
	if len(h.accounts[id]) == 0 && h.hosts[id].timer == nil {
		h.hostLeftLocked(id)
	}
}

// hostLeftLocked starts the grace period of a host whose last device left.
func (h *Hub) hostLeftLocked(id ids.ID) {
	if h.hosts[id] == nil || h.closing {
		return
	}
	e := &host{}
	e.timer = time.AfterFunc(h.grace, func() { h.hostGone(id, e) })
	h.hosts[id] = e
}

// hostBackLocked ends the grace period of a host that connected. The new
// entry makes a timer that has just fired find itself out of date.
func (h *Hub) hostBackLocked(id ids.ID) {
	if e := h.hosts[id]; e != nil && e.timer != nil {
		e.timer.Stop()
		h.hosts[id] = &host{}
	}
}

func (h *Hub) forgetHostLocked(id ids.ID) {
	if e := h.hosts[id]; e != nil && e.timer != nil {
		e.timer.Stop()
	}
	delete(h.hosts, id)
}

// hostGone ends the rooms of a host that stayed away. When that fails it is
// tried again after another grace period.
func (h *Hub) hostGone(id ids.ID, e *host) {
	h.mu.Lock()
	if h.hosts[id] != e || h.closing {
		h.mu.Unlock()
		return
	}
	delete(h.hosts, id)
	groups := h.groups
	h.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	if err := groups.EndRooms(ctx, id, h.now().UnixMilli()); err != nil {
		slog.Warn("ending rooms", "error", err.Error())
		h.mu.Lock()
		h.hostLocked(id)
		h.mu.Unlock()
	}
}
