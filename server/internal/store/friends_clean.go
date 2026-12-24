package store

import (
	"context"

	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
)

const (
	hourMs = 60 * 60 * 1000

	// MailLifeMs is how long mail waits for a device.
	MailLifeMs = 30 * dayMs
	// sentLetterMs is how long a letter's id is kept to recognise a retry.
	// Receivers drop repeats themselves.
	sentLetterMs = 2 * dayMs
	// unusedBodyMs keeps the deletion of unused bodies away from ones being
	// written.
	unusedBodyMs = hourMs

	cleanPage = 200
)

// idleGroupMs is how long a group of each kind lasts with no commit and no
// kept message. A room is over when its host is gone, so one this old was
// forgotten on a connected device. An activity group is made again when its
// owner next shares. A playlist is something people keep, and members drop
// their copy with its group, so it goes only when no one can still want it.
var idleGroupMs = map[GroupKind]int64{
	GroupRoom:     7 * dayMs,
	GroupActivity: 90 * dayMs,
	GroupPlaylist: 3 * 365 * dayMs,
}

// FriendsCleanup counts what CleanFriends deleted.
type FriendsCleanup struct {
	Invites, Usernames, Requests, Letters, KeyPackages, Bodies int64
	// Queues is how many devices lost old mail, Groups how many ended.
	Queues, Groups int
}

// CleanFriends deletes expired invites, requests and username holds, old
// mail, stale key packages and idle groups. Reads check for themselves
// whatever must not outlive its time, so nothing depends on when it runs.
func (d *DB) CleanFriends(ctx context.Context, nowMs int64) (c FriendsCleanup, err error) {
	q := d.b.q()
	if c.Invites, err = q.deleteExpiredInvites(ctx, nowMs); err != nil {
		return c, err
	}
	if c.Usernames, err = q.deleteExpiredUsernames(ctx, nowMs); err != nil {
		return c, err
	}
	if c.Requests, err = q.deleteOldFriendRequests(ctx, nowMs-RequestLifeMs); err != nil {
		return c, err
	}
	if c.Letters, err = q.deleteOldSentLetters(ctx, nowMs-sentLetterMs); err != nil {
		return c, err
	}
	if c.KeyPackages, err = q.deleteOldKeyPackages(ctx, nowMs-KeyPackageLifeMs, nowMs-takenKeyPackageMs); err != nil {
		return c, err
	}
	for _, kind := range []GroupKind{GroupRoom, GroupActivity, GroupPlaylist} {
		n, err := d.endIdleGroups(ctx, kind, nowMs)
		c.Groups += n
		if err != nil {
			return c, err
		}
	}
	if c.Queues, err = d.deleteOldMail(ctx, nowMs-MailLifeMs); err != nil {
		return c, err
	}
	c.Bodies, err = q.deleteUnusedMailBodies(ctx, nowMs-unusedBodyMs)
	return c, err
}

func (d *DB) endIdleGroups(ctx context.Context, kind GroupKind, nowMs int64) (int, error) {
	cutoff := nowMs - idleGroupMs[kind]
	ended := 0
	for {
		rows, err := d.b.q().listIdleGroupIDs(ctx, int64(kind), cutoff, cleanPage)
		if err != nil {
			return ended, err
		}
		if err := d.endGroups(ctx, rows, nowMs, func(g *lockedGroup) bool { return g.activeMs <= cutoff }); err != nil {
			return ended, err
		}
		ended += len(rows)
		if len(rows) < cleanPage {
			return ended, nil
		}
	}
}

// deleteOldMail deletes mail received by a time, one device at a time.
func (d *DB) deleteOldMail(ctx context.Context, receivedMs int64) (int, error) {
	devices := 0
	for {
		rows, err := d.b.q().listOldMail(ctx, receivedMs, cleanPage)
		if err != nil {
			return devices, err
		}
		for _, r := range rows {
			dev, err := ids.FromBytes(r.DeviceID)
			if err != nil {
				return devices, err
			}
			if err := d.dropMail(ctx, dev, r.ToN); err != nil {
				return devices, err
			}
			devices++
		}
		if len(rows) < cleanPage {
			return devices, nil
		}
	}
}
