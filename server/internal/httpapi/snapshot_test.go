package httpapi

import (
	"strconv"
	"strings"
	"testing"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/chain/chaintest"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/limits"
	"github.com/Ivorisnoob/koda-cloud/server/internal/syncstore"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

func idText(b []byte) string {
	id, _ := ids.FromBytes(b)
	return id.String()
}

func partPath(id []byte, n int) string {
	return "/v1/sync/snapshots/" + idText(id) + "/parts/" + strconv.Itoa(n)
}

func TestSnapshotFlow(t *testing.T) {
	e := newEnv(t)
	acct, first := e.createAccount("snapshots")
	tok1, _ := e.login(acct, first)
	second := chaintest.NewDevice("snapshots/second")
	want(t, e.call("POST", "/v1/chain", tok1, &cloudv1.AppendChainRequest{Link: acct.Add(second)}, nil), 200, "")
	tok2, _ := e.login(acct, second)
	want(t, e.call("POST", "/v1/sync/push", tok1, ops("likes", 1, "a", "b"), nil), 200, "")

	part1 := strings.Repeat("p", syncstore.PartSize)
	var cr cloudv1.CreateSnapshotResponse
	want(t, e.call("POST", "/v1/sync/snapshots", tok1, &cloudv1.CreateSnapshotRequest{
		Collection: "likes", Heads: []*cloudv1.FeedHead{{DeviceId: first.ID.Bytes(), Seq: 2}},
		Size: uint64(len(part1)) + 3, Parts: 2,
	}, &cr), 201, "")
	if len(cr.SnapshotId) != 16 || cr.ExpiresMs == 0 {
		t.Fatalf("create %v", &cr)
	}
	var pr cloudv1.PutSnapshotPartResponse
	want(t, e.call("PUT", partPath(cr.SnapshotId, 1), tok1, &cloudv1.SnapshotPart{Data: []byte(part1)}, &pr), 200, "")
	if pr.Complete {
		t.Fatal("complete after part 1")
	}
	// Nobody can read it, nor anyone else write it, until it is done.
	want(t, e.call("GET", partPath(cr.SnapshotId, 1), tok2, nil, nil), 404, apierr.NotFound)
	want(t, e.call("PUT", partPath(cr.SnapshotId, 2), tok2, &cloudv1.SnapshotPart{Data: []byte("end")}, nil), 404, apierr.NotFound)
	want(t, e.call("PUT", partPath(cr.SnapshotId, 2), tok1, &cloudv1.SnapshotPart{Data: []byte("end")}, &pr), 200, "")
	if !pr.Complete {
		t.Fatal("not complete after the last part")
	}

	var ls cloudv1.ListSnapshotsResponse
	want(t, e.call("GET", "/v1/sync/snapshots?collection=likes", tok2, nil, &ls), 200, "")
	if len(ls.Snapshots) != 1 || ls.Snapshots[0].Parts != 2 || len(ls.Snapshots[0].Heads) != 1 || ls.Snapshots[0].Heads[0].Collection != "likes" {
		t.Fatalf("list %v", &ls)
	}
	var got cloudv1.SnapshotPart
	want(t, e.call("GET", partPath(cr.SnapshotId, 2), tok2, nil, &got), 200, "")
	if string(got.Data) != "end" {
		t.Fatalf("part 2 %q", got.Data)
	}

	// Once the second device acknowledges, the ops the snapshot covers go.
	ack := &cloudv1.AckRequest{Heads: []*cloudv1.FeedHead{{DeviceId: first.ID.Bytes(), Collection: "likes", Seq: 2}}}
	want(t, e.call("POST", "/v1/sync/ack", tok2, ack, nil), 204, "")
	var pull cloudv1.PullResponse
	want(t, e.call("GET", "/v1/sync/pull", tok2, nil, &pull), 200, "")
	if len(pull.Ops) != 0 {
		t.Fatalf("covered ops still served: %v", &pull)
	}
	var info cloudv1.AccountInfo
	want(t, e.call("GET", "/v1/account", tok1, nil, &info), 200, "")
	if info.Usage.GetSyncBytes() != uint64(len(part1))+3 {
		t.Fatalf("usage %d", info.Usage.GetSyncBytes())
	}
}

func TestSnapshotRefusals(t *testing.T) {
	e := newEnv(t, noLimits)
	acct, first := e.createAccount("snapshot-refusals")
	tok, _ := e.login(acct, first)
	for name, req := range map[string]*cloudv1.CreateSnapshotRequest{
		"collection":  {Collection: "nope", Size: 1, Parts: 1},
		"no size":     {Collection: "likes", Parts: 1},
		"no parts":    {Collection: "likes", Size: 1},
		"too big":     {Collection: "likes", Size: syncstore.MaxSnapshot + 1, Parts: syncstore.MaxSnapshotParts},
		"parts small": {Collection: "likes", Size: syncstore.PartSize + 1, Parts: 1},
		"parts many":  {Collection: "likes", Size: 2, Parts: 3},
		"bad head":    {Collection: "likes", Size: 1, Parts: 1, Heads: []*cloudv1.FeedHead{{DeviceId: []byte{1}, Seq: 1}}},
		"no feed":     {Collection: "likes", Size: 1, Parts: 1, Heads: []*cloudv1.FeedHead{{DeviceId: first.ID.Bytes(), Seq: 1}}},
	} {
		r := e.call("POST", "/v1/sync/snapshots", tok, req, nil)
		if r.code != 400 || r.errCode() != apierr.Malformed {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}
	stale := &cloudv1.CreateSnapshotRequest{Collection: "likes", Size: 1, Parts: 1, Epoch: 3}
	want(t, e.call("POST", "/v1/sync/snapshots", tok, stale, nil), 400, apierr.StaleEpoch)

	var cr cloudv1.CreateSnapshotResponse
	want(t, e.call("POST", "/v1/sync/snapshots", tok, &cloudv1.CreateSnapshotRequest{Collection: "likes", Size: 2, Parts: 1}, &cr), 201, "")
	want(t, e.call("PUT", partPath(cr.SnapshotId, 1), tok, &cloudv1.SnapshotPart{Data: []byte("abc")}, nil), 400, apierr.Malformed)
	want(t, e.call("PUT", partPath(cr.SnapshotId, 1), tok, &cloudv1.SnapshotPart{}, nil), 400, apierr.Malformed)
	want(t, e.call("PUT", partPath(cr.SnapshotId, 2), tok, &cloudv1.SnapshotPart{Data: []byte("ab")}, nil), 409, apierr.SequenceConflict)
	base := "/v1/sync/snapshots/" + idText(cr.SnapshotId) + "/parts/"
	for _, p := range []string{"/v1/sync/snapshots/x/parts/1", base + "0", base + "65", base + "01"} {
		want(t, e.call("GET", p, tok, nil, nil), 404, apierr.NotFound)
	}
	for _, q := range []string{"?collection=", "?collection=nope", "?x=1", "?collection=likes&collection=taste"} {
		want(t, e.call("GET", "/v1/sync/snapshots"+q, tok, nil, nil), 400, apierr.Malformed)
	}
	big := &cloudv1.SnapshotPart{Data: make([]byte, syncstore.PartSize+1024)}
	want(t, e.call("PUT", partPath(cr.SnapshotId, 1), tok, big, nil), 413, apierr.TooLarge)
}

// A full account can still snapshot, up to twice its limit, so that
// compaction can make room; past that it cannot.
func TestSnapshotStorageHeadroom(t *testing.T) {
	tiny := limits.Plans{Default: "free", ByName: map[string]limits.Plan{"free": {Devices: 3, SyncMB: 1}}}
	e := newEnv(t, func(d *Deps) { d.Plans = tiny })
	acct, first := e.createAccount("snapshot-headroom")
	tok, _ := e.login(acct, first)
	chunk := strings.Repeat("x", syncstore.MaxCiphertext)
	for seq := uint64(1); seq <= 16; seq++ {
		want(t, e.call("POST", "/v1/sync/push", tok, ops("history", seq, chunk), nil), 200, "")
	}
	want(t, e.call("POST", "/v1/sync/push", tok, ops("history", 17, "x"), nil), 403, apierr.LimitReached)
	heads := []*cloudv1.FeedHead{{DeviceId: first.ID.Bytes(), Seq: 16}}
	tooBig := &cloudv1.CreateSnapshotRequest{Collection: "history", Size: syncstore.PartSize + 1, Parts: 2, Heads: heads}
	want(t, e.call("POST", "/v1/sync/snapshots", tok, tooBig, nil), 403, apierr.LimitReached)
	var cr cloudv1.CreateSnapshotResponse
	fits := &cloudv1.CreateSnapshotRequest{Collection: "history", Size: 100, Parts: 1, Heads: heads}
	want(t, e.call("POST", "/v1/sync/snapshots", tok, fits, &cr), 201, "")
	want(t, e.call("PUT", partPath(cr.SnapshotId, 1), tok, &cloudv1.SnapshotPart{Data: make([]byte, 100)}, nil), 200, "")
	// One device: its own snapshot covers its ops, and compaction made room.
	want(t, e.call("POST", "/v1/sync/push", tok, ops("history", 17, "x"), nil), 200, "")
}
