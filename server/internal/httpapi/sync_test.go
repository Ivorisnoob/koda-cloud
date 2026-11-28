package httpapi

import (
	"strings"
	"testing"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/chain/chaintest"
	"github.com/Ivorisnoob/koda-cloud/server/internal/limits"
	"github.com/Ivorisnoob/koda-cloud/server/internal/syncstore"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

func ops(collection string, from uint64, bodies ...string) *cloudv1.PushRequest {
	req := &cloudv1.PushRequest{}
	for i, b := range bodies {
		req.Ops = append(req.Ops, &cloudv1.Op{Collection: collection, Seq: from + uint64(i), Ciphertext: []byte(b)})
	}
	return req
}

func TestSyncFlow(t *testing.T) {
	e := newEnv(t)
	acct, first := e.createAccount("sync")
	tok1, _ := e.login(acct, first)
	second := chaintest.NewDevice("sync/second")
	want(t, e.call("POST", "/v1/chain", tok1, &cloudv1.AppendChainRequest{Link: acct.Add(second)}, nil), 200, "")
	tok2, _ := e.login(acct, second)

	var pr cloudv1.PushResponse
	want(t, e.call("POST", "/v1/sync/push", tok1, ops("likes", 1, "a", "b"), &pr), 200, "")
	if len(pr.Heads) != 1 || pr.Heads[0].Seq != 2 || string(pr.Heads[0].DeviceId) != string(first.ID[:]) {
		t.Fatalf("heads %v", &pr)
	}
	// A lost response is retried safely.
	want(t, e.call("POST", "/v1/sync/push", tok1, ops("likes", 1, "a", "b"), &pr), 200, "")
	want(t, e.call("POST", "/v1/sync/push", tok1, ops("likes", 2, "B"), nil), 409, apierr.SequenceConflict)
	want(t, e.call("POST", "/v1/sync/push", tok1, &cloudv1.PushRequest{Ops: []*cloudv1.Op{{Collection: "likes", Seq: 3, Epoch: 4, Ciphertext: []byte("x")}}}, nil), 400, apierr.StaleEpoch)

	var pull cloudv1.PullResponse
	want(t, e.call("GET", "/v1/sync/pull", tok2, nil, &pull), 200, "")
	if len(pull.Ops) != 2 || string(pull.Ops[1].Ciphertext) != "b" || pull.HasMore || pull.Cursor != "2" {
		t.Fatalf("pull %v", &pull)
	}
	pull.Reset()
	want(t, e.call("GET", "/v1/sync/pull?cursor=2", tok2, nil, &pull), 200, "")
	if len(pull.Ops) != 0 || pull.Cursor != "2" {
		t.Fatalf("nothing new: %v", &pull)
	}
	// A device does not get its own ops back.
	pull.Reset()
	want(t, e.call("GET", "/v1/sync/pull?cursor=", tok1, nil, &pull), 200, "")
	if len(pull.Ops) != 0 || pull.Cursor != "2" {
		t.Fatalf("own ops: %v", &pull)
	}

	want(t, e.call("POST", "/v1/sync/ack", tok2, &cloudv1.AckRequest{Heads: []*cloudv1.FeedHead{{DeviceId: first.ID.Bytes(), Collection: "likes", Seq: 2}}}, nil), 204, "")
	want(t, e.call("POST", "/v1/sync/ack", tok2, &cloudv1.AckRequest{Heads: []*cloudv1.FeedHead{{DeviceId: first.ID.Bytes(), Collection: "likes", Seq: 3}}}, nil), 400, apierr.Malformed)

	// Without a session, nothing.
	want(t, e.call("GET", "/v1/sync/pull", "", nil, nil), 401, apierr.SessionExpired)
	want(t, e.call("POST", "/v1/sync/push", "", ops("likes", 3, "c"), nil), 401, apierr.SessionExpired)
}

func TestSyncRefusals(t *testing.T) {
	e := newEnv(t, noLimits)
	acct, first := e.createAccount("sync-refusals")
	tok, _ := e.login(acct, first)

	big := strings.Repeat("x", syncstore.MaxCiphertext+1)
	many := &cloudv1.PushRequest{}
	for i := range syncstore.MaxOpsPerPush + 1 {
		many.Ops = append(many.Ops, &cloudv1.Op{Collection: "likes", Seq: uint64(i + 1), Ciphertext: []byte("x")})
	}
	for name, req := range map[string]*cloudv1.PushRequest{
		"no ops":           {},
		"unknown":          ops("passwords", 1, "x"),
		"empty collection": ops("", 1, "x"),
		"seq 0":            ops("likes", 0, "x"),
		"empty op":         ops("likes", 1, ""),
		"too many":         many,
	} {
		r := e.call("POST", "/v1/sync/push", tok, req, nil)
		if r.code != 400 || r.errCode() != apierr.Malformed {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}
	// One op over 64 KB inside a body under 1 MB is malformed; a body over
	// 1 MB is too large.
	want(t, e.call("POST", "/v1/sync/push", tok, ops("likes", 1, big), nil), 400, apierr.Malformed)
	huge := &cloudv1.PushRequest{}
	for i := range 20 {
		huge.Ops = append(huge.Ops, &cloudv1.Op{Collection: "likes", Seq: uint64(i + 1), Ciphertext: []byte(big[:syncstore.MaxCiphertext])})
	}
	want(t, e.call("POST", "/v1/sync/push", tok, huge, nil), 413, apierr.TooLarge)

	for _, q := range []string{"?cursor=-1", "?cursor=01", "?cursor=x", "?cursor=1&cursor=2", "?other=1", "?cursor=99"} {
		want(t, e.call("GET", "/v1/sync/pull"+q, tok, nil, nil), 400, apierr.Malformed)
	}
	for name, req := range map[string]*cloudv1.AckRequest{
		"empty":      {},
		"bad id":     {Heads: []*cloudv1.FeedHead{{DeviceId: []byte{1}, Collection: "likes"}}},
		"collection": {Heads: []*cloudv1.FeedHead{{DeviceId: first.ID.Bytes(), Collection: "nope"}}},
		"no feed":    {Heads: []*cloudv1.FeedHead{{DeviceId: first.ID.Bytes(), Collection: "likes", Seq: 1}}},
	} {
		r := e.call("POST", "/v1/sync/ack", tok, req, nil)
		if r.code != 400 || r.errCode() != apierr.Malformed {
			t.Errorf("ack %s: %d %s", name, r.code, r.body)
		}
	}
	want(t, e.call("GET", "/v1/sync/push", tok, nil, nil), 405, apierr.MethodNotAllowed)
}

// A device over its plan's device limit reads but does not write.
func TestSyncReadOnlyDevice(t *testing.T) {
	small := limits.Plans{Default: "free", ByName: map[string]limits.Plan{"free": {Devices: 1, SyncMB: 100}}}
	e := newEnv(t, func(d *Deps) { d.Sync = syncstore.New(d.DB, small) })
	acct, first := e.createAccount("sync-ro")
	tok1, _ := e.login(acct, first)
	second := chaintest.NewDevice("sync-ro/second")
	want(t, e.call("POST", "/v1/chain", tok1, &cloudv1.AppendChainRequest{Link: acct.Add(second)}, nil), 200, "")
	tok2, _ := e.login(acct, second)

	want(t, e.call("POST", "/v1/sync/push", tok1, ops("likes", 1, "a"), nil), 200, "")
	r := e.call("POST", "/v1/sync/push", tok2, ops("likes", 1, "b"), nil)
	want(t, r, 403, apierr.LimitReached)
	if !strings.Contains(string(r.body), `"limit":"devices"`) {
		t.Fatalf("limit name: %s", r.body)
	}
	var pull cloudv1.PullResponse
	want(t, e.call("GET", "/v1/sync/pull", tok2, nil, &pull), 200, "")
	if len(pull.Ops) != 1 {
		t.Fatalf("read-only device cannot read: %v", &pull)
	}
}

func TestSyncPushRateLimit(t *testing.T) {
	e := newEnv(t, func(d *Deps) {
		d.Limits, _ = limits.NewSet(map[string]limits.Rule{limits.AccountPush: {PerMinute: 1, Burst: 2}})
	})
	acct, first := e.createAccount("sync-rate")
	tok, _ := e.login(acct, first)
	want(t, e.call("POST", "/v1/sync/push", tok, ops("likes", 1, "a"), nil), 200, "")
	want(t, e.call("POST", "/v1/sync/push", tok, ops("likes", 2, "b"), nil), 200, "")
	want(t, e.call("POST", "/v1/sync/push", tok, ops("likes", 3, "c"), nil), 429, apierr.RateLimited)
}

func TestSyncNothingSecretInLogs(t *testing.T) {
	e := newEnv(t)
	acct, first := e.createAccount("sync-logs")
	tok, _ := e.login(acct, first)
	e.call("POST", "/v1/sync/push", tok, ops("likes", 1, "secret-ciphertext"), nil)
	e.call("POST", "/v1/sync/push", tok, ops("likes", 1, "secret-other"), nil)
	e.call("GET", "/v1/sync/pull?cursor=0", tok, nil, nil)
	out := e.log.String()
	for _, s := range []string{"secret-ciphertext", "secret-other", tok, acct.ID.String(), first.ID.String()} {
		if strings.Contains(out, s) {
			t.Fatalf("log contains %q", s)
		}
	}
}

// Ops stop at the plan's sync storage limit; reads go on.
func TestSyncStorageLimit(t *testing.T) {
	tiny := limits.Plans{Default: "free", ByName: map[string]limits.Plan{"free": {Devices: 3, SyncMB: 1}}}
	e := newEnv(t, func(d *Deps) { d.Plans = tiny })
	acct, first := e.createAccount("sync-quota")
	tok, _ := e.login(acct, first)
	chunk := strings.Repeat("x", syncstore.MaxCiphertext)
	var seq uint64 = 1
	for range 16 { // exactly 1 MB
		want(t, e.call("POST", "/v1/sync/push", tok, ops("history", seq, chunk), nil), 200, "")
		seq++
	}
	r := e.call("POST", "/v1/sync/push", tok, ops("history", seq, "x"), nil)
	want(t, r, 403, apierr.LimitReached)
	if !strings.Contains(string(r.body), `"limit":"sync_bytes"`) {
		t.Fatalf("limit name: %s", r.body)
	}
	// A retry of a stored op is still fine, and so is reading.
	want(t, e.call("POST", "/v1/sync/push", tok, ops("history", 1, chunk), nil), 200, "")
	want(t, e.call("GET", "/v1/sync/pull", tok, nil, nil), 200, "")
	var info cloudv1.AccountInfo
	want(t, e.call("GET", "/v1/account", tok, nil, &info), 200, "")
	if info.Usage.GetSyncBytes() != 1<<20 || info.Limits.GetSyncBytes() != 1<<20 {
		t.Fatalf("usage %v", &info)
	}
}
