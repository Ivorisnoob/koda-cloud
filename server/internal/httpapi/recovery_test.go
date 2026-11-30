package httpapi

import (
	"crypto/ed25519"
	"strings"
	"testing"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/auth"
	"github.com/Ivorisnoob/koda-cloud/server/internal/chain/chaintest"
	"github.com/Ivorisnoob/koda-cloud/server/internal/limits"
	"github.com/Ivorisnoob/koda-cloud/server/internal/sig"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

// recover runs the recovery challenge with key and returns the response.
func (e *env) recover(key ed25519.PrivateKey) (*cloudv1.RecoveryBundleResponse, resp) {
	e.t.Helper()
	pub := key.Public().(ed25519.PublicKey)
	var ch cloudv1.ChallengeResponse
	want(e.t, e.call("POST", "/v1/recovery/challenge", "", &cloudv1.RecoveryChallengeRequest{RecoveryPublicKey: pub}, &ch), 200, "")
	s := sig.Sign(key, sig.ContextRecoverySession, auth.RecoveryMessage(auth.ServerID(origin), pub, ch.Nonce))
	out := &cloudv1.RecoveryBundleResponse{}
	r := e.call("POST", "/v1/recovery/bundle", "", &cloudv1.RecoveryBundleRequest{RecoveryPublicKey: pub, Nonce: ch.Nonce, Signature: s}, out)
	return out, r
}

func TestRecoveryFlow(t *testing.T) {
	// One device allowed: recovery must still add a device to a full account.
	one := limits.Plans{Default: "free", ByName: map[string]limits.Plan{"free": {Devices: 1, SyncMB: 50}}}
	e := newEnv(t, func(d *Deps) { d.Plans = one })
	acct, lost := e.createAccount("recovery")
	key := recoveryKeyFor(acct)

	rec, r := e.recover(key)
	want(t, r, 200, "")
	if string(rec.AccountId) != string(acct.ID[:]) || string(rec.WrappedRecoveryBundle) != "wrapped bundle" || rec.Token == "" {
		t.Fatalf("recovery %v", rec)
	}
	var ch cloudv1.GetChainResponse
	want(t, e.call("GET", "/v1/recovery/chain", rec.Token, nil, &ch), 200, "")
	if len(ch.Links) != 1 || ch.HeadSeq != 0 {
		t.Fatalf("chain %v", &ch)
	}

	// The grant adds one device, and only with add_device.
	saved := *acct
	want(t, e.call("POST", "/v1/recovery/device", rec.Token, &cloudv1.RecoveryAddDeviceRequest{Link: acct.Rotate()}, nil), 409, apierr.ChainConflict)
	*acct = saved
	found := chaintest.NewDevice("recovery/new")
	add := acct.Add(found)
	var ap cloudv1.AppendChainResponse
	want(t, e.call("POST", "/v1/recovery/device", rec.Token, &cloudv1.RecoveryAddDeviceRequest{Link: add}, &ap), 200, "")
	if ap.HeadSeq != 1 {
		t.Fatalf("head %d", ap.HeadSeq)
	}
	// Spent.
	want(t, e.call("POST", "/v1/recovery/device", rec.Token, &cloudv1.RecoveryAddDeviceRequest{Link: add}, nil), 401, apierr.SessionExpired)
	want(t, e.call("GET", "/v1/recovery/chain", rec.Token, nil, nil), 401, apierr.SessionExpired)

	// The new device signs in. It is over the device limit, so it can
	// rotate and remove the lost device but not push, until it has.
	tok, r := e.login(acct, found)
	want(t, r, 200, "")
	want(t, e.call("POST", "/v1/sync/push", tok, ops("likes", 1, "x"), nil), 403, apierr.LimitReached)
	rm := acct.Remove(lost)
	kept := []*cloudv1.KeyUpdate{{DeviceId: found.ID.Bytes(), Sealed: []byte("k")}}
	want(t, e.call("POST", "/v1/chain", tok, &cloudv1.AppendChainRequest{Link: rm, WrappedRecoveryBundle: chaintest.Bundle(rm), KeyUpdates: kept}, nil), 200, "")
	// The removal moved the account to epoch 1.
	push := &cloudv1.PushRequest{Ops: []*cloudv1.Op{{Collection: "likes", Seq: 1, Epoch: 1, Ciphertext: []byte("x")}}}
	want(t, e.call("POST", "/v1/sync/push", tok, push, nil), 200, "")
}

func TestRecoveryRefusals(t *testing.T) {
	e := newEnv(t, noLimits)
	acct, first := e.createAccount("recovery-refusals")
	key := recoveryKeyFor(acct)
	pub := key.Public().(ed25519.PublicKey)

	// An unknown key and a wrong signature look the same.
	_, r := e.recover(chaintest.Ed25519Key("nobody"))
	want(t, r, 400, apierr.BadSignature)
	var ch cloudv1.ChallengeResponse
	want(t, e.call("POST", "/v1/recovery/challenge", "", &cloudv1.RecoveryChallengeRequest{RecoveryPublicKey: pub}, &ch), 200, "")
	bad := sig.Sign(chaintest.Ed25519Key("nobody"), sig.ContextRecoverySession, auth.RecoveryMessage(auth.ServerID(origin), pub, ch.Nonce))
	want(t, e.call("POST", "/v1/recovery/bundle", "", &cloudv1.RecoveryBundleRequest{RecoveryPublicKey: pub, Nonce: ch.Nonce, Signature: bad}, nil), 400, apierr.BadSignature)

	// A nonce is spent once; a session nonce is no recovery nonce.
	good := sig.Sign(key, sig.ContextRecoverySession, auth.RecoveryMessage(auth.ServerID(origin), pub, ch.Nonce))
	req := &cloudv1.RecoveryBundleRequest{RecoveryPublicKey: pub, Nonce: ch.Nonce, Signature: good}
	want(t, e.call("POST", "/v1/recovery/bundle", "", req, nil), 200, "")
	want(t, e.call("POST", "/v1/recovery/bundle", "", req, nil), 400, apierr.BadSignature)
	var sch cloudv1.ChallengeResponse
	want(t, e.call("POST", "/v1/auth/challenge", "", &cloudv1.ChallengeRequest{DeviceId: first.ID.Bytes()}, &sch), 200, "")
	cross := sig.Sign(key, sig.ContextRecoverySession, auth.RecoveryMessage(auth.ServerID(origin), pub, sch.Nonce))
	want(t, e.call("POST", "/v1/recovery/bundle", "", &cloudv1.RecoveryBundleRequest{RecoveryPublicKey: pub, Nonce: sch.Nonce, Signature: cross}, nil), 400, apierr.BadSignature)

	for _, k := range [][]byte{nil, make([]byte, 31), make([]byte, 32)} {
		want(t, e.call("POST", "/v1/recovery/challenge", "", &cloudv1.RecoveryChallengeRequest{RecoveryPublicKey: k}, nil), 400, apierr.Malformed)
	}

	// A grant is not a session, nor a session a grant.
	rec, _ := e.recover(key)
	tok, _ := e.login(acct, first)
	want(t, e.call("GET", "/v1/chain", rec.Token, nil, nil), 401, apierr.SessionExpired)
	want(t, e.call("GET", "/v1/recovery/chain", tok, nil, nil), 401, apierr.SessionExpired)
	want(t, e.call("GET", "/v1/recovery/chain", "", nil, nil), 401, apierr.SessionExpired)
}

func TestReplaceRecoveryKey(t *testing.T) {
	e := newEnv(t, noLimits)
	acct, first := e.createAccount("replace")
	tok, _ := e.login(acct, first)
	oldKey := recoveryKeyFor(acct)
	oldPub := oldKey.Public().(ed25519.PublicKey)
	newKey := chaintest.Ed25519Key("replace/new words")
	newPub := newKey.Public().(ed25519.PublicKey)
	bundle := []byte("bundle for the new words")
	signed := func(aik ed25519.PrivateKey, from, to []byte) *cloudv1.ReplaceRecoveryRequest {
		return &cloudv1.ReplaceRecoveryRequest{
			CurrentRecoveryPublicKey: from, RecoveryPublicKey: to, WrappedRecoveryBundle: bundle,
			Signature: sig.Sign(aik, sig.ContextRecoveryReplace, auth.ReplaceMessage(auth.ServerID(origin), acct.ID, from, to, bundle)),
		}
	}

	// Signed by anything but the AIK in force: refused.
	want(t, e.call("PUT", "/v1/recovery/bundle", tok, signed(first.DSK, oldPub, newPub), nil), 400, apierr.BadSignature)
	// Naming a key that is not in force: refused.
	want(t, e.call("PUT", "/v1/recovery/bundle", tok, signed(acct.AIK, newPub, newPub), nil), 409, apierr.ChainConflict)
	// Without a session: refused.
	want(t, e.call("PUT", "/v1/recovery/bundle", "", signed(acct.AIK, oldPub, newPub), nil), 401, apierr.SessionExpired)

	replace := signed(acct.AIK, oldPub, newPub)
	want(t, e.call("PUT", "/v1/recovery/bundle", tok, replace, nil), 204, "")
	// Replaying it changes nothing: the key it replaces is gone.
	want(t, e.call("PUT", "/v1/recovery/bundle", tok, replace, nil), 409, apierr.ChainConflict)

	_, r := e.recover(oldKey)
	want(t, r, 400, apierr.BadSignature)
	rec, r := e.recover(newKey)
	want(t, r, 200, "")
	if string(rec.WrappedRecoveryBundle) != string(bundle) {
		t.Fatalf("bundle %q", rec.WrappedRecoveryBundle)
	}

	// Another account's key cannot be taken, at registration or by
	// replacement.
	other, otherFirst := e.createAccount("replace/other")
	otherTok, _ := e.login(other, otherFirst)
	otherPub := recoveryKeyFor(other).Public().(ed25519.PublicKey)
	theirs := &cloudv1.ReplaceRecoveryRequest{
		CurrentRecoveryPublicKey: otherPub, RecoveryPublicKey: newPub, WrappedRecoveryBundle: bundle,
		Signature: sig.Sign(other.AIK, sig.ContextRecoveryReplace, auth.ReplaceMessage(auth.ServerID(origin), other.ID, otherPub, newPub, bundle)),
	}
	want(t, e.call("PUT", "/v1/recovery/bundle", otherTok, theirs, nil), 409, apierr.AccountExists)
	third, g := chaintest.NewAccount("replace/third", chaintest.NewDevice("replace/third/first"))
	creq := createReq(third, g)
	creq.RecoveryPublicKey = newPub
	signRegistration(third, creq)
	want(t, e.call("POST", "/v1/accounts", "", creq, nil), 409, apierr.AccountExists)
}

func TestDeleteAccount(t *testing.T) {
	e := newEnv(t, noLimits)
	acct, first := e.createAccount("delete")
	tok, _ := e.login(acct, first)
	second := chaintest.NewDevice("delete/second")
	want(t, e.call("POST", "/v1/chain", tok, &cloudv1.AppendChainRequest{Link: acct.Add(second)}, nil), 200, "")
	tok2, _ := e.login(acct, second)
	want(t, e.call("POST", "/v1/sync/push", tok, ops("likes", 1, "x"), nil), 200, "")

	deleteReq := func(d *chaintest.Device, token string) *cloudv1.DeleteAccountRequest {
		var ch cloudv1.ChallengeResponse
		want(t, e.call("POST", "/v1/account/delete-challenge", token, nil, &ch), 200, "")
		return &cloudv1.DeleteAccountRequest{Nonce: ch.Nonce,
			Signature: sig.Sign(d.DSK, sig.ContextAccountDelete, auth.DeleteMessage(auth.ServerID(origin), acct.ID, d.ID, ch.Nonce))}
	}

	// A session alone is not enough, nor another purpose's signature, nor
	// another device's challenge.
	want(t, e.call("DELETE", "/v1/account", tok, &cloudv1.DeleteAccountRequest{}, nil), 400, apierr.Malformed)
	req := deleteReq(first, tok)
	wrongCtx := &cloudv1.DeleteAccountRequest{Nonce: req.Nonce,
		Signature: sig.Sign(first.DSK, sig.ContextAuthSession, auth.DeleteMessage(auth.ServerID(origin), acct.ID, first.ID, req.Nonce))}
	want(t, e.call("DELETE", "/v1/account", tok, wrongCtx, nil), 400, apierr.BadSignature)
	want(t, e.call("DELETE", "/v1/account", tok2, req, nil), 400, apierr.BadSignature)
	want(t, e.call("DELETE", "/v1/account", "", req, nil), 401, apierr.SessionExpired)

	want(t, e.call("DELETE", "/v1/account", tok, req, nil), 204, "")
	// Everything is gone: sessions, devices, the account and its key.
	want(t, e.call("GET", "/v1/account", tok, nil, nil), 401, apierr.SessionExpired)
	want(t, e.call("GET", "/v1/account", tok2, nil, nil), 401, apierr.SessionExpired)
	_, r := e.login(acct, first)
	want(t, r, 400, apierr.BadSignature)
	_, r = e.recover(recoveryKeyFor(acct))
	want(t, r, 400, apierr.BadSignature)
	if out := e.log.String(); strings.Contains(out, acct.ID.String()) {
		t.Fatal("account id logged")
	}
}
