package httpapi

import (
	"context"
	"crypto/sha256"
	"errors"
	"math"
	"net/http"
	"net/url"
	"strconv"

	"google.golang.org/protobuf/proto"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/auth"
	"github.com/Ivorisnoob/koda-cloud/server/internal/chain"
	"github.com/Ivorisnoob/koda-cloud/server/internal/config"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/limits"
	"github.com/Ivorisnoob/koda-cloud/server/internal/sig"
	"github.com/Ivorisnoob/koda-cloud/server/internal/store"
	"github.com/Ivorisnoob/koda-cloud/server/internal/strictpb"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

// Bounds on request fields.
const (
	maxRecoveryBundle   = 64 << 10
	maxRegistrationCode = 64
	chainPageLinks      = 500
	chainPageBytes      = 1 << 20
	// Key updates (spec/v1/keys.md): one per active device, of which an
	// account has at most chain.MaxActiveDevices.
	maxKeyUpdates  = chain.MaxActiveDevices
	maxKeyUpdate   = 512
	keyUpdatesPage = 500
)

func withSession(ctx context.Context, s auth.Session) context.Context {
	return context.WithValue(ctx, keySession, s)
}

var unmarshal = proto.UnmarshalOptions{RecursionLimit: strictpb.MaxDepth}

// decode parses a request message. Unknown fields are kept, as protocol.md
// section 1 says; signed payloads inside are strictly decoded elsewhere.
func decode(body []byte, m proto.Message) error {
	if err := unmarshal.Unmarshal(body, m); err != nil {
		return apierr.New(apierr.Malformed, "decode")
	}
	return nil
}

// POST /v1/accounts
func (a *api) createAccount(r *http.Request, body []byte) (proto.Message, int, error) {
	if a.Registration == config.RegistrationClosed {
		return nil, 0, apierr.New(apierr.RegistrationClosed, "closed")
	}
	var req cloudv1.CreateAccountRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	accountID, err := ids.FromBytes(req.GetAccountId())
	if err != nil || accountID.IsZero() {
		return nil, 0, apierr.New(apierr.Malformed, "account id")
	}
	if err := sig.CheckPublicKey(req.GetRecoveryPublicKey()); err != nil {
		return nil, 0, apierr.New(apierr.Malformed, "recovery key")
	}
	if n := len(req.GetWrappedRecoveryBundle()); n == 0 || n > maxRecoveryBundle {
		return nil, 0, apierr.New(apierr.Malformed, "recovery bundle size")
	}
	var codeHash []byte
	if a.Registration == config.RegistrationInvite {
		code := req.GetRegistrationCode()
		if code == "" || len(code) > maxRegistrationCode {
			return nil, 0, apierr.New(apierr.RegistrationClosed, "no code")
		}
		h := sha256.Sum256([]byte(code))
		codeHash = h[:]
	}
	g, err := chain.VerifyGenesis(accountID, req.GetGenesis())
	if err != nil {
		return nil, 0, err
	}
	// The AIK binds this server and the recovery credentials to the
	// genesis, so a genesis seen elsewhere cannot be registered here with
	// someone else's recovery data.
	msg := auth.RegistrationMessage(a.Auth.ServerID(), g.Hash, req.GetRecoveryPublicKey(), req.GetWrappedRecoveryBundle())
	if !sig.Verify(g.AIK, sig.ContextRegistration, msg, req.GetRegistrationSignature()) {
		return nil, 0, apierr.New(apierr.BadSignature, "registration")
	}
	err = a.DB.CreateAccount(r.Context(), store.NewAccount{
		Genesis:        g,
		RecoveryPublic: req.GetRecoveryPublicKey(),
		RecoveryBundle: req.GetWrappedRecoveryBundle(),
		CodeHash:       codeHash,
		NowMs:          a.Now().UnixMilli(),
	})
	switch {
	case errors.Is(err, store.ErrAccountExists):
		return nil, 0, apierr.New(apierr.AccountExists, "")
	case errors.Is(err, store.ErrRecoveryInUse):
		return nil, 0, apierr.New(apierr.AccountExists, "recovery key in use")
	case errors.Is(err, store.ErrConflict):
		return nil, 0, apierr.New(apierr.ChainConflict, "device id or key in use")
	case errors.Is(err, store.ErrBadCode):
		return nil, 0, apierr.New(apierr.RegistrationClosed, "bad code")
	case err != nil:
		return nil, 0, err
	}
	return &cloudv1.CreateAccountResponse{HeadSeq: 0, HeadHash: g.Hash[:]}, http.StatusCreated, nil
}

// GET /v1/account
func (a *api) getAccount(r *http.Request, _ []byte) (proto.Message, int, error) {
	s := sessionOf(r.Context())
	acct, err := a.DB.Account(r.Context(), s.AccountID)
	if err != nil {
		return nil, 0, err
	}
	active, err := a.DB.DeviceSightings(r.Context(), s.AccountID)
	if err != nil {
		return nil, 0, err
	}
	name, plan := a.Plans.For(acct.Plan)
	position := len(active)
	devices := make([]*cloudv1.DeviceSighting, len(active))
	for i, d := range active {
		if d.ID == s.DeviceID {
			position = i
		}
		devices[i] = &cloudv1.DeviceSighting{DeviceId: d.ID.Bytes(), LastSeenMs: d.LastSeenMs}
	}
	return &cloudv1.AccountInfo{
		AccountId: acct.ID.Bytes(),
		Plan:      name,
		Limits:    plan.Wire(),
		Usage:     &cloudv1.Usage{Devices: uint32(len(active)), BlobBytes: uint64(max(acct.BlobBytes, 0)), SyncBytes: uint64(max(acct.SyncBytes, 0))},
		HeadSeq:   acct.ChainSeq,
		Epoch:     acct.Epoch,
		ReadOnly:  limits.ReadOnly(position, plan),
		Devices:   devices,
	}, http.StatusOK, nil
}

// parseSeq parses a decimal sequence number: digits only.
func parseSeq(s string) (uint64, bool) {
	if s == "" || len(s) > 20 {
		return 0, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 64)
	return v, err == nil
}

// GET /v1/chain?after=<seq>
func (a *api) getChain(r *http.Request, _ []byte) (proto.Message, int, error) {
	return a.chainPage(r, sessionOf(r.Context()).AccountID)
}

// chainPage answers a chain read for an account: GET /v1/chain, and
// GET /v1/recovery/chain for a recovering device.
func (a *api) chainPage(r *http.Request, accountID ids.ID) (proto.Message, int, error) {
	// ParseQuery, not URL.Query: a malformed query is an error, never
	// silently "no after" (which would mean "from genesis").
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, 0, apierr.New(apierr.Malformed, "query")
	}
	if len(q) > 1 || (len(q) == 1 && len(q["after"]) != 1) {
		return nil, 0, apierr.New(apierr.Malformed, "query")
	}
	from := uint64(0)
	if v, ok := q["after"]; ok {
		after, ok := parseSeq(v[0])
		if !ok {
			return nil, 0, apierr.New(apierr.Malformed, "after")
		}
		if after == math.MaxUint64 {
			from = after // nothing can follow
		} else {
			from = after + 1
		}
	}
	acct, err := a.DB.Account(r.Context(), accountID)
	if err != nil {
		return nil, 0, err
	}
	// Page only up to the head just read, so the page never runs past the
	// head_seq it reports.
	links, err := a.DB.Links(r.Context(), accountID, from, acct.ChainSeq, chainPageLinks+1)
	if err != nil {
		return nil, 0, err
	}
	resp := &cloudv1.GetChainResponse{HeadSeq: acct.ChainSeq}
	size := 0
	for i, l := range links {
		size += len(l.Payload) + len(l.Signature)
		if i == chainPageLinks || (size > chainPageBytes && i > 0) {
			resp.HasMore = true
			break
		}
		resp.Links = append(resp.Links, &cloudv1.ChainLink{SignedPayload: l.Payload, Signature: l.Signature})
	}
	return resp, http.StatusOK, nil
}

// POST /v1/chain
func (a *api) appendChain(r *http.Request, body []byte) (proto.Message, int, error) {
	s := sessionOf(r.Context())
	var req cloudv1.AppendChainRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	bundle := req.GetWrappedRecoveryBundle()
	if len(bundle) > maxRecoveryBundle {
		return nil, 0, apierr.New(apierr.Malformed, "recovery bundle size")
	}
	updates, err := keyUpdates(req.GetKeyUpdates())
	if err != nil {
		return nil, 0, err
	}
	res, err := a.DB.AppendLink(r.Context(), s.AccountID, s.DeviceID, s.TokenHash, a.Now().UnixMilli(), bundle, updates,
		func(ctx context.Context, head chain.Head, plan string, led chain.Ledger) (*chain.Result, error) {
			_, p := a.Plans.For(plan)
			res, err := chain.VerifyAppend(ctx, head, req.GetLink(), p.Devices, led)
			if err != nil {
				return nil, err
			}
			// A link that changes the account secrets travels with the
			// re-sealed recovery bundle, so the stored bundle never lags
			// the chain; any other link carries none. A retry changes
			// nothing, so its bundle is ignored.
			if !res.Duplicate && chain.ChangesSecrets(res.Link.Kind) != (len(bundle) > 0) {
				return nil, apierr.New(apierr.Malformed, "recovery bundle")
			}
			return res, nil
		})
	switch {
	case errors.Is(err, store.ErrDeviceRemoved):
		return nil, 0, apierr.New(apierr.DeviceRemoved, "submitter")
	case errors.Is(err, store.ErrConflict):
		return nil, 0, apierr.New(apierr.ChainConflict, "race")
	case errors.Is(err, store.ErrSessionGone):
		return nil, 0, apierr.New(apierr.SessionExpired, "session ended while queued")
	case errors.Is(err, store.ErrKeyUpdates):
		return nil, 0, apierr.New(apierr.Malformed, "key updates")
	case err != nil:
		return nil, 0, err
	}
	if !res.Duplicate {
		if res.Link.Kind == chain.KindRemoveDevice {
			a.Live.DeviceRemoved(s.AccountID, res.Link.TargetDevice)
		}
		a.Live.ChainHint(s.AccountID, s.DeviceID, res.Link.Seq)
	}
	return &cloudv1.AppendChainResponse{HeadSeq: res.Link.Seq, HeadHash: res.Link.Hash[:]}, http.StatusOK, nil
}

// keyUpdates checks the sizes and count of a request's key updates
// (spec/v1/keys.md, "Appending"). Which devices they must name is checked
// under the account's lock, with the link.
func keyUpdates(in []*cloudv1.KeyUpdate) ([]store.KeyUpdate, error) {
	if len(in) > maxKeyUpdates {
		return nil, apierr.New(apierr.Malformed, "key updates count")
	}
	out := make([]store.KeyUpdate, 0, len(in))
	for _, u := range in {
		id, err := ids.FromBytes(u.GetDeviceId())
		if err != nil {
			return nil, apierr.New(apierr.Malformed, "key update device id")
		}
		if n := len(u.GetSealed()); n < 1 || n > maxKeyUpdate {
			return nil, apierr.New(apierr.Malformed, "key update size")
		}
		out = append(out, store.KeyUpdate{DeviceID: id, Sealed: u.GetSealed()})
	}
	return out, nil
}

// GET /v1/key-updates?after=<seq>
func (a *api) getKeyUpdates(r *http.Request, _ []byte) (proto.Message, int, error) {
	s := sessionOf(r.Context())
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, 0, apierr.New(apierr.Malformed, "query")
	}
	if len(q) > 1 || (len(q) == 1 && len(q["after"]) != 1) {
		return nil, 0, apierr.New(apierr.Malformed, "query")
	}
	after := uint64(0)
	if v, ok := q["after"]; ok {
		if after, ok = parseSeq(v[0]); !ok {
			return nil, 0, apierr.New(apierr.Malformed, "after")
		}
	}
	got, err := a.DB.KeyUpdates(r.Context(), s.AccountID, s.DeviceID, after, keyUpdatesPage+1)
	if err != nil {
		return nil, 0, err
	}
	resp := &cloudv1.GetKeyUpdatesResponse{}
	for i, u := range got {
		if i == keyUpdatesPage {
			resp.HasMore = true
			break
		}
		resp.Updates = append(resp.Updates, &cloudv1.StoredKeyUpdate{Seq: u.Seq, Sealed: u.Sealed})
	}
	return resp, http.StatusOK, nil
}

// POST /v1/auth/challenge
func (a *api) challenge(r *http.Request, body []byte) (proto.Message, int, error) {
	var req cloudv1.ChallengeRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	id, err := ids.FromBytes(req.GetDeviceId())
	if err != nil {
		return nil, 0, apierr.New(apierr.Malformed, "device id")
	}
	nonce, expires := a.Auth.Challenge(auth.PurposeSession, id)
	sid := a.Auth.ServerID()
	return &cloudv1.ChallengeResponse{Nonce: nonce, ExpiresMs: expires.UnixMilli(), ServerId: sid[:]}, http.StatusOK, nil
}

// POST /v1/auth/session
func (a *api) session(r *http.Request, body []byte) (proto.Message, int, error) {
	var req cloudv1.SessionRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	token, expires, err := a.Auth.CreateSession(r.Context(), req.GetDeviceId(), req.GetNonce(), req.GetSignature())
	if err != nil {
		return nil, 0, err
	}
	return &cloudv1.SessionResponse{Token: token, ExpiresMs: expires.UnixMilli()}, http.StatusOK, nil
}

// POST /v1/auth/logout
func (a *api) logout(r *http.Request, _ []byte) (proto.Message, int, error) {
	s := sessionOf(r.Context())
	if err := a.Auth.Logout(r.Context(), s); err != nil {
		return nil, 0, err
	}
	a.Live.LoggedOut(s)
	return nil, http.StatusNoContent, nil
}
