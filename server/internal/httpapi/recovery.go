package httpapi

import (
	"context"
	"errors"
	"net/http"

	"google.golang.org/protobuf/proto"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/auth"
	"github.com/Ivorisnoob/koda-cloud/server/internal/chain"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/limits"
	"github.com/Ivorisnoob/koda-cloud/server/internal/store"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

const keyGrant ctxKey = 100

func grantOf(ctx context.Context) auth.Grant {
	g, _ := ctx.Value(keyGrant).(auth.Grant)
	return g
}

// granted applies the per-address limit and requires a recovery grant.
func (a *api) granted(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ok, wait := a.Limits.Allow(limits.IPRequest, ipKey(clientIP(r, a.TrustedProxies)), a.Now()); !ok {
			writeError(w, r, apierr.RateLimit(wait))
			return
		}
		g, err := a.Auth.AuthenticateGrant(r.Context(), r.Header.Get("Authorization"))
		if err != nil {
			writeError(w, r, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), keyGrant, g)))
	})
}

// challengeResponse carries the server identity for the address the
// request was sent to (auth.Authenticator.ServerIDFor).
func challengeResponse(a *api, r *http.Request, nonce []byte, expiresMs int64) *cloudv1.ChallengeResponse {
	sid := a.Auth.ServerIDFor(r.Host)
	return &cloudv1.ChallengeResponse{Nonce: nonce, ExpiresMs: expiresMs, ServerId: sid[:]}
}

// POST /v1/recovery/challenge
func (a *api) recoveryChallenge(r *http.Request, body []byte) (proto.Message, int, error) {
	var req cloudv1.RecoveryChallengeRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	nonce, expires, err := a.Auth.RecoveryChallenge(req.GetRecoveryPublicKey())
	if err != nil {
		return nil, 0, err
	}
	return challengeResponse(a, r, nonce, expires.UnixMilli()), http.StatusOK, nil
}

// POST /v1/recovery/bundle
func (a *api) recoveryBundle(r *http.Request, body []byte) (proto.Message, int, error) {
	var req cloudv1.RecoveryBundleRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	rec, err := a.Auth.OpenRecovery(r.Context(), req.GetRecoveryPublicKey(), req.GetNonce(), req.GetSignature())
	if err != nil {
		return nil, 0, err
	}
	return &cloudv1.RecoveryBundleResponse{
		AccountId: rec.AccountID.Bytes(), WrappedRecoveryBundle: rec.Bundle,
		Token: rec.Token, ExpiresMs: rec.Expires.UnixMilli(),
	}, http.StatusOK, nil
}

// GET /v1/recovery/chain?after=<seq>
func (a *api) recoveryChain(r *http.Request, _ []byte) (proto.Message, int, error) {
	return a.chainPage(r, grantOf(r.Context()).AccountID)
}

// POST /v1/recovery/device
func (a *api) recoveryDevice(r *http.Request, body []byte) (proto.Message, int, error) {
	g := grantOf(r.Context())
	var req cloudv1.RecoveryAddDeviceRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	res, err := a.DB.AppendLinkByGrant(r.Context(), g.AccountID, g.TokenHash, a.Now().UnixMilli(),
		func(ctx context.Context, head chain.Head, _ string, led chain.Ledger) (*chain.Result, error) {
			// Recovery is always possible, like removal: the devices it
			// replaces are usually lost but still in the chain.
			return chain.VerifyAppend(ctx, head, req.GetLink(), store.NoDeviceLimit, led)
		})
	switch {
	case errors.Is(err, store.ErrConflict):
		return nil, 0, apierr.New(apierr.ChainConflict, "not an add_device, or a race")
	case errors.Is(err, store.ErrSessionGone):
		return nil, 0, apierr.New(apierr.SessionExpired, "grant used or expired")
	case err != nil:
		return nil, 0, err
	}
	if !res.Duplicate {
		a.Live.ChainHint(g.AccountID, ids.ID{}, res.Link.Seq)
	}
	return &cloudv1.AppendChainResponse{HeadSeq: res.Link.Seq, HeadHash: res.Link.Hash[:]}, http.StatusOK, nil
}

// PUT /v1/recovery/bundle
func (a *api) replaceRecovery(r *http.Request, body []byte) (proto.Message, int, error) {
	var req cloudv1.ReplaceRecoveryRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	if n := len(req.GetWrappedRecoveryBundle()); n == 0 || n > maxRecoveryBundle {
		return nil, 0, apierr.New(apierr.Malformed, "recovery bundle size")
	}
	err := a.Auth.ReplaceRecovery(r.Context(), sessionOf(r.Context()), req.GetCurrentRecoveryPublicKey(),
		req.GetRecoveryPublicKey(), req.GetWrappedRecoveryBundle(), req.GetSignature())
	if err != nil {
		return nil, 0, err
	}
	return nil, http.StatusNoContent, nil
}

// POST /v1/account/delete-challenge
func (a *api) deleteChallenge(r *http.Request, _ []byte) (proto.Message, int, error) {
	nonce, expires := a.Auth.DeleteChallenge(sessionOf(r.Context()))
	return challengeResponse(a, r, nonce, expires.UnixMilli()), http.StatusOK, nil
}

// DELETE /v1/account
func (a *api) deleteAccount(r *http.Request, body []byte) (proto.Message, int, error) {
	var req cloudv1.DeleteAccountRequest
	if err := decode(body, &req); err != nil {
		return nil, 0, err
	}
	s := sessionOf(r.Context())
	if err := a.Auth.DeleteAccount(r.Context(), s, req.GetNonce(), req.GetSignature()); err != nil {
		return nil, 0, err
	}
	a.Live.AccountDeleted(s.AccountID)
	return nil, http.StatusNoContent, nil
}
