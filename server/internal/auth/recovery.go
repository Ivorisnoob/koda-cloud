package auth

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/sig"
	"github.com/Ivorisnoob/koda-cloud/server/internal/store"
)

// GrantTTL is how long a recovery grant lasts: long enough to read the
// chain and append one link.
const GrantTTL = 10 * time.Minute

// recoveryTicketID is what a recovery ticket is bound to: the first 16 bytes
// of SHA-256 of the recovery public key.
func recoveryTicketID(recoveryPublic []byte) ids.ID {
	h := sha256.Sum256(recoveryPublic)
	var id ids.ID
	copy(id[:], h[:16])
	return id
}

// RecoveryMessage is what the recovery signing key signs to earn a grant:
// server_id (32) || recovery_public_key (32) || nonce (32).
func RecoveryMessage(serverID [32]byte, recoveryPublic, nonce []byte) []byte {
	out := make([]byte, 0, 32+32+NonceSize)
	out = append(out, serverID[:]...)
	out = append(out, recoveryPublic...)
	return append(out, nonce...)
}

// ReplaceMessage is what the AIK in force signs to replace the recovery key:
// server_id (32) || account_id (16) || current recovery_public_key (32) ||
// new recovery_public_key (32) || SHA-256(new wrapped bundle) (32). Naming
// the key being replaced makes an old replacement useless once another
// follows it.
func ReplaceMessage(serverID [32]byte, accountID ids.ID, oldPublic, newPublic, bundle []byte) []byte {
	bh := sha256.Sum256(bundle)
	out := make([]byte, 0, 32+16+32+32+32)
	out = append(out, serverID[:]...)
	out = append(out, accountID[:]...)
	out = append(out, oldPublic...)
	out = append(out, newPublic...)
	return append(out, bh[:]...)
}

// DeleteMessage is what a device's DSK signs to delete its account:
// server_id (32) || account_id (16) || device_id (16) || nonce (32).
func DeleteMessage(serverID [32]byte, accountID, deviceID ids.ID, nonce []byte) []byte {
	return SessionMessage(serverID, accountID, deviceID, nonce)
}

func (a *Authenticator) spend(nonce []byte, acceptUntil int64) store.SpendChallenge {
	h := sha256.Sum256(nonce)
	return store.SpendChallenge{
		NonceHash:      h[:],
		AcceptUntilMs:  acceptUntil,
		NonceExpiresMs: acceptUntil + clockSkew.Milliseconds() + spentRetention.Milliseconds(),
		Now:            func() int64 { return a.now().UnixMilli() },
	}
}

// RecoveryChallenge returns a nonce for a recovery public key. Any valid key
// gets one, whether an account has it or not.
func (a *Authenticator) RecoveryChallenge(recoveryPublic []byte) ([]byte, time.Time, error) {
	if err := sig.CheckPublicKey(recoveryPublic); err != nil {
		return nil, time.Time{}, apierr.New(apierr.Malformed, "recovery key")
	}
	nonce, expires := a.Challenge(PurposeRecovery, recoveryTicketID(recoveryPublic))
	return nonce, expires, nil
}

// Recovery is what a recovering device receives.
type Recovery struct {
	AccountID ids.ID
	Bundle    []byte
	Token     string
	Expires   time.Time
}

// OpenRecovery checks a signed recovery challenge and grants the recovering
// device the right to read the chain and add itself. Every failure is
// bad_signature; an unknown key costs the same as a known one.
func (a *Authenticator) OpenRecovery(ctx context.Context, recoveryPublic, nonce, signature []byte) (Recovery, error) {
	if err := sig.CheckPublicKey(recoveryPublic); err != nil {
		return Recovery{}, apierr.New(apierr.Malformed, "recovery key")
	}
	if len(nonce) != NonceSize || len(signature) != sig.SignatureSize {
		return Recovery{}, apierr.New(apierr.Malformed, "nonce or signature size")
	}
	acceptUntil, ok := a.checkTicket(PurposeRecovery, recoveryTicketID(recoveryPublic), nonce)
	if !ok {
		return Recovery{}, badSig("ticket")
	}
	msg := func(sid [32]byte) []byte { return RecoveryMessage(sid, recoveryPublic, nonce) }
	accountID, err := a.db.AccountByRecoveryKey(ctx, recoveryPublic)
	if errors.Is(err, store.ErrNotFound) {
		a.VerifyAny(a.dummy, sig.ContextRecoverySession, msg, signature)
		return Recovery{}, badSig("unknown recovery key")
	}
	if err != nil {
		return Recovery{}, err
	}
	if !a.VerifyAny(recoveryPublic, sig.ContextRecoverySession, msg, signature) {
		return Recovery{}, badSig("signature")
	}
	token, hash := NewToken()
	now := a.now()
	expires := now.Add(GrantTTL)
	bundle, err := a.db.CreateRecoveryGrant(ctx, store.NewRecoveryGrant{
		AccountID: accountID, RecoveryPublic: recoveryPublic, TokenHash: hash,
		Challenge: a.spend(nonce, acceptUntil), CreatedMs: now.UnixMilli(), ExpiresMs: expires.UnixMilli(),
	})
	switch {
	case errors.Is(err, store.ErrReplay), errors.Is(err, store.ErrExpired), errors.Is(err, store.ErrNotFound):
		return Recovery{}, badSig("replay or replaced")
	case err != nil:
		return Recovery{}, err
	}
	return Recovery{AccountID: accountID, Bundle: bundle, Token: token, Expires: expires}, nil
}

// Grant is an authenticated recovering device.
type Grant struct {
	TokenHash []byte
	AccountID ids.ID
}

// AuthenticateGrant resolves an Authorization header to a recovery grant. A
// missing, unknown, used or expired one is session_expired.
func (a *Authenticator) AuthenticateGrant(ctx context.Context, header string) (Grant, error) {
	hash, ok := ParseBearer(header)
	if !ok {
		return Grant{}, apierr.New(apierr.SessionExpired, "no token")
	}
	acct, err := a.db.RecoveryGrant(ctx, hash, a.now().UnixMilli())
	if errors.Is(err, store.ErrSessionGone) {
		return Grant{}, apierr.New(apierr.SessionExpired, "grant")
	}
	if err != nil {
		return Grant{}, err
	}
	return Grant{TokenHash: hash, AccountID: acct}, nil
}

// ReplaceRecovery replaces the account's recovery key, on a linked device's
// request signed by the AIK in force.
func (a *Authenticator) ReplaceRecovery(ctx context.Context, s Session, oldPublic, newPublic, bundle, signature []byte) error {
	if len(oldPublic) != sig.PublicKeySize || len(signature) != sig.SignatureSize {
		return apierr.New(apierr.Malformed, "key or signature size")
	}
	if err := sig.CheckPublicKey(newPublic); err != nil {
		return apierr.New(apierr.Malformed, "recovery key")
	}
	msg := func(sid [32]byte) []byte { return ReplaceMessage(sid, s.AccountID, oldPublic, newPublic, bundle) }
	err := a.db.ReplaceRecovery(ctx, s.AccountID, s.DeviceID, s.TokenHash, a.now().UnixMilli(), oldPublic, newPublic, bundle,
		func(aik []byte) error {
			if !a.VerifyAny(aik, sig.ContextRecoveryReplace, msg, signature) {
				return badSig("replace")
			}
			return nil
		})
	switch {
	case errors.Is(err, store.ErrConflict):
		return apierr.New(apierr.ChainConflict, "recovery key replaced meanwhile")
	case errors.Is(err, store.ErrRecoveryInUse):
		return apierr.New(apierr.AccountExists, "recovery key in use")
	case errors.Is(err, store.ErrSessionGone):
		return apierr.New(apierr.SessionExpired, "session ended while queued")
	case errors.Is(err, store.ErrDeviceRemoved):
		return apierr.New(apierr.DeviceRemoved, "removed")
	}
	return err
}

// DeleteChallenge returns a nonce for confirming the account's deletion.
func (a *Authenticator) DeleteChallenge(s Session) ([]byte, time.Time) {
	return a.Challenge(PurposeDelete, s.DeviceID)
}

// DeleteAccount deletes the session's account, once its device has signed a
// fresh deletion challenge with its DSK.
func (a *Authenticator) DeleteAccount(ctx context.Context, s Session, nonce, signature []byte) error {
	if len(nonce) != NonceSize || len(signature) != sig.SignatureSize {
		return apierr.New(apierr.Malformed, "nonce or signature size")
	}
	acceptUntil, ok := a.checkTicket(PurposeDelete, s.DeviceID, nonce)
	if !ok {
		return badSig("ticket")
	}
	dev, err := a.db.Device(ctx, s.DeviceID)
	if err != nil {
		return err
	}
	msg := func(sid [32]byte) []byte { return DeleteMessage(sid, s.AccountID, s.DeviceID, nonce) }
	if !a.VerifyAny(dev.DSK, sig.ContextAccountDelete, msg, signature) {
		return badSig("signature")
	}
	err = a.db.DeleteAccount(ctx, s.AccountID, s.DeviceID, s.TokenHash, a.now().UnixMilli(), a.spend(nonce, acceptUntil))
	switch {
	case errors.Is(err, store.ErrReplay), errors.Is(err, store.ErrExpired):
		return badSig("replay")
	case errors.Is(err, store.ErrSessionGone):
		return apierr.New(apierr.SessionExpired, "session ended while queued")
	case errors.Is(err, store.ErrDeviceRemoved):
		return apierr.New(apierr.DeviceRemoved, "removed")
	}
	return err
}
