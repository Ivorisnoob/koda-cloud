// Package apierr defines the stable error codes of the Koda Cloud API and the
// error value every layer returns.
//
// Codes are part of the API (CLAUDE.md, "Error codes are API"): add new ones,
// never rename or repurpose one. protocol.md section 1 lists them.
package apierr

import (
	"errors"
	"net/http"
	"time"
)

// Code is a stable snake_case error code.
type Code string

const (
	Malformed          Code = "malformed"
	TooLarge           Code = "too_large"
	BadSignature       Code = "bad_signature"
	StaleEpoch         Code = "stale_epoch"
	SessionExpired     Code = "session_expired"
	DeviceRemoved      Code = "device_removed"
	NotAMember         Code = "not_a_member"
	LimitReached       Code = "limit_reached"
	NotFound           Code = "not_found"
	SequenceConflict   Code = "sequence_conflict"
	ChainConflict      Code = "chain_conflict"
	EpochConflict      Code = "epoch_conflict"
	RateLimited        Code = "rate_limited"
	Maintenance        Code = "maintenance"
	MethodNotAllowed   Code = "method_not_allowed"
	RegistrationClosed Code = "registration_closed"
	AccountExists      Code = "account_exists"
	UsernameTaken      Code = "username_taken"
	AlreadyFriends     Code = "already_friends"
	Internal           Code = "internal"
)

// Status is the HTTP status each code is answered with.
func (c Code) Status() int {
	switch c {
	case Malformed, BadSignature, StaleEpoch:
		return http.StatusBadRequest
	case TooLarge:
		return http.StatusRequestEntityTooLarge
	case SessionExpired, DeviceRemoved:
		return http.StatusUnauthorized
	case NotAMember, LimitReached, RegistrationClosed:
		return http.StatusForbidden
	case NotFound:
		return http.StatusNotFound
	case MethodNotAllowed:
		return http.StatusMethodNotAllowed
	case SequenceConflict, ChainConflict, EpochConflict, AccountExists, UsernameTaken, AlreadyFriends:
		return http.StatusConflict
	case RateLimited:
		return http.StatusTooManyRequests
	case Maintenance:
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
}

// Error is an API error. Reason is for tests and debug logs only; it is
// never sent to clients and never contains secrets or request data.
type Error struct {
	Code       Code
	Reason     string
	RetryAfter time.Duration
	Limit      string
}

func (e *Error) Error() string {
	if e.Reason == "" {
		return string(e.Code)
	}
	return string(e.Code) + ": " + e.Reason
}

// New returns an error with a code and an internal reason.
func New(code Code, reason string) *Error {
	return &Error{Code: code, Reason: reason}
}

// Limited returns a limit_reached error naming the limit.
func Limited(limit string) *Error {
	return &Error{Code: LimitReached, Reason: "limit " + limit, Limit: limit}
}

// RateLimit returns a rate_limited error with a retry hint.
func RateLimit(after time.Duration) *Error {
	return &Error{Code: RateLimited, RetryAfter: after}
}

// CodeOf returns the code of err, or Internal when err is not an *Error.
func CodeOf(err error) Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return Internal
}
