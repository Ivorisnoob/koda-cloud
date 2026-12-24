package httpapi

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/store"
)

// errorBody is the JSON error format of protocol.md section 1.
type errorBody struct {
	Code         apierr.Code `json:"code"`
	RetryAfterMs int64       `json:"retry_after_ms,omitempty"`
	Limit        string      `json:"limit,omitempty"`
}

// toAPI maps any error to an API error. Store errors that reach a handler
// unmapped become their nearest code; anything else is internal.
func toAPI(err error) *apierr.Error {
	var e *apierr.Error
	if errors.As(err, &e) {
		return e
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		return apierr.New(apierr.NotFound, "store")
	case errors.Is(err, store.ErrConflict):
		return apierr.New(apierr.ChainConflict, "store")
	case errors.Is(err, store.ErrDeviceRemoved):
		return apierr.New(apierr.DeviceRemoved, "store")
	case errors.Is(err, store.ErrSessionGone):
		return apierr.New(apierr.SessionExpired, "store")
	case errors.Is(err, store.ErrUsernameTaken):
		return apierr.New(apierr.UsernameTaken, "store")
	case errors.Is(err, store.ErrAlreadyFriends):
		return apierr.New(apierr.AlreadyFriends, "store")
	case errors.Is(err, store.ErrNotAMember):
		return apierr.New(apierr.NotAMember, "store")
	case errors.Is(err, store.ErrEpochConflict):
		return apierr.New(apierr.EpochConflict, "store")
	case errors.Is(err, store.ErrCannotAdd):
		return apierr.New(apierr.Malformed, "device cannot be added")
	case errors.Is(err, store.ErrIDInUse):
		return apierr.New(apierr.Malformed, "id in use")
	}
	var limit *store.LimitError
	if errors.As(err, &limit) {
		return apierr.Limited(limit.Limit)
	}
	return &apierr.Error{Code: apierr.Internal}
}

// writeError answers with an error. Internal errors are logged with the
// request id and route; their text never reaches the client.
func writeError(w http.ResponseWriter, r *http.Request, err error) {
	e := toAPI(err)
	if e.Code == apierr.Internal {
		slog.Error("internal error", "request_id", requestID(r.Context()), "route", r.Pattern, "error", err.Error())
	} else if e.Reason != "" {
		slog.Debug("request refused", "request_id", requestID(r.Context()), "route", r.Pattern, "code", string(e.Code), "reason", e.Reason)
	}
	body := errorBody{Code: e.Code, Limit: e.Limit}
	if e.RetryAfter > 0 {
		body.RetryAfterMs = e.RetryAfter.Milliseconds()
		if body.RetryAfterMs == 0 {
			body.RetryAfterMs = 1
		}
		secs := (body.RetryAfterMs + 999) / 1000
		w.Header().Set("Retry-After", strconv.FormatInt(secs, 10))
	}
	b, _ := json.Marshal(body)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.Code.Status())
	w.Write(b)
}
