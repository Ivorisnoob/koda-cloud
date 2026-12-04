package httpapi

import (
	"net/http"
	"time"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
)

// liveRetry is how long a device waits when the server holds as many live
// connections as it takes.
const liveRetry = 30 * time.Second

// GET /v1/live (spec/v1/live.md). The session comes in the first frame,
// not the request, so this route is not authed.
func (a *api) live(w http.ResponseWriter, r *http.Request) {
	if a.Live == nil {
		writeError(w, r, apierr.New(apierr.NotFound, "no live hub"))
		return
	}
	if !a.Live.Reserve() {
		writeError(w, r, apierr.RateLimit(liveRetry))
		return
	}
	a.Live.Serve(w, r)
}
