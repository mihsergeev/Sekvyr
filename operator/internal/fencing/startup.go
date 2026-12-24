package fencing

import (
	"net/http"
	"sync/atomic"
)

// Startup serves the process probe while the first validation still runs. That
// validation replays the whole journal and can take longer than the liveness
// probe allows. A process killed there loses the replay and never starts. Until
// Open is called every other request is refused, so nothing is admitted, granted
// or reported ready by a service that is not validated.
type Startup struct {
	service http.Handler
	open    atomic.Bool
}

func NewStartup(service http.Handler) *Startup { return &Startup{service: service} }

// Open passes requests to the validated service.
func (s *Startup) Open() { s.open.Store(true) }

func (s *Startup) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.open.Load() {
		s.service.ServeHTTP(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodGet && r.URL.Path == "/healthz" {
		writeJSON(w, map[string]bool{"ready": true})
		return
	}
	// The body is never read here.
	w.Header().Set("Connection", "close")
	httpError(w, http.StatusServiceUnavailable, "FencerStarting")
}
