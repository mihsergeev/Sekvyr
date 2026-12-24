package fencing

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStartupServesOnlyTheProcessProbeUntilValidated(t *testing.T) {
	reached := 0
	startup := NewStartup(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { reached++ }))
	call := func(method, path string) int {
		w := httptest.NewRecorder()
		startup.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader("{}")))
		return w.Code
	}
	refused := [][2]string{{"GET", "/readyz"}, {"POST", "/admit"}, {"POST", "/admit?timeout=30s"}, {"POST", "/healthz"},
		{"POST", "/v1/installations/11111111-1111-4111-8111-111111111111/acquire"}, {"GET", "/"}}
	for _, r := range refused {
		if code := call(r[0], r[1]); code != http.StatusServiceUnavailable {
			t.Fatal("served before validation", r, code)
		}
	}
	if code := call("GET", "/healthz"); code != http.StatusOK || reached != 0 {
		t.Fatal("the process probe must answer without the service", code, reached)
	}
	startup.Open()
	for _, r := range refused {
		if code := call(r[0], r[1]); code != http.StatusOK {
			t.Fatal("refused after validation", r, code)
		}
	}
	if reached != len(refused) {
		t.Fatal("requests did not reach the service", reached)
	}
}
