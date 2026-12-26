package fencing

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func fencerServer(t *testing.T, readyDelay time.Duration) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var checks atomic.Int32
	server := httptest.NewUnstartedServer(Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/readyz" {
			checks.Add(1)
			time.Sleep(readyDelay)
		}
		writeJSON(w, map[string]bool{"ready": true})
	})))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	return server, &checks
}

func admissionPasses(t *testing.T, server *httptest.Server, count int) {
	t.Helper()
	for range count {
		response, err := server.Client().Post(server.URL+"/admit", "application/json", strings.NewReader(`{"kind":"AdmissionReview"}`))
		if err != nil || response.StatusCode != http.StatusOK {
			t.Fatal("anonymous clients blocked admission", err)
		}
		_ = response.Body.Close()
		time.Sleep(10 * time.Millisecond)
	}
}

// holdBody opens an admission request over HTTP/1.1 or HTTP/2, never finishes its
// body and returns when the server gives up on it.
func holdBody(server *httptest.Server, http2 bool, stop context.Context) {
	if http2 {
		body, writer := io.Pipe()
		defer writer.Close()
		request, _ := http.NewRequestWithContext(stop, http.MethodPost, server.URL+"/admit", body)
		transport := server.Client().Transport.(*http.Transport).Clone()
		defer transport.CloseIdleConnections()
		if response, err := transport.RoundTrip(request); err == nil {
			_ = response.Body.Close()
		}
		return
	}
	connection, err := tls.Dial("tcp", server.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	if err != nil {
		return
	}
	defer context.AfterFunc(stop, func() { _ = connection.Close() })()
	defer connection.Close()
	_, _ = fmt.Fprint(connection, "POST /admit HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n{")
	_, _ = io.Copy(io.Discard, connection)
}

func TestUnfinishedAdmissionBodiesDoNotBlockAdmission(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		t.Run(fmt.Sprint("http2=", http2), func(t *testing.T) {
			server, _ := fencerServer(t, 0)
			stop, cancel := context.WithCancel(context.Background())
			defer cancel()
			var clients sync.WaitGroup
			for range intakeSlots + 16 {
				clients.Go(func() {
					for stop.Err() == nil {
						holdBody(server, http2, stop)
						time.Sleep(50 * time.Millisecond)
					}
				})
			}
			time.Sleep(300 * time.Millisecond)
			admissionPasses(t, server, 40)
			cancel()
			clients.Wait()
		})
	}
}

func TestReadinessProbesShareOneCheckAndLeaveWorkSlots(t *testing.T) {
	server, checks := fencerServer(t, 100*time.Millisecond)
	started := time.Now()
	stop := make(chan struct{})
	var clients sync.WaitGroup
	for range 4 * workSlots {
		clients.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if response, err := server.Client().Get(server.URL + "/readyz"); err == nil {
					if response.StatusCode != http.StatusOK {
						t.Error("readiness refused")
					}
					_ = response.Body.Close()
				}
			}
		})
	}
	time.Sleep(100 * time.Millisecond)
	admissionPasses(t, server, 40)
	close(stop)
	clients.Wait()
	// One check per readyMaxAge, however long a busy machine took.
	if limit := int64(time.Since(started)/readyMaxAge) + 2; int64(checks.Load()) > limit {
		t.Fatal("every probe read the journal", checks.Load(), "limit", limit)
	}
}

func TestReadinessCheckOutlivesTheProbeThatStartedIt(t *testing.T) {
	server, checks := fencerServer(t, 300*time.Millisecond)
	impatient := *server.Client()
	impatient.Timeout = 100 * time.Millisecond
	if _, err := impatient.Get(server.URL + "/readyz"); err == nil {
		t.Fatal("the slow check answered at once")
	}
	response, err := server.Client().Get(server.URL + "/readyz")
	if err != nil || response.StatusCode != http.StatusOK || checks.Load() != 1 {
		t.Fatal("a cancelled probe cancelled the shared check", err)
	}
	_ = response.Body.Close()
}
