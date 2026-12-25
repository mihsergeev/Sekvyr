package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// rm удаляет вне каталога агента только файл, который агент писал сам.
func TestRemoveLeavesAFileTheAgentDidNotWrite(t *testing.T) {
	t.Setenv("STATE_DIRECTORY", t.TempDir())
	old := ownState
	ownState = true
	t.Cleanup(func() { ownState = old })
	for _, written := range []bool{false, true} {
		dir := t.TempDir()
		out := filepath.Join(dir, "compose.yml")
		config := filepath.Join(dir, "agent.json")
		cfg := &Config{URL: "https://panel", ClientID: "m", ClientSecret: "s", path: config,
			Apps: []App{{Project: "shop", Env: "prod", Out: out}}}
		if err := saveConfig(config, cfg); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(out, []byte("services:\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if written {
			markWritten(cfg, out)
		}
		if err := cmdRemove([]string{"--config", config, "shop/prod"}); err != nil {
			t.Fatal(err)
		}
		if exists(out) == written {
			t.Fatalf("written by the agent: %v, file left: %v", written, exists(out))
		}
		if exists(writtenMark(cfg, out)) {
			t.Fatal("the mark was left")
		}
	}
}

// Соединение HTTP/2 молча умерло: следующий запрос обязан открыть новое.
func TestDeadHTTP2ConnectionIsReplaced(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"proto":"`+r.Proto+`"}`)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var mu sync.Mutex
	dead := map[int]bool{}
	conns := 0
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			id := conns
			conns++
			mu.Unlock()
			backend, err := net.Dial("tcp", server.Listener.Addr().String())
			if err != nil {
				client.Close()
				continue
			}
			pipe := func(to, from net.Conn) {
				buf := make([]byte, 32<<10)
				for {
					n, err := from.Read(buf)
					if err != nil {
						return
					}
					mu.Lock()
					drop := dead[id]
					mu.Unlock()
					if !drop {
						_, _ = to.Write(buf[:n])
					}
				}
			}
			go pipe(backend, client)
			go pipe(client, backend)
		}
	}()
	if c := panelTransport.HTTP2; c == nil || c.SendPingTimeout <= 0 || c.SendPingTimeout+c.PingTimeout >= panelTimeout {
		t.Fatalf("the connection is not checked within one request: %+v", c)
	}
	previous := panelTransport
	panelTransport = panelTransport.Clone()
	panelTransport.TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	panelTransport.TLSClientConfig.NextProtos = nil
	panelTransport.HTTP2 = &http.HTTP2Config{SendPingTimeout: 200 * time.Millisecond, PingTimeout: 200 * time.Millisecond}
	timeout := panelTimeout
	panelTimeout = 3 * time.Second
	t.Cleanup(func() { panelTransport, panelTimeout = previous, timeout })
	var res struct{ Proto string }
	target := "https://" + listener.Addr().String()
	if err := get(context.Background(), target, "", &res); err != nil || res.Proto != "HTTP/2.0" {
		t.Fatalf("%q %v", res.Proto, err)
	}
	mu.Lock()
	dead[0] = true
	mu.Unlock()
	_ = get(context.Background(), target, "", &res)
	if err := get(context.Background(), target, "", &res); err != nil {
		t.Fatalf("still on the dead connection: %v", err)
	}
}

// Два ответа, не успевшие дойти целиком, не делают панель недоступной для
// приложений после них.
func TestSlowBodiesDoNotStopTheOthers(t *testing.T) {
	t.Setenv("STATE_DIRECTORY", t.TempDir())
	old := panelTimeout
	panelTimeout = 300 * time.Millisecond
	t.Cleanup(func() { panelTimeout = old })
	panel := newServicePanel(t)
	names := []string{"a", "b", "c"}
	for _, name := range names {
		if _, err := fetchOrCache(roundConfig(t, panel.URL, name, nil), true); err != nil {
			t.Fatal(err)
		}
	}
	panel.secrets = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Get("project") == "c" {
			return false
		}
		_, _ = io.WriteString(w, `{"project":`)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		return true
	}
	r := &round{ctx: context.Background()}
	for _, name := range names {
		res, err := fetchOrCache(roundConfig(t, panel.URL, name, r), true)
		if err != nil {
			t.Fatal(err)
		}
		if fresh := res.fallback == nil; fresh != (name == "c") {
			t.Fatalf("%s: fresh %v", name, fresh)
		}
	}
}

// 429 от прокси - ограничение частоты, от панели - отказ этой машине.
func TestProxyRateLimitKeepsTheCopy(t *testing.T) {
	if !unreachable(&panelError{code: http.StatusTooManyRequests, foreign: true}) {
		t.Fatal("a bare 429 is taken for a refusal")
	}
	if unreachable(&panelError{code: http.StatusTooManyRequests}) {
		t.Fatal("the refusal of the panel is taken for an outage")
	}
}

func TestLocalAddressIsLookedUpOncePerRound(t *testing.T) {
	r := &round{ctx: context.Background()}
	cfg := &Config{URL: "http://127.0.0.1:1", round: r}
	if got := localIP(cfg); got != "127.0.0.1" {
		t.Fatalf("%q", got)
	}
	cfg.URL = "http://no-such-host.example.invalid"
	if got := localIP(cfg); got != "127.0.0.1" {
		t.Fatalf("looked up again: %q", got)
	}
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	started := time.Now()
	if got := findLocalIP(stopped, cfg.URL); got != "" || time.Since(started) > time.Second {
		t.Fatalf("%q after %s", got, time.Since(started))
	}
}

// StateDirectory=one two: systemd перечисляет каталоги через двоеточие.
func TestFirstOfSeveralStateDirectories(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	t.Setenv("STATE_DIRECTORY", first+":"+second)
	old := ownState
	ownState = true
	t.Cleanup(func() { ownState = old })
	if got := cacheDir(&Config{path: "/etc/sekvyr/agent.json"}); got != first {
		t.Fatalf("%q", got)
	}
}

// Значение с нулевым символом не ломает остальной файл.
func TestNulValueIsSkipped(t *testing.T) {
	text, skipped := renderEnv([]value{{Name: "A", Value: "1", Path: "/"}, {Name: "B", Value: "x\x00y", Path: "/"}, {Name: "C", Value: "3", Path: "/"}})
	if text != "A=1\nC=3\n" || strings.Join(skipped, "") != "B" {
		t.Fatalf("%q %v", text, skipped)
	}
}
