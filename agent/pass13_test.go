package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func sealForTest(t *testing.T, key []byte, text string) string {
	t.Helper()
	gcm, err := newGCM(key)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	return sealedPrefix + base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(text), nil))
}

// Проверочная строка пароля запечатана ключом проекта и лежит в панели:
// присланная вместо значения, она дала бы приложению всем известный секрет.
func TestCheckStringIsNotAValue(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	if _, err := openSealed(key, sealForTest(t, key, verifierText)); err == nil {
		t.Fatal("the check string was accepted as a value")
	}
	for _, text := range []string{"", "sekvyr-e2e-v1 ", "\ufeffvalue"} {
		if got, err := openSealed(key, sealForTest(t, key, text)); err != nil || got != text {
			t.Fatalf("%q -> %q, %v", text, got, err)
		}
	}
}

// Отметка есть, но не читается (здесь на её месте каталог): это отказ, а не
// проект, который виден впервые.
func TestUnreadableE2EMarkRefuses(t *testing.T) {
	t.Setenv("STATE_DIRECTORY", t.TempDir())
	cfg := &Config{URL: "https://panel", Project: "shop", Env: "prod", path: filepath.Join(t.TempDir(), "agent.json")}
	if err := os.MkdirAll(e2eMarker(cfg), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"", keyPrint([]byte("panel-own-key-0123456789abcdef01"))} {
		if err := checkE2E(cfg, key); err == nil {
			t.Fatalf("key %q was accepted with an unreadable mark", key)
		}
	}
}

// Бинарь читают все, и блокировку на нем может держать любой пользователь
// сервера: обновление ее не ждет.
func TestUpdateIgnoresAForeignLockOnTheBinary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sekvyr")
	if err := os.WriteFile(path, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	foreign, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Close()
	if err := syscall.Flock(int(foreign.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	running, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- installUpdate(path, running, []byte("new")) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the update waits for a lock of another user")
	}
	if raw, _ := os.ReadFile(path); string(raw) != "new" || exists(lockPath(path)) {
		t.Fatalf("binary %q, lock left: %v", raw, exists(lockPath(path)))
	}
}

func roundConfig(t *testing.T, url, project string, r *round) *Config {
	t.Helper()
	return &Config{URL: url, ClientID: "c", ClientSecret: "s", Project: project, Env: "prod",
		path: filepath.Join(t.TempDir(), "agent.json"), round: r}
}

// Вход отвечает, а значения висят: круг ждет два таймаута, а не по одному на
// каждое приложение. Одно зависшее приложение соседям не мешает.
func TestHungValuesDoNotCostEveryApp(t *testing.T) {
	t.Setenv("STATE_DIRECTORY", t.TempDir())
	old := panelTimeout
	panelTimeout = 300 * time.Millisecond
	t.Cleanup(func() { panelTimeout = old })
	panel := newServicePanel(t)
	hung := map[string]bool{}
	panel.secrets = func(_ http.ResponseWriter, r *http.Request) bool {
		if !hung[r.URL.Query().Get("project")] {
			return false
		}
		<-r.Context().Done()
		return true
	}
	names := []string{"a", "b", "c", "d", "e"}
	ask := func() (fresh []string) {
		r := &round{ctx: context.Background()}
		for _, name := range names {
			res, err := fetchOrCache(roundConfig(t, panel.URL, name, r), true)
			if err != nil {
				t.Fatal(err)
			}
			if res.fallback == nil {
				fresh = append(fresh, name)
			}
		}
		return fresh
	}
	if got := ask(); len(got) != len(names) {
		t.Fatalf("fresh: %v", got)
	}
	hung["a"] = true
	if got := ask(); strings.Join(got, "") != "bcde" {
		t.Fatalf("one hung application left others without values: fresh %v", got)
	}
	for _, name := range names {
		hung[name] = true
	}
	before := panel.count("secrets")
	if got := ask(); len(got) != 0 || panel.count("secrets")-before != 2 {
		t.Fatalf("fresh %v, %d requests", got, panel.count("secrets")-before)
	}
}

// Голый 404 отдает прокси, за которым панели нет: копия остается и работает.
// Отказ самой панели копию стирает.
func TestProxyNotFoundKeepsTheCopy(t *testing.T) {
	t.Setenv("STATE_DIRECTORY", t.TempDir())
	panel := newServicePanel(t)
	cfg := roundConfig(t, panel.URL, "shop", nil)
	if _, err := fetchOrCache(cfg, true); err != nil {
		t.Fatal(err)
	}
	answer := func(code int, body string) {
		panel.secrets = func(w http.ResponseWriter, _ *http.Request) bool {
			w.WriteHeader(code)
			_, _ = w.Write([]byte(body))
			return true
		}
	}
	answer(http.StatusNotFound, "404 page not found\n")
	if res, err := fetchOrCache(cfg, true); err != nil || res.fallback == nil {
		t.Fatalf("the copy was not used: %v", err)
	}
	for code, body := range map[int]string{
		http.StatusNotFound:  `{"detail":"no such environment"}`,
		http.StatusForbidden: "denied",
	} {
		panel.secrets = nil
		if _, err := fetchOrCache(cfg, true); err != nil {
			t.Fatal(err)
		}
		answer(code, body)
		if _, err := fetchOrCache(cfg, true); err == nil || exists(cachePath(cfg)) {
			t.Fatalf("%d: err=%v, copy left: %v", code, err, exists(cachePath(cfg)))
		}
	}
}

// Каталог службы только для чтения (ProtectSystem=strict в юните приложения):
// копия идет в каталог приложения, а более свежая копия службы - главнее.
func TestRunKeepsItsCopyWhenTheServiceStateIsReadOnly(t *testing.T) {
	old, access := serviceState, writable
	t.Cleanup(func() { serviceState, ownState, writable = old, false, access })
	serviceState = t.TempDir()
	writable = func(dir string) bool { return dir != serviceState }
	cfg := roundConfig(t, "https://panel", "shop", nil)
	ownState = true
	t.Setenv("STATE_DIRECTORY", serviceState)
	copyOf := func(v string) *secretsResponse {
		return &secretsResponse{Project: "shop", Environment: "prod", Values: []value{{Name: "K", Path: "/", Value: v}}}
	}
	if err := saveCache(cfg, copyOf("service")); err != nil {
		t.Fatal(err)
	}
	fromService := cachePath(cfg)
	ownState = false
	app := t.TempDir()
	t.Setenv("STATE_DIRECTORY", app)
	if cacheDir(cfg) != app {
		t.Fatalf("the copy goes to %s", cacheDir(cfg))
	}
	if err := saveCache(cfg, copyOf("own")); err != nil {
		t.Fatal(err)
	}
	for want, age := range map[string]time.Duration{"own": -time.Hour, "service": time.Hour} {
		at := time.Now().Add(age)
		if err := os.Chtimes(fromService, at, at); err != nil {
			t.Fatal(err)
		}
		if res, _, err := loadCache(cfg); err != nil || res.Values[0].Value != want {
			t.Fatalf("expected the copy of %s: %v %v", want, res, err)
		}
	}
}

// Имя в чужом сертификате выбирает тот, кто перехватил соединение.
func TestNetworkErrorIsPlain(t *testing.T) {
	text := (&netError{err: errors.New("certificate is valid for a\x1b[2J\nsekvyr: updated to 9.9.9, not panel")}).Error()
	if strings.ContainsAny(text, "\x1b\n") {
		t.Fatalf("%q", text)
	}
}
