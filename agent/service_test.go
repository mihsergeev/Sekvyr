package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Тестовый бинарь с этой переменной ведет себя как сам агент: гонки службы с
// командами видны только между настоящими процессами.
func TestMain(m *testing.M) {
	if os.Getenv("SEKVYR_TEST_RUN_MAIN") == "" {
		os.Exit(m.Run())
	}
	if wait, err := time.ParseDuration(os.Getenv("SEKVYR_TEST_PANEL_TIMEOUT")); err == nil {
		panelTimeout = wait
	}
	main()
	os.Exit(0)
}

// servicePanel отвечает агенту как панель и помнит, что он прислал.
type servicePanel struct {
	sync.Mutex
	*httptest.Server
	secrets func(w http.ResponseWriter, r *http.Request) bool // true - ответ уже дан
	hang    bool
	values  string
	hits    map[string]int
	reports []map[string]string
	man     *manifest
	blob    []byte
}

func newServicePanel(t *testing.T) *servicePanel {
	t.Helper()
	p := &servicePanel{hits: map[string]int{}, values: `[{"name":"K","path":"/","value":"1"}]`}
	p.Server = httptest.NewServer(p)
	t.Cleanup(func() { p.CloseClientConnections(); p.Close() })
	return p
}

func (p *servicePanel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/machine/")
	p.Lock()
	p.hits[path]++
	hang, secrets, values, n := p.hang, p.secrets, p.values, p.hits[path]
	p.Unlock()
	if hang {
		_, _ = io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
		return
	}
	switch path {
	case "token":
		fmt.Fprintf(w, `{"access_token":"t%d"}`, n)
	case "secrets":
		if secrets != nil && secrets(w, r) {
			return
		}
		fmt.Fprintf(w, `{"project":%q,"environment":%q,"values":%s}`, r.URL.Query().Get("project"), r.URL.Query().Get("env"), values)
	case "report":
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		p.Lock()
		p.reports = append(p.reports, body)
		p.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case "enroll":
		io.WriteString(w, `{"client_id":"c","client_secret":"s","name":"n"}`)
	case "agent/manifest":
		p.Lock()
		_ = json.NewEncoder(w).Encode(p.man)
		p.Unlock()
	case "agent":
		p.Lock()
		w.Write(p.blob)
		p.Unlock()
	}
}

func (p *servicePanel) count(path string) int {
	p.Lock()
	defer p.Unlock()
	return p.hits[path]
}

func (p *servicePanel) set(change func()) {
	p.Lock()
	defer p.Unlock()
	change()
}

// lastVersion - версия из последнего отчета о файле.
func (p *servicePanel) lastVersion(file string) string {
	p.Lock()
	defer p.Unlock()
	for i := len(p.reports) - 1; i >= 0; i-- {
		if p.reports[i]["path"] == file {
			return p.reports[i]["agent_version"]
		}
	}
	return ""
}

type syncLog struct {
	sync.Mutex
	b strings.Builder
}

func (l *syncLog) Write(p []byte) (int, error) { l.Lock(); defer l.Unlock(); return l.b.Write(p) }
func (l *syncLog) String() string              { l.Lock(); defer l.Unlock(); return l.b.String() }

type node struct {
	t      *testing.T
	dir    string
	config string
	bin    string
	env    []string
}

func newNode(t *testing.T, url string, apps ...App) *node {
	t.Helper()
	dir := t.TempDir()
	n := &node{t: t, dir: dir, config: filepath.Join(dir, "etc", "agent.json"), bin: os.Args[0]}
	if err := os.MkdirAll(filepath.Join(dir, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	n.save(url, apps...)
	return n
}

func (n *node) save(url string, apps ...App) {
	n.t.Helper()
	if err := saveConfig(n.config, &Config{URL: url, ClientID: "c", ClientSecret: "s", Apps: apps}); err != nil {
		n.t.Fatal(err)
	}
}

func (n *node) app(name, hook string) App {
	return App{Project: name, Env: "prod", Out: filepath.Join(n.dir, "run", name+".env"), OnChange: hook}
}

func (n *node) command(args ...string) *exec.Cmd {
	c := exec.Command(n.bin, args...)
	c.Env = append(os.Environ(), "SEKVYR_TEST_RUN_MAIN=1", "SEKVYR_LANG=en", "STATE_DIRECTORY="+filepath.Join(n.dir, "state"))
	c.Env = append(c.Env, n.env...)
	return c
}

func (n *node) start(args ...string) (*exec.Cmd, *syncLog) {
	n.t.Helper()
	c, log := n.command(append([]string{"agent", "--config", n.config}, args...)...), &syncLog{}
	c.Stdout, c.Stderr = log, log
	if err := c.Start(); err != nil {
		n.t.Fatal(err)
	}
	n.t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	return c, log
}

func eventually(t *testing.T, what string, limit time.Duration, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(limit); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("not in %s: %s", limit, what)
}

// Приложение, убранное или перенесенное, пока у соседнего идет команда после
// изменения, служба не возвращает.
func TestRemovedAppIsNotWrittenBack(t *testing.T) {
	panel := newServicePanel(t)
	n := newNode(t, panel.URL)
	go1 := filepath.Join(n.dir, "go")
	a := n.app("a", "while [ ! -e "+go1+" ]; do sleep 0.1; done")
	b, c := n.app("b", "touch "+filepath.Join(n.dir, "b-hook")), n.app("c", "true")
	n.save(panel.URL, a, b, c)
	n.start("--interval", "1s", "--no-update")
	eventually(t, "the first file", 10*time.Second, func() bool { return exists(a.Out) })
	// Команда соседнего приложения не держит блокировку: rm и add не ждут ее.
	begin := time.Now()
	moved := filepath.Join(n.dir, "run", "moved.env")
	for _, args := range [][]string{{"rm", "--config", n.config, "b/prod"}, {"add", "--config", n.config, "c/prod", "-o", moved}} {
		if out, err := n.command(args...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %v %s", args, err, out)
		}
	}
	if took := time.Since(begin); took > 5*time.Second {
		t.Fatalf("rm and add waited for the command of another application: %s", took)
	}
	if err := os.WriteFile(go1, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the moved file", 10*time.Second, func() bool { return exists(moved) })
	if exists(b.Out) || exists(filepath.Join(n.dir, "b-hook")) {
		t.Fatal("the removed application was written or its command ran")
	}
	if exists(c.Out) {
		t.Fatal("the previous file of the moved application came back")
	}
	if copies, _ := filepath.Glob(filepath.Join(n.dir, "state", "cache3-*")); len(copies) != 2 {
		t.Fatalf("copies of values: %d, expected a and c only", len(copies))
	}
}

func TestParallelAddsKeepEveryApp(t *testing.T) {
	n := newNode(t, "http://127.0.0.1:1")
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if out, err := n.command("add", "--config", n.config, fmt.Sprintf("p%d/prod", i)).CombinedOutput(); err != nil {
				t.Errorf("add: %v %s", err, out)
			}
		}()
	}
	wg.Wait()
	cfg, err := loadConfig(n.config)
	if err != nil || len(cfg.Apps) != 20 {
		t.Fatalf("20 applications were added, %d kept, %v", len(cfg.Apps), err)
	}
}

func TestConfigLock(t *testing.T) {
	old := lockWait
	lockWait = 200 * time.Millisecond
	t.Cleanup(func() { lockWait = old })
	// Каталог только для чтения или без конфига (под): блокировки нет, и
	// ничего не ждет.
	for _, path := range []string{"/proc/nope/agent.json", filepath.Join(t.TempDir(), "none", "agent.json")} {
		for range 2 {
			if _, err := lockConfig(path); err != nil {
				t.Fatalf("%s: %v", path, err)
			}
		}
	}
	path := filepath.Join(t.TempDir(), "agent.json")
	unlock, err := lockConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockConfig(path); err == nil {
		t.Fatal("the second lock was given while the first is held")
	}
	// Удаленный файл блокировки никого не держит, и новый не путается с ним.
	if err := os.Remove(lockPath(path)); err != nil {
		t.Fatal(err)
	}
	second, err := lockConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	if _, err := lockConfig(path); err == nil {
		t.Fatal("releasing the removed lock released the new one")
	}
	second()
	if again, err := lockConfig(path); err != nil {
		t.Fatal(err)
	} else {
		again()
	}
}

// Панель, которая не отвечает, стоит кругу одного таймаута, а не двух на
// каждое приложение, и не задерживает остановку службы.
func TestHungPanelCostsOneTimeout(t *testing.T) {
	panel := newServicePanel(t)
	n := newNode(t, panel.URL)
	var apps []App
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		apps = append(apps, n.app(name, "true"))
	}
	n.save(panel.URL, apps...)
	last := apps[len(apps)-1].Out
	first, _ := n.start("--interval", "1h", "--no-update")
	eventually(t, "all files", 10*time.Second, func() bool { return exists(last) })
	eventually(t, "all reports", 15*time.Second, func() bool { return panel.count("report") == len(apps) })
	if tokens := panel.count("token"); tokens != 1 {
		t.Errorf("%d tokens in one round, expected 1", tokens)
	}
	_ = first.Process.Kill()
	_ = first.Wait()
	// Перезагрузка: каталог в tmpfs пуст, панель не отвечает.
	if err := os.RemoveAll(filepath.Join(n.dir, "run")); err != nil {
		t.Fatal(err)
	}
	panel.set(func() { panel.hang = true })
	n.env = []string{"SEKVYR_TEST_PANEL_TIMEOUT=2s"}
	begin := time.Now()
	second, _ := n.start("--interval", "1h", "--no-update")
	eventually(t, "all files from the copies", 30*time.Second, func() bool { return exists(last) })
	if took := time.Since(begin); took > 6*time.Second {
		t.Errorf("the last file took %s with a 2s timeout", took)
	}
	_ = second.Process.Kill()

	n.env = nil
	asked := panel.count("token")
	third, _ := n.start("--interval", "1h", "--no-update")
	eventually(t, "a request", 10*time.Second, func() bool { return panel.count("token") > asked })
	begin = time.Now()
	_ = third.Process.Signal(syscall.SIGTERM)
	if err := third.Wait(); err != nil {
		t.Errorf("the service did not stop cleanly: %v", err)
	}
	if took := time.Since(begin); took > 8*time.Second {
		t.Errorf("stopping took %s", took)
	}
}

// Без копии панель спрашивают по-настоящему, даже если соседнему приложению в
// этом круге она не ответила.
func TestAppWithoutCopyStillAsksThePanel(t *testing.T) {
	panel := newServicePanel(t)
	dir := t.TempDir()
	t.Setenv("STATE_DIRECTORY", dir)
	cfg := &Config{URL: panel.URL, ClientID: "c", ClientSecret: "s", Project: "a", Env: "prod", path: filepath.Join(dir, "agent.json"),
		round: &round{ctx: context.Background(), down: &netError{err: errors.New("timeout")}}}
	res, err := fetchOrCache(cfg, true)
	if err != nil || res.fallback != nil || panel.count("secrets") != 1 {
		t.Fatalf("the panel was not asked: %v", err)
	}
	// Теперь копия есть, и второго ожидания не будет.
	cfg.round = &round{ctx: context.Background(), down: &netError{err: errors.New("timeout")}}
	res, err = fetchOrCache(cfg, true)
	if err != nil || res.fallback == nil || panel.count("secrets") != 1 {
		t.Fatalf("the copy was not used: %v", err)
	}
}

// Токен круга, отозванный посреди него, - не отказ в доступе: копию значений
// из-за него терять нельзя.
func TestStaleRoundTokenIsRenewed(t *testing.T) {
	panel := newServicePanel(t)
	used := map[string]bool{}
	panel.secrets = func(w http.ResponseWriter, r *http.Request) bool {
		panel.Lock()
		defer panel.Unlock()
		bearer := r.Header.Get("Authorization")
		if used[bearer] {
			w.WriteHeader(http.StatusUnauthorized)
			return true
		}
		used[bearer] = true
		return false
	}
	dir := t.TempDir()
	t.Setenv("STATE_DIRECTORY", dir)
	shared := &round{ctx: context.Background()}
	for _, project := range []string{"a", "b"} {
		cfg := &Config{URL: panel.URL, ClientID: "c", ClientSecret: "s", Project: project, Env: "prod", path: filepath.Join(dir, "agent.json"), round: shared}
		if _, err := fetchOrCache(cfg, true); err != nil {
			t.Fatalf("%s: %v", project, err)
		}
	}
	if panel.count("secrets") != 3 {
		t.Fatalf("%d requests, expected one retry", panel.count("secrets"))
	}
}

// Значения из копии - не доставка: панель узнает только, что агент жив.
func TestCopyIsNotReportedAsApplied(t *testing.T) {
	panel := newServicePanel(t)
	n := newNode(t, panel.URL)
	n.save(panel.URL, n.app("a", "true"))
	n.start("--interval", "1s", "--no-update")
	eventually(t, "a report about the file", 10*time.Second, func() bool { return panel.lastVersion(n.app("a", "").Out) != "" })
	panel.set(func() {
		panel.secrets = func(w http.ResponseWriter, _ *http.Request) bool {
			w.WriteHeader(http.StatusInternalServerError)
			return true
		}
	})
	failed := panel.count("secrets")
	eventually(t, "a failed request", 10*time.Second, func() bool { return panel.count("secrets") > failed+1 })
	from := panel.count("report")
	eventually(t, "two more reports", 10*time.Second, func() bool { return panel.count("report") > from+2 })
	panel.Lock()
	defer panel.Unlock()
	for _, report := range panel.reports[from:] {
		if report["applied"] != "" || report["path"] != "" {
			t.Fatalf("a copy was reported as applied: %v", report)
		}
	}
}

// Предупреждения о ключах - один раз при записи файла, без значений.
func TestValueWarningsAreNotRepeated(t *testing.T) {
	panel := newServicePanel(t)
	panel.values = `[{"name":"HOST","path":"/","value":"1"},{"name":"HOST","path":"/db","value":"2"},{"name":"CERT","path":"/","value":"topsecret\r\nline"}]`
	n := newNode(t, panel.URL)
	n.save(panel.URL, n.app("a", "true"))
	_, log := n.start("--interval", "1s", "--no-update")
	eventually(t, "four rounds", 15*time.Second, func() bool { return panel.count("report") >= 4 })
	text := log.String()
	if got := strings.Count(text, "is shadowed"); got != 1 {
		t.Errorf("%d warnings about the shadowed key, expected 1", got)
	}
	if got := strings.Count(text, `"CERT" has a carriage return`); got != 1 {
		t.Errorf("%d warnings about the carriage return, expected 1", got)
	}
	if strings.Contains(text, "topsecret") {
		t.Error("a value got into the log")
	}
}

func TestPanelTextIsPlain(t *testing.T) {
	panel := newServicePanel(t)
	panel.secrets = func(w http.ResponseWriter, _ *http.Request) bool {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{"detail": "\x1b[2Jno\nsekvyr: forged\u202e " + strings.Repeat("A", 100000)})
		return true
	}
	_, err := fetch(&Config{URL: panel.URL, ClientID: "c", ClientSecret: "s", Project: "a", Env: "prod"})
	if err == nil {
		t.Fatal("a refusal passed")
	}
	if text := err.Error(); strings.ContainsAny(text, "\x1b\n\u202e") || len(text) > 400 {
		t.Fatalf("panel text is not plain: %.80q, %d bytes", text, len(text))
	}
}

func TestIntervalHasAMinimum(t *testing.T) {
	panel := newServicePanel(t)
	n := newNode(t, panel.URL)
	n.save(panel.URL, n.app("a", "true"))
	n.start("--interval", "0s", "--no-update")
	eventually(t, "the first request", 10*time.Second, func() bool { return panel.count("secrets") > 0 })
	time.Sleep(1500 * time.Millisecond)
	if got := panel.count("secrets"); got > 3 {
		t.Fatalf("%d requests in 1.5s with --interval 0s", got)
	}
}

// sekvyr run в юните приложения со своим StateDirectory берет ключ службы, а
// служба - свой каталог.
func TestRunUsesTheServiceKey(t *testing.T) {
	old := serviceState
	serviceState = t.TempDir()
	t.Cleanup(func() { serviceState, ownState = old, false })
	config := filepath.Join(t.TempDir(), "agent.json")
	ownState = true
	t.Setenv("STATE_DIRECTORY", serviceState)
	service, err := nodePublicKey(config)
	if err != nil {
		t.Fatal(err)
	}
	ownState = false
	app := t.TempDir()
	t.Setenv("STATE_DIRECTORY", app)
	if key, err := nodePublicKey(config); err != nil || key != service {
		t.Fatalf("another node key in the unit of an application: %v", err)
	}
	if exists(filepath.Join(app, "node.key")) || cacheDir(&Config{path: config}) != serviceState {
		t.Fatal("agent state went into the directory of the application")
	}
	ownState = true
	if keyPath(config) != filepath.Join(app, "node.key") {
		t.Fatal("the service does not use its own state directory")
	}
}

func TestEnrollChecksTheConfigBeforeTheToken(t *testing.T) {
	panel := newServicePanel(t)
	for _, config := range []string{"/proc/nope/agent.json", t.TempDir()} {
		if err := cmdEnroll([]string{"--url", panel.URL, "--token", "x", "--config", config, "--force"}); err == nil {
			t.Fatalf("enrolled into %s", config)
		}
	}
	if panel.count("enroll") != 0 {
		t.Fatal("the one-time token was spent although the config cannot be written")
	}
	dir := t.TempDir()
	if err := cmdEnroll([]string{"--url", panel.URL, "--token", "x", "--config", filepath.Join(dir, "agent.json")}); err != nil {
		t.Fatal(err)
	}
	// Установщик удаляет временный каталог подключения через rmdir.
	if files, _ := os.ReadDir(dir); len(files) != 1 {
		t.Fatalf("enroll left extra files: %v", files)
	}
}

// go в go.mod выбирает умолчания TLS: с прежней строкой обмен ключами был без
// постквантовой части.
func TestHybridKeyExchange(t *testing.T) {
	panel := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer panel.Close()
	res, err := panel.Client().Get(panel.URL)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.TLS.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("key exchange %v", res.TLS.CurveID)
	}
}

func sum(blob []byte) string {
	digest := sha256.Sum256(blob)
	return hex.EncodeToString(digest[:])
}

func buildVersion(t *testing.T, out, version, public string) []byte {
	t.Helper()
	cmd := exec.Command("go", "build", "-ldflags", "-X main.Version="+version+" -X main.PublicKey="+public, "-o", out, ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if text, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, text)
	}
	blob, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

func (p *servicePanel) offer(key ed25519.PrivateKey, version string, blob []byte) {
	m := &manifest{Version: version}
	m.Files = map[string]struct {
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	}{runtime.GOARCH: {SHA256: sum(blob)}}
	m.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, signedText(m)))
	p.set(func() { p.man, p.blob = m, blob })
}

func TestServiceMovesToTheInstalledVersion(t *testing.T) {
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded, dir := base64.StdEncoding.EncodeToString(public), t.TempDir()
	older := buildVersion(t, filepath.Join(dir, "1.0.0"), "1.0.0", encoded)
	newest := buildVersion(t, filepath.Join(dir, "1.0.1"), "1.0.1", encoded)
	setup := func(t *testing.T, disk []byte) (*servicePanel, *node, string) {
		panel := newServicePanel(t)
		n := newNode(t, panel.URL)
		out := n.app("a", "true")
		n.save(panel.URL, out)
		n.bin = filepath.Join(n.dir, "sekvyr")
		if err := os.WriteFile(n.bin, disk, 0o755); err != nil {
			t.Fatal(err)
		}
		return panel, n, out.Out
	}

	t.Run("after a manual update", func(t *testing.T) {
		panel, n, file := setup(t, older)
		panel.offer(key, "1.0.1", newest)
		_, log := n.start("--interval", "1s", "--update-interval", "3s")
		eventually(t, "the old version", 15*time.Second, func() bool { return panel.lastVersion(file) == "1.0.0" })
		if text, err := n.command("update", "--config", n.config).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, text)
		}
		eventually(t, "the new version in reports", 15*time.Second, func() bool { return panel.lastVersion(file) == "1.0.1" })
		time.Sleep(4 * time.Second)
		if got := strings.Count(log.String(), "restarting"); got != 1 {
			t.Fatalf("%d restarts, expected 1:\n%s", got, log)
		}
	})

	t.Run("two services with one binary", func(t *testing.T) {
		panel, n, file := setup(t, older)
		panel.offer(key, "1.0.1", newest)
		other := newNode(t, panel.URL)
		other.save(panel.URL, other.app("b", "true"))
		other.bin = n.bin
		n.start("--interval", "1s", "--update-interval", "2s")
		other.start("--interval", "1s", "--update-interval", "4s")
		for _, path := range []string{file, other.app("b", "").Out} {
			eventually(t, "the new version in "+path, 20*time.Second, func() bool { return panel.lastVersion(path) == "1.0.1" })
		}
	})

	t.Run("not after a downgrade", func(t *testing.T) {
		panel, n, file := setup(t, newest)
		panel.offer(key, "1.0.0", older)
		_, log := n.start("--interval", "1s", "--update-interval", "1s")
		eventually(t, "the current version", 15*time.Second, func() bool { return panel.lastVersion(file) == "1.0.1" })
		if text, err := n.command("update", "--config", n.config, "--allow-downgrade").CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, text)
		}
		time.Sleep(4 * time.Second)
		if panel.lastVersion(file) != "1.0.1" || strings.Contains(log.String(), "restarting") {
			t.Fatalf("the service restarted by itself after a downgrade:\n%s", log)
		}
	})

	t.Run("not into an unknown binary", func(t *testing.T) {
		panel, n, file := setup(t, older)
		_, log := n.start("--interval", "1s", "--update-interval", "2s")
		ran := filepath.Join(n.dir, "ran")
		foreign := "#!/bin/sh\ntouch " + ran + "\n"
		if err := writeFile(n.bin, foreign, 0o755); err != nil {
			t.Fatal(err)
		}
		panel.offer(key, "1.0.1", newest)
		eventually(t, "a refusal", 15*time.Second, func() bool { return strings.Contains(log.String(), "replaced with another version") })
		if disk, _ := os.ReadFile(n.bin); exists(ran) || string(disk) != foreign {
			t.Fatal("an unknown binary was run or overwritten")
		}
		seen := panel.count("report")
		eventually(t, "the service still running", 15*time.Second, func() bool { return panel.count("report") > seen })
		if panel.lastVersion(file) != "1.0.0" {
			t.Fatal("the service changed its version")
		}
	})
}
