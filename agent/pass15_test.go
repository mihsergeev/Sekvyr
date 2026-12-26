package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func pass15Config(t *testing.T, out string) (string, *Config) {
	t.Helper()
	t.Setenv("STATE_DIRECTORY", t.TempDir())
	old := ownState
	ownState = true
	t.Cleanup(func() { ownState = old })
	path := filepath.Join(t.TempDir(), "agent.json")
	cfg := &Config{URL: "https://panel", ClientID: "m", ClientSecret: "s", path: path,
		Apps: []App{{Project: "shop", Env: "prod", Out: out}}}
	if err := saveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	return path, cfg
}

// Агент до 1.0.10 отметок о записи не ставил: его файл узнается по копии значений.
func TestRemoveKnowsTheFileOfAnOlderAgent(t *testing.T) {
	values := []value{{"A", "/", "secret"}}
	text, _ := renderEnv(values)
	for content, left := range map[string]bool{text: false, "services:\n": true, "": true} {
		out := filepath.Join(t.TempDir(), "shop.env")
		path, cfg := pass15Config(t, out)
		copied := values
		if content == "" {
			copied = nil // пустая копия не доказывает, что пустой файл - наш
		}
		if err := saveCache(cfg.forApp(cfg.Apps[0]), &secretsResponse{Project: "shop", Environment: "prod", Values: copied}); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(out, []byte(content), 0o400); err != nil {
			t.Fatal(err)
		}
		if err := cmdRemove([]string{"--config", path, "shop/prod"}); err != nil {
			t.Fatal(err)
		}
		if exists(out) != left {
			t.Errorf("%q: файл остался=%v, ждали %v", content, exists(out), left)
		}
	}
}

func TestAddStoresAnAbsolutePath(t *testing.T) {
	path, _ := pass15Config(t, "/run/sekvyr/other.env")
	t.Chdir(t.TempDir())
	if err := cmdAdd([]string{"--config", path, "-o", ".env", "--on-change", "true", "app/prod"}); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	here, _ := os.Getwd()
	if got := cfg.Apps[len(cfg.Apps)-1].Out; got != filepath.Join(here, ".env") {
		t.Errorf("путь %q", got)
	}
}

// Отметка о команде появляется раньше нового содержимого и только при его смене.
func TestTheHookIsRecordedBeforeTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.env")
	for _, want := range []bool{true, false} {
		called := false
		changed, err := syncAgentFile(path, "A=1\n", 0o400, func() {
			called = true
			if exists(path) {
				t.Error("файл заменен раньше отметки")
			}
		})
		if err != nil || changed != want || called != want {
			t.Errorf("changed %v, called %v, err %v", changed, called, err)
		}
	}
}

func TestValuesThatDoNotSurviveTheConsumerAreNamed(t *testing.T) {
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = write
	warnValues("shop/prod", []value{
		{"PLAIN_1", "/", "x"}, {"smtp.host", "/", "x"}, {"1num", "/", "x"},
		{"CERTS", "/", strings.Repeat("a", maxEnvString)}, {"ODD", "/", "a\uffffb"},
	})
	os.Stderr = old
	_ = write.Close()
	raw, _ := io.ReadAll(read)
	text := string(raw)
	for _, want := range []string{"1num, smtp.host", `"CERTS"`, `"ODD"`} {
		if !strings.Contains(text, want) {
			t.Errorf("нет %s в %q", want, text)
		}
	}
	if strings.Contains(text, "PLAIN_1") || len(text) > 2000 {
		t.Errorf("лишнее: %d байт", len(text))
	}
}
