package syncer

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"testing"

	api "github.com/mihsergeev/Sekvyr/operator/api/v1alpha1"
	"github.com/mihsergeev/Sekvyr/operator/internal/panelauth"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// folderSnapshot builds a panel answer from path, name, value triples. An empty
// folder is a panel before 1.2.5: it has already kept one value per name.
func folderSnapshot(t *testing.T, folder string, rows ...[3]string) *panelauth.PlainSnapshot {
	t.Helper()
	values := []map[string]string{}
	for _, row := range rows {
		values = append(values, map[string]string{"path": row[0], "name": row[1], "value": row[2]})
	}
	answer := map[string]any{"project": "app", "environment": "test", "values": values, "e2e": false, "project_key": nil}
	if folder != "" {
		answer["folder"] = folder
	}
	raw, _ := json.Marshal(answer)
	snapshot, err := panelauth.DecodePlainSnapshot(raw, "app", "test")
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func targetText(t *testing.T, e Engine) map[string]string {
	t.Helper()
	out := map[string]string{}
	for name, value := range targetFor(t, e).Data {
		out[name] = string(value)
	}
	return out
}

func selected(required bool) api.Selection {
	return api.Selection{Mode: "Keys", Keys: []api.SelectedKey{
		{Path: "/app", Name: "DB_URL", TargetKey: "DATABASE", Required: &required},
		{Path: "/app", Name: "TOKEN", TargetKey: "TOKEN"}}}
}

func TestPlainSameNameInAnotherFolderKeepsTheSelectedKey(t *testing.T) {
	allow := func(context.Context) error { return nil }
	for _, mode := range []string{"All", "required", "optional"} {
		t.Run(mode, func(t *testing.T) {
			e, cr, store, b, _ := plainEngine(t)
			b.Source.PathPrefix = "/app"
			key := "DB_URL"
			if mode != "All" {
				b.Selection, key = selected(mode == "required"), "DATABASE"
			}
			// The panel answers with the folder only, whatever other folders hold.
			full := folderSnapshot(t, "/app", [3]string{"/app", "DB_URL", "app-db"}, [3]string{"/app", "TOKEN", "app-token"})
			if _, err := e.SyncPlain(context.Background(), cr, store, b, full, allow); err != nil {
				t.Fatal(err)
			}
			want := map[string]string{key: "app-db", "TOKEN": "app-token"}
			if got := targetText(t, e); !maps.Equal(got, want) {
				t.Fatal("selected keys are wrong", got)
			}
			before := targetFor(t, e).ResourceVersion

			// An older panel hides /app/DB_URL behind /other/DB_URL.
			hidden := folderSnapshot(t, "", [3]string{"/app", "TOKEN", "changed-token"}, [3]string{"/other", "DB_URL", "public-canary"})
			_, err := e.SyncPlain(context.Background(), cr, store, b, hidden, allow)
			if Reason(err) != "SourceIncomplete" || !strings.Contains(Detail(err), `name "DB_URL" in folder "/other"`) || strings.Contains(Detail(err), "canary") {
				t.Fatal("a possibly hidden key was not reported", err, Detail(err))
			}
			if targetFor(t, e).ResourceVersion != before {
				t.Fatal("an incomplete answer changed the Secret")
			}

			// A confirmed complete answer is proof of deletion.
			gone := folderSnapshot(t, "/app", [3]string{"/app", "TOKEN", "app-token"})
			_, err = e.SyncPlain(context.Background(), cr, store, b, gone, allow)
			if mode == "required" {
				if Reason(err) != "RequiredValueMissing" || Detail(err) != `name "DB_URL" in folder "/app"` {
					t.Fatal("a missing required key is not named", err, Detail(err))
				}
			} else if err != nil || !maps.Equal(targetText(t, e), map[string]string{"TOKEN": "app-token"}) {
				t.Fatal("a deleted key stayed in the Secret", err)
			}
		})
	}
}

func TestPlainOldPanelStillDeletesAKeyThatIsReallyGone(t *testing.T) {
	allow := func(context.Context) error { return nil }
	e, cr, store, b, _ := plainEngine(t)
	b.Source.PathPrefix = "/app"
	first := folderSnapshot(t, "", [3]string{"/app", "DB_URL", "app-db"}, [3]string{"/app", "TOKEN", "app-token"})
	if _, err := e.SyncPlain(context.Background(), cr, store, b, first, allow); err != nil {
		t.Fatal(err)
	}
	// No other folder has the name, so nothing can hide it.
	second := folderSnapshot(t, "", [3]string{"/app", "TOKEN", "app-token"}, [3]string{"/other", "UNRELATED", "x"})
	if _, err := e.SyncPlain(context.Background(), cr, store, b, second, allow); err != nil {
		t.Fatal(err)
	}
	if got := targetText(t, e); !maps.Equal(got, map[string]string{"TOKEN": "app-token"}) {
		t.Fatal("a deleted key stayed in the Secret", got)
	}
}

func TestPlainOptionalKeyMissingFromTheStartDoesNotStopAnOldPanel(t *testing.T) {
	e, cr, store, b, _ := plainEngine(t)
	b.Source.PathPrefix = "/app"
	b.Selection = selected(false)
	snapshot := folderSnapshot(t, "", [3]string{"/app", "TOKEN", "app-token"}, [3]string{"/other", "DB_URL", "other"})
	for range 2 {
		if _, err := e.SyncPlain(context.Background(), cr, store, b, snapshot, func(context.Context) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPlainAllKeepsThePanelRuleForEqualNames(t *testing.T) {
	allow := func(context.Context) error { return nil }
	rows := [][3]string{{"/", "DB_URL", "root"}, {"/app", "DB_URL", "app"}, {"/app/sub", "DB_URL", "nested"}, {"/apple", "DB_URL", "sibling"}, {"/other", "DB_URL", "other"}}
	for prefix, want := range map[string]string{"/": "other", "/app": "nested", "/apple": "sibling"} {
		e, cr, store, b, _ := plainEngine(t)
		b.Source.PathPrefix = prefix
		if _, err := e.SyncPlain(context.Background(), cr, store, b, folderSnapshot(t, prefix, rows...), allow); err != nil {
			t.Fatal(prefix, err)
		}
		if got := targetText(t, e); !maps.Equal(got, map[string]string{"DB_URL": want}) {
			t.Fatal(prefix, got)
		}
	}
}

func TestPlainKeysSelectEqualNamesByExactFolder(t *testing.T) {
	e, cr, store, b, _ := plainEngine(t)
	b.Selection = api.Selection{Mode: "Keys", Keys: []api.SelectedKey{{Path: "/app", Name: "DB_URL", TargetKey: "APP"}, {Path: "/other", Name: "DB_URL", TargetKey: "OTHER"}}}
	snapshot := folderSnapshot(t, "/", [3]string{"/app", "DB_URL", "app"}, [3]string{"/other", "DB_URL", "other"})
	if _, err := e.SyncPlain(context.Background(), cr, store, b, snapshot, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if got := targetText(t, e); !maps.Equal(got, map[string]string{"APP": "app", "OTHER": "other"}) {
		t.Fatal(got)
	}
}

func TestPlainForeignKeyDoesNotStopTheBindingAndASelectedOneIsNamed(t *testing.T) {
	allow := func(context.Context) error { return nil }
	e, cr, store, b, _ := plainEngine(t)
	b.Source.PathPrefix = "/app"
	foreign := folderSnapshot(t, "", [3]string{"/..", strings.Repeat("N", 200), "x"}, [3]string{"/app", "TOKEN", "one"})
	if _, err := e.SyncPlain(context.Background(), cr, store, b, foreign, allow); err != nil {
		t.Fatal("a key outside the binding stopped it", err)
	}
	bad := folderSnapshot(t, "/app", [3]string{"/app", "smtp/host", "public-canary"}, [3]string{"/app", "TOKEN", "two"})
	_, err := e.SyncPlain(context.Background(), cr, store, b, bad, allow)
	if Reason(err) != "InvalidTargetKey" || Detail(err) != `name "smtp/host" in folder "/app"` || strings.Contains(err.Error(), "smtp") {
		t.Fatal("the key at fault is not named", err, Detail(err))
	}
	if got := targetText(t, e); !maps.Equal(got, map[string]string{"TOKEN": "one"}) {
		t.Fatal("a failed synchronization changed the Secret", got)
	}
}

// bindWriter fails around the state write that follows the target create.
type bindWriter struct {
	*reviewWriter
	afterCreate func()
	failures    int
	created     bool
}

func (w *bindWriter) Create(ctx context.Context, o client.Object, opts ...client.CreateOption) error {
	err := w.reviewWriter.Create(ctx, o, opts...)
	w.created = err == nil
	if w.afterCreate != nil {
		w.afterCreate()
	}
	return err
}
func (w *bindWriter) Update(ctx context.Context, o client.Object, opts ...client.UpdateOption) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if secret, ok := o.(*corev1.Secret); ok && secret.Name == "state" && w.created && w.failures > 0 {
		w.failures--
		return errors.New("synthetic 503")
	}
	return w.reviewWriter.Update(ctx, o, opts...)
}

func TestTargetUIDSurvivesShutdownAndTemporaryFailure(t *testing.T) {
	allow := func(context.Context) error { return nil }
	for _, mode := range []string{"503", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			e, cr, store, b, base := plainEngine(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			writer := &bindWriter{reviewWriter: base}
			if mode == "503" {
				writer.failures = 2
			} else {
				writer.afterCreate = cancel
			}
			e.Writer = writer
			if _, err := e.SyncPlain(ctx, cr, store, b, plainSnapshot(t, "one"), allow); err != nil {
				t.Fatal("the created Secret was not bound", err)
			}
			if reviewRecord(t, e).TargetUID != string(targetFor(t, e).UID) {
				t.Fatal("the target UID was not recorded")
			}
			if _, err := e.SyncPlain(context.Background(), cr, store, b, plainSnapshot(t, "two"), allow); err != nil {
				t.Fatal("the binding did not continue", err)
			}
		})
	}
}

func TestCrashBeforeTheUIDRecordStaysAmbiguous(t *testing.T) {
	allow := func(context.Context) error { return nil }
	e, cr, store, b, base := plainEngine(t)
	healthy := e.Writer
	e.Writer = &bindWriter{reviewWriter: base, afterCreate: func() { panic("process killed") }}
	func() {
		defer func() { _ = recover() }()
		_, _ = e.SyncPlain(context.Background(), cr, store, b, plainSnapshot(t, "one"), allow)
	}()
	e.Writer = healthy
	if _, err := e.SyncPlain(context.Background(), cr, store, b, plainSnapshot(t, "two"), allow); Reason(err) != "StateAmbiguous" {
		t.Fatal("a Secret without a recorded UID was adopted", err)
	}
	if got := targetText(t, e); got["TOKEN"] != "one" {
		t.Fatal("an unbound Secret was changed")
	}
}
