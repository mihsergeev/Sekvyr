package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/go-logr/logr"
	api "github.com/mihsergeev/Sekvyr/operator/api/v1alpha1"
	"github.com/mihsergeev/Sekvyr/operator/internal/syncer"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func captureLogs() (context.Context, func(*testing.T) []map[string]any) {
	var out bytes.Buffer
	ctx := ctrl.LoggerInto(context.Background(), logr.FromSlogHandler(slog.NewJSONHandler(&out, nil)))
	return ctx, func(t *testing.T) []map[string]any {
		t.Helper()
		var lines []map[string]any
		for _, raw := range strings.Split(strings.TrimSpace(out.String()), "\n") {
			if raw == "" {
				continue
			}
			var line map[string]any
			if err := json.Unmarshal([]byte(raw), &line); err != nil {
				t.Fatal(err)
			}
			lines = append(lines, line)
		}
		out.Reset()
		return lines
	}
}

func expectLine(t *testing.T, lines []map[string]any, level, message, reason string) {
	t.Helper()
	if len(lines) != 1 || lines[0]["level"] != level || lines[0]["msg"] != message || reason != "" && lines[0]["reason"] != reason {
		t.Fatalf("expected one %s line %q with the reason %q, got %v", level, message, reason, lines)
	}
}

func TestFailureIsLoggedOnceUntilTheStateChanges(t *testing.T) {
	r, c, _ := fakeRuntime(t)
	ctx, lines := captureLogs()
	request := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(secretFixture())}
	reconcile := func() {
		t.Helper()
		if _, err := r.Reconcile(ctx, request); err != nil {
			t.Fatal(err)
		}
	}
	reconcile()
	expectLine(t, lines(t), "INFO", "Resource is waiting", "VerificationNotImplemented")
	if err := c.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "state", Namespace: r.Namespace}}); err != nil {
		t.Fatal(err)
	}
	reconcile()
	expectLine(t, lines(t), "ERROR", "Resource is not ready", "StateMissing")
	reconcile()
	if repeated := lines(t); len(repeated) != 0 {
		t.Fatal("an unchanged state was logged again", repeated)
	}
	// A new process has no memory of the previous lines.
	restarted := &Reconciler{Client: r.Client, APIReader: r.APIReader, Installation: r.Installation, Namespace: r.Namespace, ServiceAccount: r.ServiceAccount}
	if _, err := restarted.Reconcile(ctx, request); err != nil {
		t.Fatal(err)
	}
	expectLine(t, lines(t), "ERROR", "Resource is not ready", "StateMissing")
}

func TestLogLevelFollowsTheState(t *testing.T) {
	failed := syncStatus(api.ResourceStatus{}, 1, nil, "PanelUnavailable", false, "Plain")
	good := syncStatus(api.ResourceStatus{}, 1, &syncer.Result{Plain: true}, "", false, "Plain")
	r := &Reconciler{}
	ctx, lines := captureLogs()
	r.logState(ctx, "SekvyrSecret/app", "uid", failed)
	expectLine(t, lines(t), "ERROR", "Resource is not ready", "PanelUnavailable")
	r.logState(ctx, "SekvyrSecret/app", "uid", good)
	expectLine(t, lines(t), "INFO", "Resource is ready", "Synchronized")
	r.logState(ctx, "SekvyrSecret/app", "uid", good)
	r.logState(ctx, "SekvyrStore/app", "uid", good)
	expectLine(t, lines(t), "INFO", "Resource is ready", "Synchronized")
	r.logState(ctx, "SekvyrSecret/app", "uid", syncStatus(api.ResourceStatus{}, 1, nil, "Suspended", false, "Plain"))
	expectLine(t, lines(t), "INFO", "Resource is waiting", "Suspended")
}

func TestLogNeverNamesTheKey(t *testing.T) {
	status := withDetail(syncStatus(api.ResourceStatus{}, 1, nil, "RequiredValueMissing", false, "Plain"), `key "PRIVATE_KEY_NAME" in folder "/private-folder"`)
	encoded, _ := json.Marshal(status)
	if !strings.Contains(string(encoded), "PRIVATE_KEY_NAME") {
		t.Fatal("the status lost the key description")
	}
	ctx, lines := captureLogs()
	(&Reconciler{}).logState(ctx, "SekvyrSecret/app", "uid", status)
	got := lines(t)
	expectLine(t, got, "ERROR", "Resource is not ready", "RequiredValueMissing")
	if logged, _ := json.Marshal(got); strings.Contains(string(logged), "PRIVATE_KEY_NAME") || strings.Contains(string(logged), "private-folder") {
		t.Fatal("the log names the key", string(logged))
	}
}

func TestLostReadsAndStatusWritesAreLogged(t *testing.T) {
	resource := schema.GroupResource{Group: api.GroupVersion.Group, Resource: "sekvyrsecrets"}
	for name, test := range map[string]struct {
		failure      error
		level, cause string
	}{
		"answer":     {apierrors.NewForbidden(resource, "app", errors.New("quoted-object")), "ERROR", "Forbidden"},
		"connection": {errors.New("connection refused"), "ERROR", "connection refused"},
		"race":       {apierrors.NewConflict(resource, "app", errors.New("quoted-object")), "INFO", ""},
	} {
		t.Run(name, func(t *testing.T) {
			r, c, _ := fakeRuntime(t)
			ctx, lines := captureLogs()
			request := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(secretFixture())}
			r.Client = interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{SubResourcePatch: func(context.Context, client.Client, string, client.Object, client.Patch, ...client.SubResourcePatchOption) error {
				return test.failure
			}})
			if _, err := r.Reconcile(ctx, request); err != nil {
				t.Fatal(err)
			}
			got := lines(t)
			if len(got) != 2 {
				t.Fatal("expected the state and the failed status write", got)
			}
			message := "Cannot write the status"
			if test.level == "INFO" {
				message = "Status not written: the resource has changed"
			}
			expectLine(t, got[1:], test.level, message, "")
			if cause, _ := got[1]["err"].(string); cause != test.cause {
				t.Fatal("wrong cause", got[1])
			}
			if test.level == "INFO" {
				return
			}
			r.APIReader = interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
				return test.failure
			}})
			if _, err := r.Reconcile(ctx, request); err != nil {
				t.Fatal(err)
			}
			got = lines(t)
			expectLine(t, got, "ERROR", "Cannot read the resource", "")
			if cause, _ := got[0]["err"].(string); cause != test.cause {
				t.Fatal("wrong cause", got[0])
			}
		})
	}
}

func TestDeletedResourceIsForgotten(t *testing.T) {
	r, c, _ := fakeRuntime(t)
	ctx, _ := captureLogs()
	for _, test := range []struct {
		object client.Object
		key    string
		run    func(context.Context, ctrl.Request) (ctrl.Result, error)
	}{
		{secretFixture(), "SekvyrSecret/", r.Reconcile},
		{storeFixture(), "SekvyrStore/", (&StoreReconciler{Reconciler: r}).Reconcile},
	} {
		request := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(test.object)}
		for _, stored := range []bool{true, false} {
			if _, err := test.run(ctx, request); err != nil {
				t.Fatal(err)
			}
			if _, ok := r.logged.Load(test.key + request.Name); ok != stored {
				t.Fatal("wrong memory of the logged state", test.key, stored)
			}
			if stored {
				if err := c.Delete(ctx, test.object); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}
