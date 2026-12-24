package syncer

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	api "github.com/mihsergeev/Sekvyr/operator/api/v1alpha1"
	"github.com/mihsergeev/Sekvyr/operator/internal/installation"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const replacedUID = "56565656-5656-4656-8656-565656565656"

func pass(e Engine, cr *api.SekvyrSecret, store *api.SekvyrStore, b api.Binding, t *testing.T, value string) (Result, error) {
	t.Helper()
	if err := e.Adopt(context.Background(), cr, store, b, authorize); err != nil {
		return Result{}, err
	}
	return e.SyncPlain(context.Background(), cr, store, b, plainSnapshot(t, value), authorize)
}

func TestRecreatedResourceContinuesItsBinding(t *testing.T) {
	ctx := context.Background()
	for _, policy := range []string{"Retain", "Delete"} {
		t.Run(policy, func(t *testing.T) {
			e, cr, store, b, w := plainEngine(t)
			b.Target.DeletionPolicy = policy
			if _, err := pass(e, cr, store, b, t, "first"); err != nil {
				t.Fatal(err)
			}
			again := cr.DeepCopy()
			again.UID = replacedUID
			if policy == "Delete" {
				// The garbage collector has not removed the old target yet.
				if _, err := pass(e, again, store, b, t, "second"); Reason(err) != "OwnershipConflict" || string(targetFor(t, e).Data["TOKEN"]) != "first" {
					t.Fatal("a target of the deleted resource was taken over", err)
				}
				if err := w.Client.Delete(ctx, targetFor(t, e)); err != nil {
					t.Fatal(err)
				}
			}
			result, err := pass(e, again, store, b, t, "second")
			if err != nil || !result.Changed || string(targetFor(t, e).Data["TOKEN"]) != "second" {
				t.Fatal("the recreated resource did not synchronize", err)
			}
			if record := reviewRecord(t, e); record.CRUID != replacedUID || record.TargetUID != string(targetFor(t, e).UID) {
				t.Fatal("ownership was not recorded", record)
			}
			if owners := targetFor(t, e).OwnerReferences; policy == "Delete" && (len(owners) != 1 || owners[0].UID != replacedUID) {
				t.Fatal("the target does not follow the new resource")
			}
		})
	}
}

func TestRecreatedResourceNeverAdoptsAnythingElse(t *testing.T) {
	ctx := context.Background()
	for name, change := range map[string]func(*testing.T, *Engine, *api.SekvyrSecret, *api.SekvyrStore, *api.Binding, *reviewWriter){
		"another binding": func(_ *testing.T, _ *Engine, _ *api.SekvyrSecret, _ *api.SekvyrStore, b *api.Binding, _ *reviewWriter) {
			b.ID = "89898989-8989-4989-8989-898989898989"
		},
		"another store": func(_ *testing.T, _ *Engine, _ *api.SekvyrSecret, s *api.SekvyrStore, _ *api.Binding, _ *reviewWriter) {
			s.UID = "79797979-7979-4979-8979-797979797979"
		},
		"another source": func(_ *testing.T, _ *Engine, _ *api.SekvyrSecret, _ *api.SekvyrStore, b *api.Binding, _ *reviewWriter) {
			b.Source.Environment = "other"
		},
		"replaced target": func(t *testing.T, e *Engine, _ *api.SekvyrSecret, _ *api.SekvyrStore, _ *api.Binding, w *reviewWriter) {
			old := targetFor(t, *e)
			if w.Client.Delete(ctx, old) != nil {
				t.Fatal("target was not deleted")
			}
			foreign := &corev1.Secret{Type: corev1.SecretTypeOpaque, Data: old.Data}
			foreign.Name, foreign.Namespace, foreign.UID = old.Name, old.Namespace, "bcbcbcbc-bcbc-4cbc-8cbc-bcbcbcbcbcbc"
			if w.Client.Create(ctx, foreign) != nil {
				t.Fatal("foreign target was not created")
			}
		},
		"HA": func(_ *testing.T, e *Engine, _ *api.SekvyrSecret, _ *api.SekvyrStore, _ *api.Binding, _ *reviewWriter) {
			e.Config.HA = &installation.HAConfig{}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, cr, store, b, w := plainEngine(t)
			if _, err := pass(e, cr, store, b, t, "first"); err != nil {
				t.Fatal(err)
			}
			again := cr.DeepCopy()
			again.UID = replacedUID
			change(t, &e, again, store, &b, w)
			w.events = nil
			if err := e.Adopt(ctx, again, store, b, authorize); err != nil || len(w.events) != 0 {
				t.Fatal("ownership moved", err, w.events)
			}
			if _, err := e.Preflight(ctx, again, store, b); err == nil {
				t.Fatal("a foreign target was accepted")
			}
		})
	}
	e, cr, store, b, w := plainEngine(t)
	if _, err := pass(e, cr, store, b, t, "first"); err != nil {
		t.Fatal(err)
	}
	again := cr.DeepCopy()
	again.UID = replacedUID
	denied := func(context.Context) error { return fail("AuthorizationChanged") }
	w.events = nil
	if err := e.Adopt(ctx, again, store, b, denied); Reason(err) != "AuthorizationChanged" || len(w.events) != 0 {
		t.Fatal("ownership moved without a current authorization", err)
	}
}

func TestFullStateForgetsOnlyAbandonedBindings(t *testing.T) {
	ctx := context.Background()
	fill := func(t *testing.T, e Engine, w *reviewWriter, storeUID string, plain bool) {
		t.Helper()
		secret, state, err := e.state().load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for n := len(state.Bindings); n < maxBindings; n++ {
			id := fmt.Sprintf("99999999-9999-4999-8999-%012d", n)
			r := Record{Mode: "Plain", CRUID: replacedUID, CRName: "old", StoreUID: storeUID, BindingID: id, Identity: "x", TargetName: "old"}
			if !plain {
				_, head, _ := reviewReader(t, false, true)
				r.Mode, r.Head = "", &head
			}
			state.Bindings[storeUID+"/"+id] = r
		}
		secret.Data[StateKey], _ = json.Marshal(state)
		if err := w.Client.Update(ctx, secret); err != nil {
			t.Fatal(err)
		}
	}
	for name, test := range map[string]struct {
		live, plain, fits bool
	}{
		"plain bindings removed from the store": {true, true, true},
		"plain bindings of a deleted store":     {false, true, true},
		"e2e2 bindings removed from the store":  {true, false, false},
		"e2e2 bindings of a deleted store":      {false, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			e, cr, store, b, w := plainEngine(t)
			store.Spec.Bindings = []api.Binding{b}
			uid := string(store.UID)
			if !test.live {
				uid = "79797979-7979-4979-8979-797979797979"
			}
			if err := w.Client.Create(ctx, store.DeepCopy()); err != nil {
				t.Fatal(err)
			}
			fill(t, e, w, uid, test.plain)
			expected := e.expected(cr, store, b)
			_, err := e.state().update(ctx, uid+"/x", expected, authorize, func(*Record) error { return nil })
			if test.fits != (err == nil) || !test.fits && Reason(err) != "StateCapacity" {
				t.Fatal("unexpected capacity decision", err)
			}
		})
	}
	// Bindings that the store still names are never forgotten.
	e, cr, store, b, w := plainEngine(t)
	fill(t, e, w, string(store.UID), true)
	_, state, _ := e.state().load(ctx)
	for _, r := range state.Bindings {
		kept := b
		kept.ID = r.BindingID
		store.Spec.Bindings = append(store.Spec.Bindings, kept)
	}
	if err := w.Client.Create(ctx, store.DeepCopy()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.state().update(ctx, "new", e.expected(cr, store, b), authorize, func(*Record) error { return nil }); Reason(err) != "StateCapacity" {
		t.Fatal("a working binding was forgotten", err)
	}
}

func TestDroppedRestartIsNotReportedAsReady(t *testing.T) {
	ctx := context.Background()
	for _, reason := range []string{"RolloutInvalidated", "Cancelled"} {
		t.Run(reason, func(t *testing.T) {
			e, cr, store, b, w := rolloutSetup(t)
			b.Encryption = api.Encryption{Mode: "Plain"}
			b.Source.ViewID, b.Source.Environment = "", "test"
			if _, err := pass(e, cr, store, b, t, "first"); err != nil {
				t.Fatal(err)
			}
			deployment := testDeployment(e)
			if err := w.Client.Create(ctx, deployment); err != nil {
				t.Fatal(err)
			}
			started, err := pass(e, cr, store, b, t, "second")
			if err != nil || started.RolloutGuard == nil {
				t.Fatal("the change was not armed", err)
			}
			if reason == "Cancelled" {
				err = e.CancelRollout(ctx, cr, store, b, authorize)
			} else {
				store.Generation++
			}
			if err != nil {
				t.Fatal(err)
			}
			status := func() (bool, string) {
				result, err := pass(e, cr, store, b, t, "second")
				if err != nil || result.RolloutReason != reason || result.RolloutGuard != nil {
					t.Fatal("unexpected pass", err, result.RolloutReason)
				}
				out := e.withoutGuard(ctx, cr, store, b, result.RolloutReason)
				return out.Ready, out.Reason
			}
			if ready, got := status(); ready || got != "RestartRequired" {
				t.Fatal("a dropped restart looks finished", got)
			}
			// The administrator restarts the Deployment by hand.
			if err := w.Client.Get(ctx, client.ObjectKeyFromObject(deployment), deployment); err != nil {
				t.Fatal(err)
			}
			for stamp, want := range map[string]bool{"2026-01-01T00:59:59Z": false, "2026-01-01T03:00:00+01:00": true} {
				deployment.Spec.Template.Annotations = map[string]string{"kubectl.kubernetes.io/restartedAt": stamp}
				if err := w.Client.Update(ctx, deployment); err != nil {
					t.Fatal(err)
				}
				if ready, got := status(); ready != want {
					t.Fatal(stamp, got)
				}
			}
			// A Deployment that is gone runs nothing.
			if err := w.Client.Delete(ctx, deployment); err != nil {
				t.Fatal(err)
			}
			if ready, _ := status(); !ready {
				t.Fatal("a removed Deployment blocks readiness")
			}
		})
	}
	e, cr, store, b, w := rolloutSetup(t)
	b.Encryption = api.Encryption{Mode: "Plain"}
	b.Source.ViewID, b.Source.Environment = "", "test"
	_, _ = pass(e, cr, store, b, t, "first")
	_ = w.Client.Create(ctx, testDeployment(e))
	done, err := pass(e, cr, store, b, t, "second")
	if err != nil {
		t.Fatal(err)
	}
	if err := done.RolloutGuard.MarkApplied(ctx, reviewRecord(t, e).Rollout.Intent.Deployments[0]); err != nil {
		t.Fatal(err)
	}
	store.Generation++
	if out := e.withoutGuard(ctx, cr, store, b, "RolloutInvalidated"); !out.Ready || out.Reason != "RolloutInvalidated" {
		t.Fatal("a finished restart is reported as missing", out.Reason)
	}
}

func TestRuntimeAdoptsBeforeTheOwnershipCheck(t *testing.T) {
	f := newPlainRuntimeFixture(t)
	if _, err := f.sync(); err != nil {
		t.Fatal(err)
	}
	f.cr.UID = types.UID(replacedUID)
	result, err := f.sync()
	if err != nil || result.Changed {
		t.Fatal("the recreated resource did not continue", err)
	}
	if err := f.writer.Client.Get(context.Background(), client.ObjectKey{Namespace: f.engine.Config.Namespace, Name: "target"}, &corev1.Secret{}); apierrors.IsNotFound(err) {
		t.Fatal("the retained target was lost")
	}
}
