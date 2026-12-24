package syncer

import (
	"context"
	"slices"
	"sort"
	"time"

	api "github.com/mihsergeev/Sekvyr/operator/api/v1alpha1"
	"github.com/mihsergeev/Sekvyr/operator/internal/rollout"
	"github.com/mihsergeev/Sekvyr/operator/internal/witness"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
)

func (e Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e Engine) confirmRolloutAuthorization(ctx context.Context, key string, expected Record, head witness.Head, targetUID, hash string) error {
	if err := e.state().confirm(ctx, key, expected, head, targetUID); err != nil {
		return err
	}
	_, state, err := e.state().load(ctx)
	if err != nil {
		return err
	}
	record, ok := state.Bindings[key]
	if !ok || !sameIdentity(record, expected) || !recordHeadMatches(record, head) || record.TargetUID != targetUID || record.Rollout == nil || record.Rollout.Cancelled || record.Rollout.IntentHash != hash {
		return fail("RolloutAuthorizationChanged")
	}
	return nil
}

type rolloutGuard struct {
	engine                    Engine
	key                       string
	expected                  Record
	head                      witness.Head
	targetUID, revision, hash string
	data                      map[string][]byte
	revalidate                func(context.Context) error
}

func (e Engine) rolloutGuard(cr *api.SekvyrSecret, store *api.SekvyrStore, b api.Binding, head witness.Head, target *corev1.Secret, data map[string][]byte, a *rollout.Authorization, revalidate func(context.Context) error) rollout.Guard {
	if a == nil || a.Cancelled || !rollout.ValidAuthorization(a) {
		return nil
	}
	expected := e.expected(cr, store, b)
	copied := map[string][]byte{}
	for k, v := range data {
		copied[k] = append([]byte(nil), v...)
	}
	return &rolloutGuard{engine: e, key: expected.StoreUID + "/" + expected.BindingID, expected: expected, head: head, targetUID: string(target.UID), revision: a.Intent.Revision, hash: a.IntentHash, data: copied, revalidate: revalidate}
}
func (g *rolloutGuard) record(ctx context.Context) (Record, error) {
	_, state, err := g.engine.state().load(ctx)
	if err != nil {
		return Record{}, err
	}
	r, ok := state.Bindings[g.key]
	if !ok || !sameIdentity(r, g.expected) || r.TargetUID != g.targetUID || !recordHeadMatches(r, g.head) || r.Rollout == nil || r.Rollout.Cancelled || r.Rollout.IntentHash != g.hash || r.Rollout.Intent.Revision != g.revision {
		return Record{}, &rollout.Error{Reason: "RolloutStateAmbiguous"}
	}
	return r, nil
}
func (g *rolloutGuard) Confirm(ctx context.Context, target *corev1.Secret, i rollout.Intent) error {
	if target == nil || string(target.UID) != g.targetUID || target.Name != g.expected.TargetName || target.Namespace != g.engine.Config.Namespace || !target.DeletionTimestamp.IsZero() || !equalData(target.Data, g.data) || target.Annotations[revisionAnnotation] != g.revision {
		return &rollout.Error{Reason: "RolloutTargetChanged"}
	}
	checkpoint := target.Annotations[checkpointAnnotation]
	if g.expected.Mode == "Plain" {
		if checkpoint != "" {
			return &rollout.Error{Reason: "RolloutTargetChanged"}
		}
	} else {
		var observed witness.Head
		if strict([]byte(checkpoint), &observed, 16<<10) != nil || observed != g.head {
			return &rollout.Error{Reason: "RolloutTargetChanged"}
		}
	}
	parsed, err := rollout.Decode(target.Annotations[intentAnnotation])
	if err != nil {
		return &rollout.Error{Reason: "IntentInvalid"}
	}
	got, err := rollout.Hash(parsed)
	if err != nil || got != g.hash {
		return &rollout.Error{Reason: "RolloutStateAmbiguous"}
	}
	requested, err := rollout.Hash(i)
	if err != nil || requested != g.hash {
		return &rollout.Error{Reason: "RolloutStateAmbiguous"}
	}
	_, err = g.record(ctx)
	return err
}
func (g *rolloutGuard) Applied(ctx context.Context, d rollout.DeploymentRef) (bool, error) {
	r, err := g.record(ctx)
	if err != nil {
		return false, err
	}
	for _, done := range r.Rollout.Applied {
		if done == d {
			return true, nil
		}
	}
	return false, nil
}
func (g *rolloutGuard) MarkApplied(ctx context.Context, d rollout.DeploymentRef) error {
	_, err := g.engine.state().update(ctx, g.key, g.expected, g.revalidate, func(r *Record) error {
		if r.TargetUID != g.targetUID || !recordHeadMatches(*r, g.head) || r.Rollout == nil || r.Rollout.Cancelled || r.Rollout.IntentHash != g.hash {
			return &rollout.Error{Reason: "RolloutStateAmbiguous"}
		}
		found := false
		for _, wanted := range r.Rollout.Intent.Deployments {
			if wanted == d && d.UID != "" {
				found = true
			}
		}
		if !found {
			return &rollout.Error{Reason: "DeploymentReplaced"}
		}
		for _, done := range r.Rollout.Applied {
			if done == d {
				return nil
			}
		}
		r.Rollout.Applied = append(r.Rollout.Applied, d)
		sort.Slice(r.Rollout.Applied, func(a, b int) bool { return r.Rollout.Applied[a].Name < r.Rollout.Applied[b].Name })
		return nil
	})
	return err
}
func (g *rolloutGuard) Cancel(ctx context.Context) error {
	_, err := g.engine.state().update(ctx, g.key, g.expected, g.revalidate, func(r *Record) error {
		if r.TargetUID != g.targetUID || !recordHeadMatches(*r, g.head) || r.Rollout == nil || r.Rollout.IntentHash != g.hash || r.Rollout.Intent.Revision != g.revision {
			return fail("RolloutAuthorizationChanged")
		}
		r.Rollout.Cancelled = true
		return nil
	})
	return err
}

// CancelRollout invalidates an existing protected candidate after a terminal
// authorization failure. It never fetches panel data or writes the target.
func (e Engine) CancelRollout(ctx context.Context, cr *api.SekvyrSecret, store *api.SekvyrStore, b api.Binding, revalidate func(context.Context) error) error {
	expected := e.expected(cr, store, b)
	key := expected.StoreUID + "/" + expected.BindingID
	_, state, err := e.state().load(ctx)
	if err != nil {
		return err
	}
	record, exists := state.Bindings[key]
	if !exists {
		return nil
	}
	if !sameIdentity(record, expected) {
		return fail("OwnershipConflict")
	}
	if record.Rollout == nil || !record.Rollout.Intent.Eligible {
		return nil
	}
	if record.Rollout.Intent.Context != rollout.NewContext(cr, store, b, e.Config.BootstrapGeneration, record.TargetUID) {
		// Different generations already invalidate the old intent. A stale
		// cancellation must neither revoke a newer context nor block data sync.
		return nil
	}
	hash := record.Rollout.IntentHash
	_, err = e.state().update(ctx, key, expected, revalidate, func(r *Record) error {
		if r.TargetUID != record.TargetUID || r.Mode != record.Mode || (r.Mode == "Plain" && (r.Head != nil || record.Head != nil)) || (r.Mode != "Plain" && (r.Head == nil || record.Head == nil || *r.Head != *record.Head)) || r.Rollout == nil || r.Rollout.IntentHash != hash || r.Rollout.Intent.Context != rollout.NewContext(cr, store, b, e.Config.BootstrapGeneration, record.TargetUID) {
			return nil
		}
		r.Rollout.Cancelled = true
		return nil
	})
	return err
}

// withoutGuard describes a pass that may not restart anything. A restart dropped
// before it reached every Deployment is not a success: the application still runs
// with the previous value.
func (e Engine) withoutGuard(ctx context.Context, cr *api.SekvyrSecret, store *api.SekvyrStore, b api.Binding, reason string) rollout.Result {
	switch reason {
	case "Cancelled", "RolloutInvalidated":
		if e.restartMissing(ctx, cr, store, b) {
			return rollout.Result{Reason: "RestartRequired"}
		}
		return rollout.Result{Ready: true, Reason: reason}
	case "InitialCreate", "Ineligible":
		return rollout.Result{Ready: true, Reason: reason}
	}
	return blockedRollout(reason)
}

func (e Engine) restartMissing(ctx context.Context, cr *api.SekvyrSecret, store *api.SekvyrStore, b api.Binding) bool {
	expected := e.expected(cr, store, b)
	_, state, err := e.state().load(ctx)
	record, exists := state.Bindings[expected.StoreUID+"/"+expected.BindingID]
	if err != nil || !exists || record.Rollout == nil {
		return true
	}
	changed, err := time.Parse(time.RFC3339Nano, record.Rollout.Intent.LastChangeAt)
	if err != nil {
		return true
	}
	// The annotation of kubectl rollout restart has whole seconds.
	changed = changed.Truncate(time.Second)
	for _, ref := range record.Rollout.Intent.Deployments {
		if slices.Contains(record.Rollout.Applied, ref) {
			continue
		}
		var d appsv1.Deployment
		err := e.Reader.Get(ctx, types.NamespacedName{Namespace: e.Config.Namespace, Name: ref.Name}, &d)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return true
		}
		restarted, err := time.Parse(time.RFC3339, d.Spec.Template.Annotations["kubectl.kubernetes.io/restartedAt"])
		if d.CreationTimestamp.Time.Before(changed) && (err != nil || restarted.Before(changed)) {
			return true
		}
	}
	return false
}

// matchesUnresolvedIntent checks whether the public marker can be repaired
// solely by filling empty UIDs from the already-authorized protected intent.
func matchesUnresolvedIntent(i rollout.Intent, a *rollout.Authorization) bool {
	if len(i.Deployments) != len(a.Intent.Deployments) {
		return false
	}
	i.Deployments = append([]rollout.DeploymentRef(nil), i.Deployments...)
	for n := range i.Deployments {
		if i.Deployments[n].UID == "" {
			i.Deployments[n].UID = a.Intent.Deployments[n].UID
		}
	}
	hash, err := rollout.Hash(i)
	return err == nil && hash == a.IntentHash
}

// Equal plaintext never creates eligibility. Only exact protected authorization
// may resume, including one-time completion of a previously unresolved UID.
func (e Engine) resumeRollout(ctx context.Context, cr *api.SekvyrSecret, store *api.SekvyrStore, b api.Binding, head witness.Head, target *corev1.Secret, data map[string][]byte, revalidate func(context.Context) error) (rollout.Guard, string) {
	expected := e.expected(cr, store, b)
	key := expected.StoreUID + "/" + expected.BindingID
	_, state, err := e.state().load(ctx)
	if err != nil {
		return nil, "RolloutStateAmbiguous"
	}
	r, ok := state.Bindings[key]
	if !ok || !sameIdentity(r, expected) || !recordHeadMatches(r, head) || r.TargetUID != string(target.UID) || r.Rollout == nil {
		return nil, "RolloutStateAmbiguous"
	}
	if r.Rollout.Cancelled {
		return nil, "Cancelled"
	}
	current, err := rollout.Decode(target.Annotations[intentAnnotation])
	if err != nil {
		return nil, "RolloutStateAmbiguous"
	}
	targetHash, err := rollout.Hash(current)
	if err != nil || current.Revision != target.Annotations[revisionAnnotation] {
		return nil, "RolloutStateAmbiguous"
	}
	hash := r.Rollout.IntentHash
	if targetHash != hash {
		if !matchesUnresolvedIntent(current, r.Rollout) {
			return nil, "RolloutStateAmbiguous"
		}
		// Protected UID resolution may have succeeded before the target write failed.
		current = r.Rollout.Intent
	}
	if !current.Eligible {
		return nil, "Ineligible"
	}
	if current.Context != rollout.NewContext(cr, store, b, e.Config.BootstrapGeneration, string(target.UID)) {
		return nil, "RolloutInvalidated"
	}
	reason := rollout.Allowed(e.RolloutPolicy, cr, store, b)
	if reason != "" {
		return e.rolloutGuard(cr, store, b, head, target, data, r.Rollout, revalidate), reason
	}
	resolved, reason := rollout.Resolve(ctx, e.Reader, current)
	resolvedHash, _ := rollout.Hash(resolved)
	if resolvedHash != hash {
		if revalidate(ctx) != nil {
			return nil, "RolloutAuthorizationChanged"
		}
		updated, updateErr := e.state().update(ctx, key, expected, revalidate, func(record *Record) error {
			if !recordHeadMatches(*record, head) || record.TargetUID != string(target.UID) || record.Rollout == nil || record.Rollout.Cancelled || record.Rollout.IntentHash != hash {
				return fail("HeadChanged")
			}
			record.Rollout.Intent = resolved
			record.Rollout.IntentHash = resolvedHash
			return nil
		})
		if updateErr != nil {
			return nil, "RolloutStateAmbiguous"
		}
		r = updated
	}
	if resolvedHash != targetHash {
		raw, _ := rollout.Encode(resolved)
		target.Annotations[intentAnnotation] = string(raw)
		if revalidate(ctx) != nil || e.confirmRolloutAuthorization(ctx, key, expected, head, string(target.UID), resolvedHash) != nil {
			return nil, "RolloutAuthorizationChanged"
		}
		if err = e.Writer.Update(ctx, target); err != nil {
			if apierrors.IsConflict(err) {
				return nil, "TargetConflict"
			}
			return nil, "TargetWriteFailed"
		}
	}
	return e.rolloutGuard(cr, store, b, head, target, data, r.Rollout, revalidate), reason
}
