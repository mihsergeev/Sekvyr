package syncer

import (
	"context"
	"encoding/json"
	"errors"
	"sort"

	api "github.com/mihsergeev/Sekvyr/operator/api/v1alpha1"
	"github.com/mihsergeev/Sekvyr/operator/internal/installation"
	"github.com/mihsergeev/Sekvyr/operator/internal/panelauth"
	"github.com/mihsergeev/Sekvyr/operator/internal/rollout"
	"github.com/mihsergeev/Sekvyr/operator/internal/verification"
	"github.com/mihsergeev/Sekvyr/operator/internal/witness"
)

// SyncPlain is deliberately disjoint from CurrentReader/verification.Accepted.
// It uses authenticated panel values and carries no signed freshness assertion.
func (e Engine) SyncPlain(ctx context.Context, cr *api.SekvyrSecret, store *api.SekvyrStore, b api.Binding, snapshot *panelauth.PlainSnapshot, revalidate func(context.Context) error) (Result, error) {
	if b.Encryption.Mode != "Plain" || b.Encryption.Protocol != "" || b.Encryption.TrustKey != "" || b.Encryption.Freshness != nil || b.Source.ViewID != "" || e.Config.HA != nil {
		return Result{}, fail("ModeMismatch")
	}
	if _, err := e.Preflight(ctx, cr, store, b); err != nil {
		return Result{}, err
	}
	if !snapshot.Valid() {
		return Result{}, fail("SourceInvalid")
	}
	if !snapshot.Matches(b.Source.Project, b.Source.Environment, b.Source.Group) {
		return Result{}, fail("ScopeDenied")
	}
	values := snapshot.Values()
	if !snapshot.CompleteFor(b.Source.PathPrefix) {
		if err := e.checkCollapsed(ctx, cr, store, b, values); err != nil {
			return Result{}, err
		}
	}
	if b.Selection.Mode == "All" {
		values = lastPerName(values, b.Source.PathPrefix)
	}
	data, err := selectValues(values, b)
	if err != nil {
		return Result{}, err
	}
	return e.applySnapshot(ctx, cr, store, b, witness.Head{}, data, revalidate)
}

// lastPerName keeps the panel's rule for equal names inside the selected folder:
// the folder that comes later in the panel's order wins. Values arrive in it.
func lastPerName(values []panelauth.PlainValue, prefix string) []panelauth.PlainValue {
	last := map[string]int{}
	for i, v := range values {
		if within(v.Path(), prefix) {
			last[v.Name()] = i
		}
	}
	out := make([]panelauth.PlainValue, 0, len(last))
	for i, v := range values {
		if n, ok := last[v.Name()]; ok && n == i {
			out = append(out, v)
		}
	}
	return out
}

// checkCollapsed handles a panel before 1.2.5. It returns one value per name for
// the whole environment, so a key can vanish from the answer only because the same
// name exists in another folder. That other key is always in the answer. When it is
// there, a missing key is not proof of deletion: keep the Secret and report it.
func (e Engine) checkCollapsed(ctx context.Context, cr *api.SekvyrSecret, store *api.SekvyrStore, b api.Binding, values []panelauth.PlainValue) error {
	_, state, err := e.state().load(ctx)
	if err != nil {
		return err
	}
	expected := e.expected(cr, store, b)
	var current map[string][]byte
	if record, exists := state.Bindings[expected.StoreUID+"/"+expected.BindingID]; exists {
		target, err := e.target(ctx, record)
		if err != nil {
			return err
		}
		if target != nil {
			current = target.Data
		}
	}
	found := map[string]string{}
	for _, v := range values {
		found[v.Name()] = v.Path()
	}
	incomplete := func(name string) error {
		return &Error{Reason: "SourceIncomplete", Detail: "the panel must be 1.2.5 or newer: it returned only " + panelauth.KeyDetail(found[name], name)}
	}
	if b.Selection.Mode == "Keys" {
		for _, k := range b.Selection.Keys {
			path, exists := found[k.Name]
			_, applied := current[k.TargetKey]
			if exists && path != k.Path && (applied || k.Required == nil || *k.Required) {
				return incomplete(k.Name)
			}
		}
		return nil
	}
	names := make([]string, 0, len(current))
	for name := range current {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if path, exists := found[name]; exists && !within(path, b.Source.PathPrefix) {
			return incomplete(name)
		}
	}
	return nil
}

func (r *Runtime) syncPlain(ctx context.Context, cr *api.SekvyrSecret, store *api.SekvyrStore, b api.Binding, revalidate func(context.Context) error) (Result, error) {
	if b.Encryption.Protocol != "" || b.Encryption.TrustKey != "" || b.Encryption.Freshness != nil || b.Source.ViewID != "" || r.Config.HA != nil {
		return Result{}, fail("ModeMismatch")
	}
	if err := r.Config.ValidateRuntime(ctx, r.Reader, r.Config.Namespace, r.Config.ServiceAccount); err != nil {
		return Result{}, err
	}
	raw, err := r.bootstrapData(ctx, r.Config.TrustBundleSecret, 64<<10)
	if err != nil {
		return Result{}, err
	}
	var metadata struct {
		NodeFingerprint string `json:"nodePublicKeyFingerprint"`
	}
	if json.Unmarshal(raw, &metadata) != nil || metadata.NodeFingerprint == "" {
		return Result{}, fail("TrustInvalid")
	}
	key, err := r.bootstrapData(ctx, r.Config.IdentityKeySecret, 16<<10)
	if err != nil {
		return Result{}, err
	}
	if _, err = verification.ParseNodeKey(key, metadata.NodeFingerprint); err != nil {
		return Result{}, failureFrom(err)
	}
	if err = verification.ValidatePlainTrustBundle(raw, verification.InstallationIdentity{InstallationID: r.Config.InstallationID,
		Namespace: r.Config.Namespace, ServiceAccount: r.Config.ServiceAccount, PanelOrigin: store.Spec.Endpoint.URL,
		BootstrapGeneration: r.Config.BootstrapGeneration, NodeFingerprint: metadata.NodeFingerprint, AllowedWitnessOrigins: r.Config.AllowedWitnessOrigins}); err != nil {
		return Result{}, failureFrom(err)
	}
	policy := rollout.Policy{Enabled: r.EnableRollout && r.Config.RolloutEnabled, AllowedDeployments: r.Config.AllowedDeployments}
	engine := Engine{Config: r.Config, Reader: r.Reader, Writer: r.Writer, NodeFingerprint: metadata.NodeFingerprint, RolloutPolicy: policy}
	if _, err = engine.Preflight(ctx, cr, store, b); err != nil {
		return Result{}, err
	}
	if !policy.Enabled || !cr.Spec.Rollout.Enabled {
		if err = engine.CancelRollout(ctx, cr, store, b, revalidate); err != nil {
			return Result{}, err
		}
	}
	var ref *installation.CARef
	if store.Spec.Endpoint.CAConfigMapRef != nil {
		ref = &installation.CARef{Name: store.Spec.Endpoint.CAConfigMapRef.Name, Key: store.Spec.Endpoint.CAConfigMapRef.Key}
	}
	ca, err := r.Config.CABytes(ctx, r.Reader, ref)
	if err != nil {
		return Result{}, err
	}
	transport, err := panelauth.New(panelauth.Config{Origin: store.Spec.Endpoint.URL, AllowedOrigins: r.Config.AllowedPanelOrigins,
		TokenFile: r.TokenFile, Namespace: r.Config.Namespace, ServiceAccount: r.Config.ServiceAccount, Audience: "sekvyr", CustomCAPEM: ca})
	if err != nil {
		return Result{}, failureFrom(err)
	}
	defer transport.Close()
	var snapshot *panelauth.PlainSnapshot
	for attempt := 0; attempt < 2; attempt++ {
		session, loginErr := transport.Login(ctx)
		if loginErr != nil {
			err = loginErr
			break
		}
		snapshot, err = transport.PlainSecrets(ctx, session, b.Source.Group, b.Source.Project, b.Source.Environment, b.Source.PathPrefix)
		var typed *panelauth.Error
		if err == nil || !errors.As(err, &typed) || (typed.Reason != "AuthenticationDenied" && typed.Reason != "SessionInvalid") {
			break
		}
	}
	if err != nil {
		classified := failureFrom(err)
		if Reason(classified) == "AccessDenied" || Reason(classified) == "AuthenticationDenied" || Reason(classified) == "ScopeDenied" {
			if cancelErr := engine.CancelRollout(ctx, cr, store, b, revalidate); cancelErr != nil {
				return Result{}, fail("RolloutCancellationFailed")
			}
		}
		// No cached response, E2E2 downgrade or new rollout on a failed read.
		return Result{}, classified
	}
	result, err := engine.SyncPlain(ctx, cr, store, b, snapshot, revalidate)
	if err != nil {
		return result, failureFrom(err)
	}
	progress := rollout.Result{Ready: true, Reason: "Disabled"}
	if cr.Spec.Rollout.Enabled {
		switch {
		case !policy.Enabled:
			progress = rollout.Result{Reason: "InstallationDisabled"}
		case result.RolloutReason == "InitialCreate" || result.RolloutReason == "Ineligible" || result.RolloutReason == "Cancelled" || result.RolloutReason == "RolloutInvalidated":
			progress = rollout.Result{Ready: true, Reason: result.RolloutReason}
		case result.RolloutGuard == nil:
			progress = blockedRollout(result.RolloutReason)
		default:
			progress = (rollout.Runner{Reader: r.Reader, Writer: r.Writer}).Reconcile(ctx, rollout.Request{
				Policy: policy, CR: cr, Store: store, Binding: b, BootstrapGeneration: r.Config.BootstrapGeneration,
				TargetUID: result.TargetUID, AuthenticatedPlain: true, Guard: result.RolloutGuard,
			}, revalidate)
		}
	}
	result.Rollout = &progress
	return result, nil
}
