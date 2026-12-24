package syncer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	api "github.com/mihsergeev/Sekvyr/operator/api/v1alpha1"
	"github.com/mihsergeev/Sekvyr/operator/internal/installation"
	"github.com/mihsergeev/Sekvyr/operator/internal/panelauth"
	"github.com/mihsergeev/Sekvyr/operator/internal/rollout"
	"github.com/mihsergeev/Sekvyr/operator/internal/verification"
	"github.com/mihsergeev/Sekvyr/operator/internal/witness"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"strings"
	"time"
)

const revisionAnnotation = "secrets.sekvyr.ru/revision"
const checkpointAnnotation = "secrets.sekvyr.ru/checkpoint"
const intentAnnotation = "secrets.sekvyr.ru/rollout-intent"

type CurrentReader interface {
	ReadCurrent(context.Context, *witness.Head) (*verification.Accepted, error)
}
type Result struct {
	Plain         bool
	Head          witness.Head
	Revision      string
	Changed       bool
	TargetUID     string
	RolloutGuard  rollout.Guard
	RolloutReason string
	Rollout       *rollout.Result
	// Zero outside the HA profile.
	JournalRetainedUntil time.Time
}
type Engine struct {
	Config          installation.Config
	Reader          client.Reader
	Writer          client.Client
	NodeFingerprint string
	RolloutPolicy   rollout.Policy
	Now             func() time.Time
	VerifyHead      func(context.Context, witness.Head) error
}

func bindingIdentity(b api.Binding) string {
	// Selection and human routing names are administratively mutable; stable
	// source identity, target policy and encryption identity are not.
	source := b.Source
	if b.Encryption.Mode == "E2E" {
		source.Group = ""
		source.Project = ""
		source.Environment = ""
		source.PathPrefix = ""
	}
	value := struct {
		ID, Name, ResourceName   string
		Source                   api.Source
		Encryption               api.Encryption
		TargetName, Type, Policy string
	}{b.ID, b.Name, b.ResourceName, source, b.Encryption, b.Target.Name, targetType(b), policy(b)}
	raw, _ := json.Marshal(value)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// BindingIdentity exposes the existing runtime identity calculation to offline
// administrative tooling. Its Go JSON field order is part of this identity;
// canonical JSON must not be substituted here.
func BindingIdentity(b api.Binding) string { return bindingIdentity(b) }

func targetType(b api.Binding) string {
	if b.Target.Type == "" {
		return "Opaque"
	}
	return b.Target.Type
}
func policy(b api.Binding) string {
	if b.Target.DeletionPolicy == "" {
		return "Retain"
	}
	return b.Target.DeletionPolicy
}
func targetOwnerMatches(target *corev1.Secret, cr *api.SekvyrSecret, b api.Binding) bool {
	owners := target.OwnerReferences
	switch policy(b) {
	case "Retain":
		return len(owners) == 0
	case "Delete":
		if len(owners) != 1 {
			return false
		}
		owner := owners[0]
		return owner.UID == cr.UID && owner.Kind == "SekvyrSecret" && owner.APIVersion == api.GroupVersion.String() &&
			owner.Name == cr.Name && owner.Controller != nil && *owner.Controller
	default:
		return false
	}
}
func (e Engine) expected(cr *api.SekvyrSecret, store *api.SekvyrStore, b api.Binding) Record {
	mode := ""
	if b.Encryption.Mode == "Plain" {
		mode = "Plain"
	}
	return Record{Mode: mode, CRUID: string(cr.UID), CRName: cr.Name, StoreUID: string(store.UID), BindingID: b.ID, Identity: bindingIdentity(b), TargetName: b.Target.Name}
}
func (e Engine) state() stateStore {
	return stateStore{e.Config, e.Reader, e.Writer, e.NodeFingerprint}
}
func (e Engine) target(ctx context.Context, record Record) (*corev1.Secret, error) {
	if !e.Config.TargetAllowed(record.TargetName) || e.Config.Protected(record.TargetName, "") {
		return nil, fail("ProtectedTarget")
	}
	var secret corev1.Secret
	err := e.Reader.Get(ctx, types.NamespacedName{Namespace: e.Config.Namespace, Name: record.TargetName}, &secret)
	if apierrors.IsNotFound(err) {
		if record.TargetUID != "" {
			return nil, fail("TargetMissing")
		}
		return nil, nil
	}
	if err != nil {
		return nil, fail("TargetUnavailable")
	}
	if !secret.DeletionTimestamp.IsZero() {
		return nil, fail("TargetMissing")
	}
	if e.Config.Protected(secret.Name, secret.UID) || secret.Type != corev1.SecretTypeOpaque || secret.Immutable != nil && *secret.Immutable {
		return nil, fail("ProtectedTarget")
	}
	if record.TargetUID == "" {
		return nil, fail("StateAmbiguous")
	}
	if record.TargetUID != string(secret.UID) {
		return nil, fail("OwnershipConflict")
	}
	return &secret, nil
}

// Adopt passes the protected record of a deleted SekvyrSecret to the one created
// again under the same name for the same binding. The new UID is live, so the old
// object is gone; the binding still names this resource, and the accepted head
// stays. The target must be the recorded one or absent. With Delete, the garbage
// collector removes the old target first. HA keeps its signed recovery instead.
func (e Engine) Adopt(ctx context.Context, cr *api.SekvyrSecret, store *api.SekvyrStore, b api.Binding, revalidate func(context.Context) error) error {
	if e.Config.HA != nil {
		return nil
	}
	expected := e.expected(cr, store, b)
	key := expected.StoreUID + "/" + expected.BindingID
	_, state, err := e.state().load(ctx)
	if err != nil {
		return err
	}
	record, exists := state.Bindings[key]
	previous := expected
	previous.CRUID = record.CRUID
	if !exists || record.CRUID == expected.CRUID || !sameIdentity(record, previous) {
		return nil
	}
	var target corev1.Secret
	err = e.Reader.Get(ctx, types.NamespacedName{Namespace: e.Config.Namespace, Name: record.TargetName}, &target)
	if err != nil && !apierrors.IsNotFound(err) {
		return fail("TargetUnavailable")
	}
	gone := err != nil
	if !gone && (policy(b) == "Delete" || string(target.UID) != record.TargetUID) {
		return nil
	}
	_, err = e.state().update(ctx, key, previous, revalidate, func(r *Record) error {
		r.CRUID = expected.CRUID
		if gone {
			r.TargetUID, r.Rollout = "", nil
		}
		return nil
	})
	return err
}

// Preflight reads ownership before any external fetch. No target is adopted by
// labels or checkpoint annotations. State is precreated and UID-pinned.
func (e Engine) Preflight(ctx context.Context, cr *api.SekvyrSecret, store *api.SekvyrStore, b api.Binding) (*witness.Head, error) {
	if cr.Namespace != e.Config.Namespace || store.Namespace != e.Config.Namespace || !cr.DeletionTimestamp.IsZero() || !store.DeletionTimestamp.IsZero() || cr.Spec.Suspend {
		return nil, fail("ScopeDenied")
	}
	if !e.Config.TargetAllowed(b.Target.Name) || e.Config.Protected(b.Target.Name, "") {
		return nil, fail("ProtectedTarget")
	}
	_, state, err := e.state().load(ctx)
	if err != nil {
		return nil, err
	}
	expected := e.expected(cr, store, b)
	record, exists := state.Bindings[expected.StoreUID+"/"+expected.BindingID]
	if exists && !sameIdentity(record, expected) {
		return nil, fail("OwnershipConflict")
	}
	if !exists {
		record = expected
	}
	if e.Config.HA != nil && (!exists || record.TargetUID == "") {
		return nil, fail("TargetReservationMissing")
	}
	if _, err := e.target(ctx, record); err != nil {
		if !exists && Reason(err) == "StateAmbiguous" {
			return nil, fail("OwnershipConflict")
		}
		return nil, err
	}
	if record.Head == nil {
		return nil, nil
	}
	copy := *record.Head
	return &copy, nil
}

func (e Engine) Sync(ctx context.Context, cr *api.SekvyrSecret, store *api.SekvyrStore, b api.Binding, reader CurrentReader, revalidate func(context.Context) error) (Result, error) {
	var result Result
	local, err := e.Preflight(ctx, cr, store, b)
	if err != nil {
		return result, err
	}
	accepted, err := reader.ReadCurrent(ctx, local)
	if err != nil {
		return result, err
	}
	if accepted == nil || !validHead(accepted.Head()) {
		return result, fail("VerificationRequired")
	}
	head := accepted.Head()
	if e.VerifyHead != nil {
		if err = e.VerifyHead(ctx, head); err != nil {
			return result, err
		}
	}
	if head.Scope.ViewID != b.Source.ViewID {
		return result, fail("CheckpointMismatch")
	}
	if local != nil {
		if err = monotonic(*local, head); err != nil {
			return result, err
		}
	}
	data, err := selectData(accepted.Values(), b)
	if err != nil {
		return result, err
	}
	return e.applySnapshot(ctx, cr, store, b, head, data, revalidate)
}

// applySnapshot shares target ownership, CAS and rollout transactions. A Plain
// binding has an explicit protected mode and NEVER persists a witness head.
// It cannot enter the canonical HA profile or accept an E2E binding as Plain.
func (e Engine) applySnapshot(ctx context.Context, cr *api.SekvyrSecret, store *api.SekvyrStore, b api.Binding, head witness.Head, data map[string][]byte, revalidate func(context.Context) error) (Result, error) {
	var result Result
	plain := b.Encryption.Mode == "Plain"
	if plain {
		if e.Config.HA != nil || b.Encryption.Protocol != "" || b.Source.ViewID != "" || head != (witness.Head{}) {
			return result, fail("ModeMismatch")
		}
	} else if b.Encryption.Mode != "E2E" || b.Encryption.Protocol != "e2e2" || !validHead(head) {
		return result, fail("VerificationRequired")
	}
	expected := e.expected(cr, store, b)
	key := expected.StoreUID + "/" + expected.BindingID
	record, err := e.state().update(ctx, key, expected, revalidate, func(r *Record) error {
		if !plain && r.Head != nil {
			if err := monotonic(*r.Head, head); err != nil {
				return err
			}
		}
		if plain {
			r.Head = nil
		} else {
			copy := head
			r.Head = &copy
		}
		return nil
	})
	if err != nil {
		return result, err
	}
	// The high-watermark is durable before any target mutation. A crash here is
	// retried using the same or a newer verified head, never a lower one.
	if err = revalidate(ctx); err != nil {
		return result, err
	}
	target, err := e.target(ctx, record)
	if err != nil {
		return result, err
	}
	if target != nil {
		var old witness.Head
		if plain {
			if target.Annotations[checkpointAnnotation] != "" {
				return result, fail("ModeMismatch")
			}
		} else {
			if strict([]byte(target.Annotations[checkpointAnnotation]), &old, 16<<10) != nil || !validHead(old) {
				return result, fail("TargetCheckpointInvalid")
			}
			if err = monotonic(old, head); err != nil {
				return result, err
			}
		}
		if !targetOwnerMatches(target, cr, b) {
			return result, fail("OwnershipConflict")
		}
		if equalData(target.Data, data) {
			revision := target.Annotations[revisionAnnotation]
			decoded, decodeErr := hex.DecodeString(revision)
			if decodeErr != nil || len(decoded) != 16 || strings.ToLower(revision) != revision {
				return result, fail("TargetRevisionInvalid")
			}
			if err = e.state().confirm(ctx, key, expected, head, record.TargetUID); err != nil {
				return result, err
			}
			if old != head {
				checkpoint, _ := json.Marshal(head)
				target.Annotations[checkpointAnnotation] = string(checkpoint)
				if err = revalidate(ctx); err != nil {
					return result, err
				}
				if err = e.state().confirm(ctx, key, expected, head, record.TargetUID); err != nil {
					return result, err
				}
				if err = e.Writer.Update(ctx, target); err != nil {
					if apierrors.IsConflict(err) {
						return result, fail("TargetConflict")
					}
					return result, fail("TargetWriteFailed")
				}
			}
			guard, rolloutReason := e.resumeRollout(ctx, cr, store, b, head, target, data, revalidate)
			return Result{Plain: plain, Head: head, Revision: target.Annotations[revisionAnnotation], Changed: false, TargetUID: string(target.UID), RolloutGuard: guard, RolloutReason: rolloutReason}, nil
		}
	}
	revisionBytes := make([]byte, 16)
	if _, err = rand.Read(revisionBytes); err != nil {
		return result, fail("RandomUnavailable")
	}
	revision := hex.EncodeToString(revisionBytes)
	wasInitial := target == nil
	previousAuth := record.Rollout
	if target == nil {
		previousAuth = nil
	}
	intent, rolloutReason := rollout.Prepare(ctx, e.Reader, e.RolloutPolicy, cr, store, b, target, revision, e.Config.BootstrapGeneration, e.now(), previousAuth)
	authorization, authErr := rollout.Authorize(intent)
	if authErr != nil {
		return result, fail("RolloutStateInvalid")
	}
	// Authorization is independently durable BEFORE the target data/revision/intent
	// transaction. A crash with mismatched public metadata fails closed.
	record, err = e.state().update(ctx, key, expected, revalidate, func(r *Record) error {
		if !recordHeadMatches(*r, head) || r.TargetUID != record.TargetUID {
			return fail("HeadChanged")
		}
		r.Rollout = authorization
		return nil
	})
	if err != nil {
		return result, err
	}
	if target == nil {
		target = &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: b.Target.Name, Namespace: e.Config.Namespace}, Type: corev1.SecretTypeOpaque}
		if policy(b) == "Delete" {
			controller := true
			target.OwnerReferences = []metav1.OwnerReference{{APIVersion: api.GroupVersion.String(), Kind: "SekvyrSecret", Name: cr.Name, UID: cr.UID, Controller: &controller}}
		}
	}
	if target.Annotations == nil {
		target.Annotations = map[string]string{}
	}
	intentRaw, _ := rollout.Encode(intent)
	target.Data = data
	target.Annotations[revisionAnnotation] = revision
	if !plain {
		checkpoint, _ := json.Marshal(head)
		target.Annotations[checkpointAnnotation] = string(checkpoint)
	}
	target.Annotations[intentAnnotation] = string(intentRaw)
	if err = revalidate(ctx); err != nil {
		return result, err
	}
	if ctx.Err() != nil {
		return result, fail("Cancelled")
	}
	if err = e.confirmRolloutAuthorization(ctx, key, expected, head, record.TargetUID, authorization.IntentHash); err != nil {
		return result, err
	}
	if record.TargetUID == "" {
		if err = e.Writer.Create(ctx, target); err != nil {
			if apierrors.IsAlreadyExists(err) {
				return result, fail("OwnershipConflict")
			}
			return result, fail("TargetWriteFailed")
		}
		uid := string(target.UID)
		if uid == "" {
			return result, fail("StateAmbiguous")
		}
		// Finalize ownership of the Secret already created under authorization.
		bound, bindErr := e.bindTarget(ctx, key, expected, uid)
		if bindErr != nil {
			return result, fail("StateAmbiguous")
		}
		if !recordHeadMatches(bound, head) {
			return result, fail("HeadChanged")
		}
	} else {
		if err = e.Writer.Update(ctx, target); err != nil {
			if apierrors.IsConflict(err) {
				return result, fail("TargetConflict")
			}
			return result, fail("TargetWriteFailed")
		}
	}
	var guard rollout.Guard
	if !wasInitial {
		guard = e.rolloutGuard(cr, store, b, head, target, data, authorization, revalidate)
	}
	return Result{Plain: plain, Head: head, Revision: revision, Changed: true, TargetUID: string(target.UID), RolloutGuard: guard, RolloutReason: rolloutReason}, nil
}

const bindTimeout = 10 * time.Second

// bindTarget records the UID of a Secret this process has just created. Losing it
// leaves the binding in StateAmbiguous until an administrator recovers it, so an
// orderly shutdown or a temporary API failure must not interrupt this one write.
// Only a process that dies before the write is still ambiguous: the UID is known
// from the create response alone and is never taken from an existing Secret.
func (e Engine) bindTarget(parent context.Context, key string, expected Record, uid string) (Record, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), bindTimeout)
	defer cancel()
	for wait := 100 * time.Millisecond; ; wait *= 2 {
		bound, err := e.state().update(ctx, key, expected, nil, func(r *Record) error {
			if r.TargetUID != "" && r.TargetUID != uid {
				return fail("StateAmbiguous")
			}
			r.TargetUID = uid
			return nil
		})
		switch Reason(err) {
		case "StateUnavailable", "StateWriteFailed", "StateConflict":
		default:
			return bound, err
		}
		select {
		case <-ctx.Done():
			return bound, err
		case <-time.After(wait):
		}
	}
}

func failKey(reason, path, name string) error {
	return &Error{Reason: reason, Detail: panelauth.KeyDetail(path, name)}
}

type selectableValue interface {
	Path() string
	Name() string
	Data() []byte
}

// selectData drops the key description: E2E2 hides names and folders from the
// panel, and a decrypted name must not appear in a status message.
func selectData(values []verification.Value, b api.Binding) (map[string][]byte, error) {
	data, err := selectValues(values, b)
	if err != nil {
		return nil, fail(Reason(err))
	}
	return data, nil
}

func within(path, prefix string) bool {
	return prefix == "/" || path == prefix || strings.HasPrefix(path, prefix+"/")
}

func selectValues[V selectableValue](values []V, b api.Binding) (map[string][]byte, error) {
	data := map[string][]byte{}
	source := map[string]V{}
	for _, v := range values {
		if _, exists := source[v.Path()+"\x00"+v.Name()]; exists {
			return nil, failKey("DuplicateSourceKey", v.Path(), v.Name())
		}
		source[v.Path()+"\x00"+v.Name()] = v
	}
	total := 0
	add := func(key string, value V) error {
		if len(validation.IsConfigMapKey(key)) != 0 {
			return failKey("InvalidTargetKey", value.Path(), value.Name())
		}
		if _, exists := data[key]; exists {
			return failKey("DuplicateTargetKey", value.Path(), value.Name())
		}
		raw := value.Data()
		if len(raw) > (1<<20)-total {
			return failKey("TargetTooLarge", value.Path(), value.Name())
		}
		total += len(raw)
		data[key] = raw
		return nil
	}
	switch b.Selection.Mode {
	case "All":
		for _, v := range values {
			if within(v.Path(), b.Source.PathPrefix) {
				if err := add(v.Name(), v); err != nil {
					return nil, err
				}
			}
		}
	case "Keys":
		for _, k := range b.Selection.Keys {
			v, exists := source[k.Path+"\x00"+k.Name]
			if !exists {
				if k.Required == nil || *k.Required {
					return nil, failKey("RequiredValueMissing", k.Path, k.Name)
				}
				continue
			}
			if !within(k.Path, b.Source.PathPrefix) {
				return nil, fail("ScopeDenied")
			}
			if err := add(k.TargetKey, v); err != nil {
				return nil, err
			}
		}
	default:
		return nil, fail("InvalidSelection")
	}
	if len(data) == 0 && !b.Target.AllowEmpty {
		return nil, fail("EmptyTargetDenied")
	}
	return data, nil
}

// Verify content directly; revision or label equality never authorizes adoption.
func equalData(a, b map[string][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		other, exists := b[k]
		if !exists || !bytes.Equal(v, other) {
			return false
		}
	}
	return true
}
