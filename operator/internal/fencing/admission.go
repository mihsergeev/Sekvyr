package fencing

import (
	"context"
	"maps"
	"reflect"
	"strings"

	"github.com/mihsergeev/Sekvyr/operator/internal/e2e2"
	admissionv1 "k8s.io/api/admission/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kubejson "sigs.k8s.io/json"
)

// Admit is side-effect free. In particular it never reads a Lease or mutates a
// barrier. Only the online canonical journal and this same object's old/new
// values may authorize the admission decision.
func (s *Service) Admit(ctx context.Context, request *admissionv1.AdmissionRequest) *admissionv1.AdmissionResponse {
	response := &admissionv1.AdmissionResponse{Allowed: false, Result: &metav1.Status{Code: 403, Reason: metav1.StatusReasonForbidden, Message: "FencingDenied"}}
	deny := func(reason string) *admissionv1.AdmissionResponse { response.Result.Message = reason; return response }
	if request == nil {
		return deny("RequestInvalid")
	}
	response.UID = request.UID
	name, ok := requestName(request)
	if !ok || request.Namespace != s.Config.Namespace || request.SubResource != "" || request.UID == "" {
		return deny("ScopeDenied")
	}
	version, kind := "v1", "Secret"
	if request.Resource.Group == "apps" && request.Resource.Resource == "deployments" && request.Resource.Version == "v1" {
		version, kind = "apps/v1", "Deployment"
	} else if request.Resource.Group != "" || request.Resource.Resource != "secrets" || request.Resource.Version != "v1" {
		return deny("ScopeDenied")
	}
	if request.Kind.Group != request.Resource.Group || request.Kind.Version != "v1" || request.Kind.Kind != kind {
		return deny("ScopeDenied")
	}
	configured := false
	for _, ref := range s.Config.ManagedObjects {
		if ref.APIVersion == version && ref.Kind == kind && ref.Namespace == request.Namespace && ref.Name == name {
			configured = true
		}
	}
	if !configured {
		return deny("ObjectDenied")
	}
	// The endpoint is not authenticated, and a parsed object takes many times its
	// size. Objects are read only for the identities that may write them.
	if !s.knownIdentity(request.UserInfo.UID) {
		return deny("IdentityMismatch")
	}
	var old, next map[string]any
	var err error
	if len(request.OldObject.Raw) != 0 {
		if old, err = decodeObject(request.OldObject.Raw); err != nil {
			return deny("ObjectInvalid")
		}
	}
	if len(request.Object.Raw) != 0 {
		if next, err = decodeObject(request.Object.Raw); err != nil {
			return deny("ObjectInvalid")
		}
	}
	for _, subject := range s.Config.BootstrapSubjects {
		if subject.Username != "" && request.UserInfo.Username == subject.Username && request.UserInfo.UID == subject.UID {
			if request.UserInfo.UID == s.Config.OperatorServiceAccountUID || request.UserInfo.UID == s.Config.FencerServiceAccountUID {
				return deny("IdentityRoleCollision")
			}
			response.Allowed = true
			response.Result = nil
			return response
		}
	}
	if request.Operation != admissionv1.Update {
		return deny("PrecreatedObjectsRequired")
	}
	oldMeta, oldOK := old["metadata"].(map[string]any)
	newMeta, newOK := next["metadata"].(map[string]any)
	if !oldOK || !newOK {
		return deny("ObjectInvalid")
	}
	uid, rv := text(oldMeta, "uid"), text(oldMeta, "resourceVersion")
	if uid == "" || rv == "" || text(newMeta, "uid") != uid || text(newMeta, "resourceVersion") != rv ||
		text(oldMeta, "namespace") != request.Namespace || text(newMeta, "namespace") != request.Namespace ||
		text(oldMeta, "name") != request.Name || text(newMeta, "name") != request.Name ||
		text(old, "apiVersion") != version || text(next, "apiVersion") != version || text(old, "kind") != kind || text(next, "kind") != kind ||
		oldMeta["deletionTimestamp"] != nil || newMeta["deletionTimestamp"] != nil {
		return deny("ObjectReplaced")
	}
	state, enrollment, err := s.read(ctx)
	if err != nil {
		return deny(Reason(err))
	}
	grant, hash, err := currentGrant(state, s.Config.InstallationID, false)
	if err != nil {
		return deny(Reason(err))
	}
	allowed := false
	for _, ref := range grant.Body.Objects {
		if ref.APIVersion == version && ref.Kind == kind && ref.Namespace == request.Namespace && ref.Name == request.Name && ref.UID == uid {
			allowed = true
		}
	}
	if !allowed {
		return deny("ObjectReplaced")
	}
	fence, err := EncodeFence(Fence{InstallationID: s.Config.InstallationID, BootstrapGeneration: grant.Body.BootstrapGeneration,
		Term: grant.Body.Term, OwnerPodUID: grant.Body.OwnerPodUID, GrantHash: hash})
	if err != nil {
		return deny("GrantInvalid")
	}
	oldFence, newFence := annotation(oldMeta, FenceAnnotation), annotation(newMeta, FenceAnnotation)
	if request.UserInfo.Username == serviceAccountUser(enrollment.Namespace, enrollment.FencerServiceAccount) && request.UserInfo.UID == enrollment.FencerServiceAccountUID {
		if newFence != fence || oldFence == newFence {
			return deny("BarrierInvalid")
		}
		if oldFence != "" {
			previous, parseErr := DecodeFence(oldFence)
			if parseErr != nil {
				return deny("FenceInvalid")
			}
			before, _ := e2e2.Counter(previous.Term, false)
			after, _ := e2e2.Counter(grant.Body.Term, false)
			if previous.InstallationID != grant.Body.InstallationID || previous.BootstrapGeneration > grant.Body.BootstrapGeneration || before >= after {
				return deny("FenceNotIncreasing")
			}
		}
		if !reflect.DeepEqual(withoutBarrier(old), withoutBarrier(next)) {
			return deny("BarrierOnlyRequired")
		}
		response.Allowed = true
		response.Result = nil
		return response
	}
	if request.UserInfo.Username != serviceAccountUser(enrollment.Namespace, enrollment.OperatorServiceAccount) || request.UserInfo.UID != enrollment.OperatorServiceAccountUID {
		return deny("IdentityMismatch")
	}
	podUID := request.UserInfo.Extra[podUIDExtra]
	podName := request.UserInfo.Extra[podNameExtra]
	if len(podUID) != 1 || podUID[0] != grant.Body.OwnerPodUID || len(podName) != 1 || !strings.HasPrefix(grant.Body.LeaseHolderIdentity, podName[0]+"_") {
		return deny("BoundPodRequired")
	}
	if _, _, err = currentGrant(state, s.Config.InstallationID, true); err != nil {
		return deny(Reason(err))
	}
	if oldFence != fence || newFence != fence || annotation(newMeta, WriteSessionAnnotation) != hash {
		return deny("FenceMismatch")
	}
	response.Allowed = true
	response.Result = nil
	return response
}

// requestName finds the object a request is about. The API server sends one DELETE
// review per object of a collection and leaves the request name empty; only the old
// object identifies it. Any other request without a name stays unidentified, and a
// name that contradicts the object being deleted is refused.
func requestName(request *admissionv1.AdmissionRequest) (string, bool) {
	if request.Operation != admissionv1.Delete {
		return request.Name, request.Name != ""
	}
	if len(request.OldObject.Raw) == 0 {
		return request.Name, request.Name != ""
	}
	// Only the name is read here. Admit refuses an object with duplicate fields.
	var old struct {
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
	}
	if kubejson.UnmarshalCaseSensitivePreserveInts(request.OldObject.Raw, &old) != nil {
		return "", false
	}
	name := old.Metadata.Name
	return name, name != "" && (request.Name == "" || request.Name == name)
}

func (s *Service) knownIdentity(uid string) bool {
	known := uid == s.Config.OperatorServiceAccountUID || uid == s.Config.FencerServiceAccountUID
	for _, subject := range s.Config.BootstrapSubjects {
		known = known || uid == subject.UID
	}
	return known
}

// withinParts bounds the elements of a JSON text before it is parsed: four megabytes
// of small objects need more than two hundred in memory.
func withinParts(raw []byte, limit int) bool {
	inside, parts := false, 0
	for i := 0; i < len(raw); i++ {
		switch c := raw[i]; {
		case inside && c == '\\':
			i++
		case c == '"':
			inside = !inside
		case !inside && (c == ',' || c == ':' || c == '{' || c == '['):
			if parts++; parts > limit {
				return false
			}
		}
	}
	return true
}

func decodeObject(raw []byte) (map[string]any, error) {
	if len(raw) == 0 || len(raw) > maxAdmissionBytes {
		return nil, fail("ObjectInvalid")
	}
	// Kubernetes objects can have wide maps and signed integer fields. The
	// restricted E2E2 JSON profile applies only to the signed fence itself.
	var result map[string]any
	if problems, err := kubejson.UnmarshalStrict(raw, &result, kubejson.DisallowDuplicateFields); err != nil || len(problems) != 0 || result == nil {
		return nil, fail("ObjectInvalid")
	}
	return result, nil
}
func text(value map[string]any, key string) string { result, _ := value[key].(string); return result }
func annotation(metadata map[string]any, key string) string {
	values, _ := metadata["annotations"].(map[string]any)
	return text(values, key)
}
func withoutBarrier(value map[string]any) map[string]any {
	copy := maps.Clone(value)
	metadata := maps.Clone(value["metadata"].(map[string]any))
	copy["metadata"] = metadata
	delete(metadata, "managedFields")
	delete(metadata, "generation")
	delete(metadata, "resourceVersion")
	annotations, _ := metadata["annotations"].(map[string]any)
	annotations = maps.Clone(annotations)
	delete(annotations, FenceAnnotation)
	if len(annotations) == 0 {
		delete(metadata, "annotations")
	} else {
		metadata["annotations"] = annotations
	}
	return copy
}
