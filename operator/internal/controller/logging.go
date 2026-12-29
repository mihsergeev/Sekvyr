package controller

import (
	"context"
	"errors"
	"strings"

	api "github.com/mihsergeev/Sekvyr/operator/api/v1alpha1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
)

// expectedWait lists the reasons that need no attention: a requested stop, a
// restart on its way, or a Store waiting for the bindings that log their own cause.
func expectedWait(reason string) bool {
	switch reason {
	case "Suspended", "Deleting", "VerificationNotImplemented", "BindingsNotCurrent", "Debouncing", "RolloutProgressing":
		return true
	}
	return false
}

// logState writes one line when the state of a resource differs from the last one
// this process has logged, so a new Pod always reports the current state. The line
// carries only condition reasons. A key description stays in the resource status:
// logs are often collected outside the namespace.
func (r *Reconciler) logState(ctx context.Context, key string, uid string, status api.ResourceStatus) {
	reason := func(name string) (string, bool) {
		c := meta.FindStatusCondition(status.Conditions, name)
		if c == nil {
			return "", false
		}
		return c.Reason, c.Status == metav1.ConditionTrue
	}
	ready, isReady := reason("Ready")
	data, _ := reason("DataCurrent")
	witness, _ := reason("WitnessReady")
	rollout, _ := reason("RolloutReady")
	state := strings.Join([]string{uid, ready, data, witness, rollout}, "/")
	if previous, seen := r.logged.Swap(key, state); seen && previous == state {
		return
	}
	logger := ctrl.LoggerFrom(ctx).WithValues("reason", ready, "dataCurrent", data, "witness", witness, "rollout", rollout)
	switch {
	case isReady:
		logger.Info("Resource is ready")
	case expectedWait(ready):
		logger.Info("Resource is waiting")
	default:
		logger.Error(nil, "Resource is not ready")
	}
}

// apiFailure keeps only the reason of an answer of the Kubernetes API: its message
// may quote the rejected object. An error without an answer is a connection error.
func apiFailure(err error) error {
	if reason := apierrors.ReasonForError(err); reason != metav1.StatusReasonUnknown {
		return errors.New(string(reason))
	}
	var answer apierrors.APIStatus
	if errors.As(err, &answer) {
		return errors.New("UnknownAPIError")
	}
	return err
}

// logStatusFailure treats a lost race as normal: the next pass reads the new object.
func logStatusFailure(ctx context.Context, err error) {
	if apierrors.IsConflict(err) || apierrors.IsNotFound(err) {
		ctrl.LoggerFrom(ctx).Info("Status not written: the resource has changed")
		return
	}
	ctrl.LoggerFrom(ctx).Error(apiFailure(err), "Cannot write the status")
}
