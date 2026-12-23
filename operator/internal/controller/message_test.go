package controller

import (
	"strings"
	"testing"
	"time"

	api "github.com/mihsergeev/Sekvyr/operator/api/v1alpha1"
	"github.com/mihsergeev/Sekvyr/operator/internal/syncer"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestStatusNamesTheKeyThatStoppedTheSynchronization(t *testing.T) {
	status := withDetail(syncStatus(api.ResourceStatus{}, 1, nil, "InvalidTargetKey", false, "Plain"), `name "smtp/host" in folder "/app"`)
	condition := meta.FindStatusCondition(status.Conditions, "DataCurrent")
	if condition.Status != metav1.ConditionFalse || condition.Reason != "InvalidTargetKey" || !strings.HasSuffix(condition.Message, `Cause: name "smtp/host" in folder "/app".`) {
		t.Fatal(condition)
	}
	status = withDetail(status, strings.Repeat("\u044f", 2000))
	if message := []rune(meta.FindStatusCondition(status.Conditions, "DataCurrent").Message); len(message) != 1024 {
		t.Fatal("the message exceeds the CRD limit", len(message))
	}
	if status = syncStatus(status, 1, &syncer.Result{Plain: true, Revision: "opaque"}, "", false, "Plain"); meta.FindStatusCondition(status.Conditions, "DataCurrent").Message != dataMessage {
		t.Fatal("a successful synchronization kept the old key")
	}
}

func TestStatusWarnsBeforeTheJournalStops(t *testing.T) {
	end := time.Now().Add(29 * 24 * time.Hour)
	for _, tc := range []struct {
		until time.Time
		warn  bool
	}{{end, true}, {time.Now().Add(31 * 24 * time.Hour), false}, {time.Time{}, false}} {
		status := syncStatus(api.ResourceStatus{}, 1, &syncer.Result{Revision: "opaque", JournalRetainedUntil: tc.until}, "", false)
		condition := meta.FindStatusCondition(status.Conditions, "WitnessReady")
		if condition.Status != metav1.ConditionTrue || (condition.Reason == "JournalRetentionExpiring") != tc.warn || tc.warn != strings.Contains(condition.Message, end.UTC().Format(time.RFC3339)) || len(condition.Message) > 1024 {
			t.Fatal(condition)
		}
	}
}
