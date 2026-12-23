package provision

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mihsergeev/Sekvyr/operator/internal/e2e2"
	"github.com/mihsergeev/Sekvyr/operator/internal/journal"
)

// longChain builds what an HA installation writes: an enrollment, then a
// snapshot, a grant and an activation for every publication.
func longChain(t testing.TB, x *fixture, count int) []journal.StoredSlot {
	private := func(role string) ed25519.PrivateKey {
		key, err := parsePrivate(x.f[role+"/private.pem"])
		if err != nil {
			t.Fatal(err)
		}
		return key.(ed25519.PrivateKey)
	}
	check := func(err error) {
		if err != nil {
			t.Helper()
			t.Fatal(err)
		}
	}
	admin, publisher, fencer := private("admin"), private("publisher"), private("fencer")
	state, until := x.state, time.Now().Add(24*time.Hour).UTC().Format(time.RFC3339Nano)
	slot := func(r journal.Record) journal.StoredSlot {
		raw, err := journal.EncodeRecord(r)
		check(err)
		return journal.StoredSlot{Raw: raw, Receipt: journal.RetentionReceipt{VersionID: "v", Mode: "COMPLIANCE", RetainUntil: until}}
	}
	slots := []journal.StoredSlot{slot(x.records[0])}
	add := func(r journal.Record) {
		sequence, _ := nextCounter(state.Cursor.JournalSequence)
		r.Format, r.LogID, r.JournalSequence, r.PreviousRecordHash = "sekvyr-journal-record-v1", x.scope.LogID, sequence, state.Cursor.RecordHash
		next, err := journal.Apply(state, r)
		check(err)
		hash, _ := journal.RecordHash(r)
		next.Cursor = journal.Cursor{JournalSequence: sequence, RecordHash: hash}
		state = next
		slots, x.records = append(slots, slot(r)), append(x.records, r)
	}
	id := func(n int) string { return fmt.Sprintf("10000000-0000-4000-8000-%012d", n) }
	refs, err := journal.CanonicalObjectRefs([]journal.ObjectRef{{APIVersion: "v1", Kind: "Secret", Namespace: "trial", Name: "state", UID: id(1)}, {APIVersion: "v1", Kind: "Secret", Namespace: "trial", Name: "target", UID: id(2)}, {APIVersion: "apps/v1", Kind: "Deployment", Namespace: "trial", Name: "app", UID: id(3)}})
	check(err)
	enrollment := journal.Enrollment{InstallationID: id(10), BootstrapGeneration: 1, Namespace: "trial", NamespaceUID: id(11), OperatorServiceAccount: "operator", OperatorServiceAccountUID: id(12), FencerServiceAccount: "fencer", FencerServiceAccountUID: id(13), Lease: journal.ObjectRef{APIVersion: "coordination.k8s.io/v1", Kind: "Lease", Namespace: "trial", Name: "operator", UID: id(14)}, NodeFingerprint: x.keys["node"].KeyID, IdentityKeySecretUID: id(15), TrustBundleSecretUID: id(16), AllowedObjects: refs}
	publish := func() {
		sequence, _ := nextCounter(state.Snapshot.Sequence)
		action := "update"
		if sequence == "1" {
			action = "initial"
		}
		header := e2e2.Header{Protocol: "e2e2", Suite: "HKDF-SHA256+A256GCM+Ed25519", Intent: "publish", Scope: x.scope, Sequence: sequence, PreviousHash: state.Snapshot.EnvelopeHash, ReadKeyEpoch: "1", PublisherPolicyEpoch: "1", PublisherKeyID: x.keys["publisher"].KeyID, EntryCount: 1, Action: action, Parents: []e2e2.Parent{}}
		raw, err := e2e2.SealSnapshot(header, e2e2.Plaintext{Format: "sekvyr-e2e2-values-v1", Context: x.scope, Entries: []e2e2.Entry{{Path: "/", Name: "DEMO", Value: "public-" + sequence}}}, x.f["read/read-key.bin"], publisher)
		check(err)
		var envelope e2e2.Envelope
		check(json.Unmarshal(raw, &envelope))
		add(journal.Record{Kind: "snapshot", Envelope: &envelope})
	}
	publish()
	authority := state.Authority
	authority.Revision = "2"
	transition, err := journal.SignTransition(journal.TransitionBody{Format: "sekvyr-authority-transition-v1", Scope: x.scope, GenesisHash: state.GenesisHash, Expected: state.Cursor, PreviousAuthorityDigest: state.AuthorityDigest, Kind: "enroll-installation", Authority: authority, Enrollment: &enrollment}, admin)
	check(err)
	add(journal.Record{Kind: "transition", Transition: &transition})
	previous := journal.ZeroHash
	for term := 1; len(slots) < count; term++ {
		publish()
		grant, err := journal.SignFenceGrant(journal.FenceGrant{Format: "sekvyr-fence-grant-v1", Scope: x.scope, GenesisHash: state.GenesisHash, InstallationID: id(10), BootstrapGeneration: 1, OwnerPodUID: id(20), LeaseHolderIdentity: "operator_uid_process-1", Term: strconv.Itoa(term), PreviousGrantHash: previous, AuthorityDigest: state.AuthorityDigest, Snapshot: state.Snapshot, Objects: refs}, fencer)
		check(err)
		add(journal.Record{Kind: "fence-grant", FenceGrant: &grant})
		previous, _ = journal.FenceGrantHash(grant.Body)
		activation, err := journal.SignFenceActivation(journal.FenceActivation{Format: "sekvyr-fence-activation-v1", Scope: x.scope, GenesisHash: state.GenesisHash, InstallationID: id(10), BootstrapGeneration: 1, OwnerPodUID: id(20), LeaseHolderIdentity: "operator_uid_process-1", Term: strconv.Itoa(term), GrantHash: previous, AuthorityDigest: state.AuthorityDigest, Snapshot: state.Snapshot, Objects: refs}, fencer)
		check(err)
		add(journal.Record{Kind: "fence-activation", FenceActivation: &activation})
	}
	x.state = state
	return slots
}

func TestRecordsFileAcceptsAJournalThatStillWorksOnline(t *testing.T) {
	x := newFixture(t)
	slots := longChain(t, x, 600)
	put(t, x.f, "registration", x.reg)
	put(t, x.f, "records", x.records)
	if _, err := journal.Replay(x.reg, slots); err != nil {
		t.Fatal(err)
	}
	out, err := replay(x.f, x.chain())
	if err != nil || len(out.records) != len(slots) || out.state.Cursor != x.state.Cursor {
		t.Fatal("the offline tool rejected a valid journal", err)
	}
}

func TestRecordsFileStaysStrict(t *testing.T) {
	x := newFixture(t)
	good := bytes.TrimSpace(x.f["records"])
	record := string(good[1 : len(good)-1])
	for name, raw := range map[string]string{
		"object instead of a list": record, "trailing value": string(good) + "{}", "trailing text": string(good) + "x", "not closed": "[" + record,
		"trailing comma": "[" + record + ",]", "null record": "[null]", "empty": "", "unknown field": `[{"extra":1,` + record[1:] + "]",
		"duplicate field": `[{"format":"forged",` + record[1:] + "]", "too many nodes": "[[" + strings.Repeat("0,", 20000) + "0]]",
		"too many records": "[" + strings.Repeat(record+",", journal.MaxRecords) + record + "]",
	} {
		x.f["records"] = []byte(raw)
		if _, err := replay(x.f, x.chain()); err == nil {
			t.Fatal(name, "accepted")
		}
	}
	x.f["records"] = []byte("[" + strings.Repeat(" \n", 10) + record + "\n] \n")
	if _, err := replay(x.f, x.chain()); err != nil {
		t.Fatal("white space rejected", err)
	}
}

// Run with SEKVYR_REPLAY_RECORDS=4096 to measure one full replay.
func TestReplayCost(t *testing.T) {
	limit, _ := strconv.Atoi(os.Getenv("SEKVYR_REPLAY_RECORDS"))
	if limit == 0 {
		t.Skip("measurement only")
	}
	x := newFixture(t)
	slots := longChain(t, x, limit)
	for count := 250; count <= limit; count *= 2 {
		if count > 2048 {
			count = limit
		}
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		start := time.Now()
		if _, err := journal.Replay(x.reg, slots[:count]); err != nil {
			t.Fatal(err)
		}
		elapsed := time.Since(start)
		runtime.ReadMemStats(&after)
		t.Logf("records=%d replay=%s allocated=%dMiB", count, elapsed.Round(time.Millisecond), (after.TotalAlloc-before.TotalAlloc)>>20)
	}
}
