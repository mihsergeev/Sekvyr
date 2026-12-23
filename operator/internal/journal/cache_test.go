package journal

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
)

func (f *journalFixture) publish(t *testing.T) {
	t.Helper()
	raw, _ := json.Marshal(f.snapshot(t, f.state.Authority, "publisher", "update"))
	state, err := f.ledger.AppendSnapshotCAS(context.Background(), f.state.Scope.LogID, f.state.Cursor, raw)
	if err != nil {
		t.Fatal(err)
	}
	f.state = state
}

func TestCachedPrefixMatchesFullReplayAtEveryStep(t *testing.T) {
	f := setupJournal(t)
	log := f.state.Scope.LogID
	check := func(step string) {
		t.Helper()
		got, err := f.ledger.ReadCurrent(context.Background(), log, Cursor{})
		if err != nil {
			t.Fatal(step, err)
		}
		want, err := Replay(f.registration, f.store.slots)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatal(step, "the cached state differs from a full replay", err)
		}
		// A caller must not be able to change the verified state.
		got.History["1"] = "changed"
		clear(got.Enrollments)
		if len(got.Authority.PublisherKeys) > 0 {
			got.Authority.PublisherKeys[0] = Key{}
		}
		again, err := f.ledger.ReadCurrent(context.Background(), log, Cursor{})
		if err != nil || !reflect.DeepEqual(again, want) {
			t.Fatal(step, "a caller changed the cached state", err)
		}
	}
	check("genesis")
	f.initial(t)
	check("initial")
	e := enrollment(t)
	if _, err := f.transition(t, "enroll-installation", nextAuthority(t, f.state.Authority), &e, nil); err != nil {
		t.Fatal(err)
	}
	check("enrollment")
	if _, err := f.grant(t, e, "1", ZeroHash, "journal-fencer", "operator_uid_process-1"); err != nil {
		t.Fatal(err)
	}
	check("grant")
	f.publish(t)
	check("snapshot")
}

func TestCachedPrefixAppliesOnlyTheTail(t *testing.T) {
	f := setupJournal(t)
	f.initial(t)
	p, ok := f.ledger.cache.prefix(f.state.Scope.LogID)
	if !ok || p.count != 2 {
		t.Fatal("the verified prefix was not kept")
	}
	// The mark can only come from the cache: a full replay would lose it.
	p.state.History["900"] = "mark"
	f.publish(t)
	if _, ok = f.state.History["900"]; !ok {
		t.Fatal("an unchanged verified prefix was replayed again")
	}
}

func TestCacheNeverHidesAChangedJournal(t *testing.T) {
	for _, kind := range []string{"signature", "swapped", "truncated", "retention", "expired"} {
		t.Run(kind, func(t *testing.T) {
			f := setupJournal(t)
			f.initial(t)
			f.publish(t)
			log, good := f.state.Scope.LogID, append([]StoredSlot(nil), f.store.slots...)
			read := func() error {
				_, err := f.ledger.ReadCurrent(context.Background(), log, f.state.Cursor)
				return err
			}
			if err := read(); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "signature":
				r, _ := DecodeRecord(f.store.slots[1].Raw)
				r.Envelope.Signature = strings.Repeat("A", len(r.Envelope.Signature))
				f.store.slots[1].Raw, _ = EncodeRecord(r)
			case "swapped":
				f.store.slots[1], f.store.slots[2] = f.store.slots[2], f.store.slots[1]
			case "truncated":
				f.store.slots = f.store.slots[:2]
			case "retention":
				f.store.slots[0].Receipt.Mode = "GOVERNANCE"
			case "expired":
				f.store.slots[0].Receipt.RetainUntil = "2000-01-01T00:00:00Z"
			}
			for range 2 {
				if err := read(); err == nil {
					t.Fatal("the cache hid a changed journal")
				}
			}
			f.store.slots = good
			if err := read(); err != nil {
				t.Fatal("a restored journal was not replayed", err)
			}
		})
	}
}

func TestStreamCacheKeepsEveryOnlineCheck(t *testing.T) {
	f := setupJournal(t)
	f.initial(t)
	f.publish(t)
	log := f.state.Scope.LogID
	gateway, err := NewGateway(f.store, []Registration{f.registration}, []GatewayClient{{CommonName: "public-test-client", Logs: []string{log}, WriteKinds: []string{"snapshot"}}})
	if err != nil {
		t.Fatal(err)
	}
	ca, serverCert, clientCert := gatewayTLS(t)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	var change atomic.Value
	change.Store("")
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder := httptest.NewRecorder()
		gateway.ServeHTTP(recorder, r)
		lines := bytes.Split(bytes.TrimSuffix(recorder.Body.Bytes(), []byte("\n")), []byte("\n"))
		switch change.Load().(string) {
		case "drop last":
			lines = append(append([][]byte{}, lines[:len(lines)-2]...), lines[len(lines)-1])
		case "swap":
			lines[1], lines[2] = lines[2], lines[1]
		case "receipt":
			lines[1] = bytes.Replace(lines[1], []byte("COMPLIANCE"), []byte("GOVERNANCE"), 1)
		case "record":
			lines[2] = bytes.Replace(lines[2], []byte(`"journal_sequence":"1"`), []byte(`"journal_sequence":"7"`), 1)
		}
		for key, values := range recorder.Header() {
			w.Header()[key] = values
		}
		w.WriteHeader(recorder.Code)
		_, _ = w.Write(append(bytes.Join(lines, []byte("\n")), '\n'))
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	server.StartTLS()
	defer server.Close()
	// Two short-lived ledgers share one cache, as two reconciliations do.
	var cache Cache
	open := func() *Ledger {
		storage, err := NewAPIStorageClient(server.URL, ca, clientCert)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(storage.Close)
		ledger, err := New(storage, []Registration{f.registration}, nil)
		if err != nil {
			t.Fatal(err)
		}
		ledger.UseCache(&cache)
		return ledger
	}
	if state, err := open().ReadCurrent(context.Background(), log, f.state.Cursor); err != nil || state.Cursor != f.state.Cursor {
		t.Fatal(err)
	}
	if len(cache.verifiedLines(log)) != 3 {
		t.Fatal("verified lines were not kept")
	}
	second := open()
	if state, err := second.ReadCurrent(context.Background(), log, f.state.Cursor); err != nil || state.Cursor != f.state.Cursor {
		t.Fatal(err)
	}
	for _, name := range []string{"drop last", "swap", "receipt", "record"} {
		change.Store(name)
		if _, err := second.ReadCurrent(context.Background(), log, f.state.Cursor); err == nil {
			t.Fatal(name, "accepted from the cache")
		}
		change.Store("")
		if _, err := second.ReadCurrent(context.Background(), log, f.state.Cursor); err != nil {
			t.Fatal(name, "an intact stream is not accepted again", err)
		}
	}
}

// inventoryS3 serves a list of immutable versions and counts object reads.
type inventoryS3 struct {
	testS3
	mu      sync.Mutex
	objects map[string][]byte
	until   time.Time
	gets    int
}

func (s *inventoryS3) GetObject(_ context.Context, in *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gets++
	return &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(s.objects[aws.ToString(in.Key)])), VersionId: in.VersionId, ObjectLockMode: s3types.ObjectLockModeCompliance, ObjectLockRetainUntilDate: aws.Time(s.until)}, nil
}

func TestS3ReadsImmutableVersionsOnce(t *testing.T) {
	f := setupJournal(t)
	f.initial(t)
	for range 10 {
		f.publish(t)
	}
	log, now := f.state.Scope.LogID, time.Now()
	sdk := &inventoryS3{objects: map[string][]byte{}, until: now.Add(48 * time.Hour)}
	storage := &S3Storage{client: sdk, config: S3Config{Bucket: "trial", Prefix: "journal/", RetainSeconds: 86400}, Now: func() time.Time { return now }}
	add := func(n int) {
		key := storage.key(log, uint64(n))
		sdk.objects[key] = f.store.slots[n].Raw
		sdk.versions = append(sdk.versions, s3types.ObjectVersion{Key: aws.String(key), VersionId: aws.String(fmt.Sprint("v", n)), ETag: aws.String(fmt.Sprint("e", n)), Size: aws.Int64(int64(len(f.store.slots[n].Raw)))})
	}
	read := func(want int, message string) {
		t.Helper()
		before := sdk.gets
		slots, err := storage.ReadAll(context.Background(), log)
		if err != nil || len(slots) != len(sdk.versions) {
			t.Fatal(message, err)
		}
		for n, slot := range slots {
			if !bytes.Equal(slot.Raw, f.store.slots[n].Raw) {
				t.Fatal(message, "slot order", n)
			}
		}
		if sdk.gets-before != want {
			t.Fatalf("%s: %d object reads, want %d", message, sdk.gets-before, want)
		}
	}
	for n := range 11 {
		add(n)
	}
	read(11, "first read")
	read(0, "unchanged inventory")
	add(11)
	read(1, "one new record")
	sdk.versions[3].ETag = aws.String("changed")
	read(1, "changed ETag")
	storage.Forget(log)
	read(12, "after a failed verification")
	now = now.Add(slotMaxAge)
	read(12, "after the maximum age")
	now = sdk.until.Add(-slotMinRetention)
	read(12, "close to the retention end")
	read(12, "close to the retention end, again")
	now = sdk.until.Add(time.Second)
	if _, err := storage.ReadAll(context.Background(), log); err == nil {
		t.Fatal("an expired version was served")
	}
}

func TestNewJournalNeedsAUsefulRetentionAndAnExistingOneContinues(t *testing.T) {
	f := setupJournal(t)
	f.initial(t)
	until := time.Now().Add(time.Hour)
	sdk := &testS3{version: "public-version", mode: s3types.ObjectLockModeCompliance, retain: &until}
	storage := &S3Storage{client: sdk, config: S3Config{Bucket: "trial", Prefix: "journal/", RetainSeconds: 3600}}
	if _, err := storage.PutIfAbsent(context.Background(), f.state.Scope.LogID, 0, f.store.slots[0].Raw); Reason(err) != "RetentionTooShort" || sdk.putCalls != 0 {
		t.Fatal("a journal that stops within a day was created", err)
	}
	if _, err := storage.PutIfAbsent(context.Background(), f.state.Scope.LogID, 1, f.store.slots[1].Raw); err != nil {
		t.Fatal("an existing journal with a short retention stopped", err)
	}
}

func TestGatewayWarnsBeforeTheOldestRecordExpires(t *testing.T) {
	f := setupJournal(t)
	f.initial(t)
	now := time.Now()
	gateway, err := NewGateway(f.store, []Registration{f.registration}, nil)
	if err != nil {
		t.Fatal(err)
	}
	gateway.Ledger.Now = func() time.Time { return now }
	var warnings []string
	gateway.Warn = func(message string) { warnings = append(warnings, message) }
	stream := func() {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "/v1/storage/logs/"+f.registration.LogID+"/journal", nil)
		request.Header.Set("X-Sekvyr-Journal-Nonce", base64Nonce())
		response := httptest.NewRecorder()
		gateway.stream(request.Context(), response, request, f.registration.LogID)
		if response.Code != http.StatusOK {
			t.Fatal(response.Code)
		}
	}
	far, near := now.Add(90*24*time.Hour).UTC().Format(time.RFC3339), now.Add(29*24*time.Hour).UTC().Format(time.RFC3339)
	f.store.slots[0].Receipt.RetainUntil, f.store.slots[1].Receipt.RetainUntil = far, far
	if stream(); len(warnings) != 0 {
		t.Fatal("warned too early", warnings)
	}
	f.store.slots[0].Receipt.RetainUntil = near
	stream()
	stream()
	if len(warnings) != 1 || !strings.Contains(warnings[0], "RetentionExpiring") || !strings.Contains(warnings[0], near) {
		t.Fatal("the oldest record does not produce one warning", warnings)
	}
	now = now.Add(time.Hour)
	if stream(); len(warnings) != 2 {
		t.Fatal("the warning is not repeated", len(warnings))
	}
}

func TestCachedStateIsSafeForConcurrentReaders(t *testing.T) {
	f := setupJournal(t)
	f.initial(t)
	log := f.state.Scope.LogID
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				state, err := f.ledger.ReadCurrent(context.Background(), log, Cursor{})
				if err != nil || state.History[state.Snapshot.Sequence] != state.Snapshot.EnvelopeHash {
					t.Error("a concurrent reader got a mixed state", err)
					return
				}
				clear(state.History)
			}
		})
	}
	for range 10 {
		f.publish(t)
	}
	close(stop)
	wg.Wait()
}
