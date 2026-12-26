package fencing

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admission/v1"
)

func wideObject(field string) string {
	var b strings.Builder
	for b.Len() < maxAdmissionBytes-1024 {
		b.WriteString(field)
	}
	return b.String()
}

func allocated(run func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	run()
	runtime.ReadMemStats(&after)
	return (after.TotalAlloc - before.TotalAlloc) >> 20
}

// An anonymous review of four megabytes must not cost hundreds in memory.
func TestAdmissionOfManySmallElementsIsCheap(t *testing.T) {
	f := newFixture(t)
	server := httptest.NewServer(Handler(f.service))
	defer server.Close()
	for name, body := range map[string]string{
		"old object": `{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"x","operation":"DELETE","oldObject":{"a":[` + wideObject(`{"a":0},`) + `0]}}}`,
		"unknown":    `{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","x":[` + wideObject(`{"a":0},`) + `0]}`,
	} {
		var code int
		used := allocated(func() {
			res, err := http.Post(server.URL+"/admit", "application/json", strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, res.Body)
			_ = res.Body.Close()
			code = res.StatusCode
		})
		if code != http.StatusBadRequest || used > 48 {
			t.Errorf("%s: status %d, %d MiB", name, code, used)
		}
	}
}

// Under the limit of elements, objects of an unknown identity are not read at all.
func TestUnknownIdentityDoesNotReachTheObjects(t *testing.T) {
	f := newFixture(t)
	old := f.secret(t)
	request := requestFor(old, old.DeepCopy(), f.operator())
	request.UserInfo.UID = "somebody"
	request.OldObject.Raw = []byte(`not json`)
	if got := f.service.Admit(context.Background(), request); got.Allowed || got.Result.Message != "IdentityMismatch" {
		t.Fatalf("%+v", got)
	}
}

// The largest honest object: 5000 keys, five field managers.
func TestLargestHonestReviewIsWithinTheLimit(t *testing.T) {
	data, fields := map[string]string{}, map[string]any{}
	for i := range 5000 {
		data[fmt.Sprintf("KEY_%04d", i)] = "dmFsdWU="
		fields["f:"+fmt.Sprintf("KEY_%04d", i)] = map[string]any{}
	}
	manager := map[string]any{"manager": "m", "operation": "Update", "fieldsV1": map[string]any{"f:data": fields}}
	object := map[string]any{"apiVersion": "v1", "kind": "Secret", "data": data,
		"metadata": map[string]any{"name": "a,b:{[\"\\", "managedFields": []any{manager, manager, manager, manager, manager}}}
	raw, err := json.Marshal(map[string]any{"object": object, "oldObject": object})
	if err != nil || len(raw) > maxAdmissionBytes || !withinParts(raw, maxAdmissionParts) {
		t.Fatal(err, len(raw))
	}
	if withinParts(bytes.Repeat([]byte("["), 11), 10) || !withinParts([]byte(`"`+strings.Repeat(`,\"[`, 50)+`"`), 0) {
		t.Fatal("elements are counted wrong")
	}
}

// The name of a deleted object is read the same way as the object itself.
func TestDeletedNameIsCaseSensitive(t *testing.T) {
	request := &admissionv1.AdmissionRequest{Operation: admissionv1.Delete}
	for raw, want := range map[string]string{
		`{"metadata":{"name":"target"}}`:            "target",
		`{"metadata":{"Name":"target"}}`:            "",
		`{"Metadata":{"name":"target"}}`:            "",
		`{"metadata":{"name":7}}`:                   "",
		`{"metadata":{"name":"a","NAME":"target"}}`: "a",
	} {
		request.OldObject.Raw = []byte(raw)
		if name, ok := requestName(request); name != want || ok != (want != "") {
			t.Errorf("%s: %q %v", raw, name, ok)
		}
	}
}

type countingService struct {
	http.Handler
	mu            sync.Mutex
	large, most   int
	small         int
	entered, wait chan struct{}
}

func (c *countingService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	if len(raw) <= smallBody {
		c.small++
		c.mu.Unlock()
		return
	}
	c.large++
	c.most = max(c.most, c.large)
	c.mu.Unlock()
	c.entered <- struct{}{}
	<-c.wait
	c.mu.Lock()
	c.large--
	c.mu.Unlock()
}

// Large reviews sent at once are parsed one at a time and kept a few at a
// time. An ordinary review does not wait for them.
func TestLargeReviewsAreBoundedAndDoNotHoldSmallOnes(t *testing.T) {
	service := &countingService{entered: make(chan struct{}, 100), wait: make(chan struct{})}
	server := httptest.NewServer(Handler(service))
	defer server.Close()
	post := func(body string) int {
		res, err := http.Post(server.URL+"/admit", "application/json", strings.NewReader(body))
		if err != nil {
			return 0
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		return res.StatusCode
	}
	whole := strings.Repeat(" ", 4*smallBody)
	var group sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	for range largeSlots + 4 {
		group.Go(func() {
			code := post(whole)
			mu.Lock()
			codes[code]++
			mu.Unlock()
		})
	}
	<-service.entered
	if code := post(" "); code != http.StatusOK {
		t.Fatalf("a small review was refused: %d", code)
	}
	close(service.wait)
	group.Wait()
	if service.most != 1 || service.small != 1 || codes[http.StatusOK] != largeSlots+4 {
		t.Fatalf("most %d, small %d, codes %v", service.most, service.small, codes)
	}
}

// Large bodies that never end give their slots back to a complete one.
func TestUnfinishedLargeReviewsAreReplaced(t *testing.T) {
	service := &countingService{entered: make(chan struct{}, 1), wait: make(chan struct{})}
	close(service.wait)
	server := httptest.NewServer(Handler(service))
	defer server.Close()
	for range largeSlots {
		connection, err := net.Dial("tcp", server.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer connection.Close()
		_, _ = fmt.Fprintf(connection, "POST /admit HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n%s", maxAdmissionBytes, strings.Repeat(" ", 2*smallBody))
	}
	time.Sleep(300 * time.Millisecond)
	started := time.Now()
	res, err := http.Post(server.URL+"/admit", "application/json", strings.NewReader(strings.Repeat(" ", 2*smallBody)))
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || time.Since(started) > bodyTimeout-time.Second {
		t.Fatalf("status %d after %s", res.StatusCode, time.Since(started))
	}
}
