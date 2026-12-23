package fencing

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admission/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func deletion(old client.Object, kind, name string) *admissionv1.AdmissionRequest {
	raw, _ := json.Marshal(old)
	r := &admissionv1.AdmissionRequest{UID: "10000000-0000-4000-8000-000000000099", Name: name, Namespace: old.GetNamespace(), Operation: admissionv1.Delete, OldObject: runtime.RawExtension{Raw: raw}}
	r.Kind, r.Resource = metav1.GroupVersionKind{Version: "v1", Kind: "Secret"}, metav1.GroupVersionResource{Version: "v1", Resource: "secrets"}
	if kind == "Deployment" {
		r.Kind.Group, r.Kind.Kind, r.Resource.Group, r.Resource.Resource = "apps", kind, "apps", "deployments"
	}
	return r
}

func TestDeleteCollectionNeverReachesProtectedObjects(t *testing.T) {
	f := newFixture(t)
	f.active(t)
	var secret corev1.Secret
	var deployment appsv1.Deployment
	if f.kube.Get(context.Background(), client.ObjectKey{Namespace: f.namespace, Name: "target"}, &secret) != nil || f.kube.Get(context.Background(), client.ObjectKey{Namespace: f.namespace, Name: "app"}, &deployment) != nil {
		t.Fatal("fixture")
	}
	secret.APIVersion, secret.Kind, deployment.APIVersion, deployment.Kind = "v1", "Secret", "apps/v1", "Deployment"
	other := &corev1.Secret{TypeMeta: secret.TypeMeta, ObjectMeta: metav1.ObjectMeta{Name: "unrelated", Namespace: f.namespace, UID: "10000000-0000-4000-8000-000000000077"}}
	nameless := &corev1.Secret{TypeMeta: secret.TypeMeta, ObjectMeta: metav1.ObjectMeta{Namespace: f.namespace, UID: "10000000-0000-4000-8000-000000000077"}}
	noObject := deletion(&secret, "Secret", "")
	noObject.OldObject.Raw = nil
	noNameUpdate := requestFor(&secret, &secret, f.operator())
	noNameUpdate.Name = ""
	for name, request := range map[string]*admissionv1.AdmissionRequest{
		"collection secret":            deletion(&secret, "Secret", ""),
		"collection deployment":        deletion(&deployment, "Deployment", ""),
		"single secret":                deletion(&secret, "Secret", "target"),
		"single deployment":            deletion(&deployment, "Deployment", "app"),
		"protected object, other name": deletion(&secret, "Secret", "unrelated"),
		"other object, protected name": deletion(other, "Secret", "target"),
		"object without a name":        deletion(nameless, "Secret", ""),
		"no name and no object":        noObject,
		"update without a name":        noNameUpdate,
	} {
		for _, operator := range []bool{false, true} {
			if operator {
				request.UserInfo = f.operator()
			}
			if f.service.Admit(context.Background(), request).Allowed {
				t.Fatal(name, "allowed, operator:", operator)
			}
		}
	}
}

func TestSlowBodiesDoNotHoldFencerWorkSlots(t *testing.T) {
	served := make(chan string, 1)
	server := httptest.NewServer(Handler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		served <- string(raw)
	})))
	t.Cleanup(server.Close)
	var slow net.Conn
	open := func(count int, path, header string) {
		for range count {
			connection, err := net.Dial("tcp", server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = connection.Close() })
			slow = connection
			_, _ = fmt.Fprintf(connection, "POST %s HTTP/1.1\r\nHost: x\r\n%sContent-Length: 100\r\n\r\n{", path, header)
			if path != "/admit" && header == "" {
				response, err := http.ReadResponse(bufio.NewReader(connection), nil)
				if err != nil || response.StatusCode != http.StatusUnauthorized {
					t.Fatal("a body without credentials was awaited", err)
				}
			}
		}
	}
	open(workSlots, "/admit", "")
	open(intakeSlots, "/v1/fence/acquire", "")
	open(workSlots, "/v1/fence/acquire", "Authorization: Bearer x\r\n")
	time.Sleep(200 * time.Millisecond)
	start := time.Now()
	response, err := http.Post(server.URL+"/admit", "application/json", http.NoBody)
	if err != nil || response.StatusCode != http.StatusOK || time.Since(start) > 2*time.Second {
		t.Fatal("unfinished bodies blocked admission", err)
	}
	<-served
	response, err = http.Get(server.URL + "/readyz")
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatal("unfinished bodies blocked readiness", err)
	}
	<-served
	_ = slow.SetReadDeadline(time.Now().Add(bodyTimeout + 5*time.Second))
	if response, err := http.ReadResponse(bufio.NewReader(slow), nil); err != nil || response.StatusCode != http.StatusBadRequest {
		t.Fatal("an unfinished body was kept open", err)
	}
}

func TestFencerHandlerBoundsWorkAndUnfinishedBodies(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{}, workSlots)
	server := httptest.NewServer(Handler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			entered <- struct{}{}
			<-release
		}
	})))
	defer server.Close()
	defer close(release)
	for range workSlots {
		go func() {
			if response, err := http.Get(server.URL + "/readyz"); err == nil {
				_ = response.Body.Close()
			}
		}()
	}
	for range workSlots {
		<-entered
	}
	for path, want := range map[string]int{"/readyz": http.StatusServiceUnavailable, "/healthz": http.StatusOK} {
		response, err := http.Get(server.URL + path)
		if err != nil || response.StatusCode != want {
			t.Fatal(path, err)
		}
		_ = response.Body.Close()
	}
}
