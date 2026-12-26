package fencing

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mihsergeev/Sekvyr/operator/internal/e2e2"
	"github.com/mihsergeev/Sekvyr/operator/internal/journal"
	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	kubejson "sigs.k8s.io/json"
)

func validUUID(value string) bool {
	return e2e2.ValidScope(e2e2.Scope{RealmID: value, ProjectID: value, EnvironmentID: value, ViewID: value, LogID: value})
}

func DecodeConfig(raw []byte) (Config, error) {
	var config Config
	if journal.DecodeStrict(raw, &config, maxWireBytes) != nil || !config.Trial || !validUUID(config.InstallationID) || !validUUID(config.LogID) ||
		len(validation.IsDNS1123Label(config.Namespace)) != 0 || !validUUID(config.NamespaceUID) || !validUUID(config.OperatorServiceAccountUID) || !validUUID(config.LeaseUID) ||
		len(validation.IsDNS1123Subdomain(config.FencerServiceAccount)) != 0 || !validUUID(config.FencerServiceAccountUID) || config.OperatorServiceAccountUID == config.FencerServiceAccountUID {
		return config, fail("ConfigInvalid")
	}
	refs, err := journal.CanonicalObjectRefs(config.ManagedObjects)
	if err != nil || !reflect.DeepEqual(refs, config.ManagedObjects) {
		return config, fail("ConfigInvalid")
	}
	for _, ref := range refs {
		if ref.Namespace != config.Namespace {
			return config, fail("ConfigInvalid")
		}
	}
	if len(config.MaterialPins) < 3 || len(config.MaterialPins) > 8 {
		return config, fail("ConfigInvalid")
	}
	materialNames := map[string]bool{}
	materialUIDs := map[string]bool{}
	for _, pin := range config.MaterialPins {
		if len(validation.IsDNS1123Subdomain(pin.Name)) != 0 || !validUUID(pin.UID) || pin.Key == "" || materialNames[pin.Name] || materialUIDs[pin.UID] {
			return config, fail("ConfigInvalid")
		}
		materialNames[pin.Name] = true
		materialUIDs[pin.UID] = true
	}
	if _, err = e2e2.Counter(config.MinimumCursor.JournalSequence, true); err != nil || len(config.MinimumCursor.RecordHash) != 64 {
		return config, fail("ConfigInvalid")
	}
	if len(config.BootstrapSubjects) < 1 || len(config.BootstrapSubjects) > 8 {
		return config, fail("ConfigInvalid")
	}
	seen := map[Subject]bool{}
	for _, subject := range config.BootstrapSubjects {
		if subject.Username == "" || len(subject.Username) > 253 || strings.ContainsAny(subject.Username, "\r\n\t") ||
			seen[subject] || subject.Username == serviceAccountUser(config.Namespace, config.FencerServiceAccount) || subject.UID == config.OperatorServiceAccountUID || subject.UID == config.FencerServiceAccountUID {
			return config, fail("ConfigInvalid")
		}
		seen[subject] = true
	}
	return config, nil
}

func (s *Service) Validate(ctx context.Context) error {
	raw, err := encodeWire(s.Config)
	if err != nil {
		return err
	}
	if _, err = DecodeConfig(raw); err != nil {
		return err
	}
	if len(s.SigningKey) != ed25519.PrivateKeySize || s.Reader == nil || s.Writer == nil || s.Auth == nil {
		return fail("ServiceConfigInvalid")
	}
	state, enrollment, err := s.read(ctx)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(s.Config.ManagedObjects, enrollment.AllowedObjects) {
		return fail("EnrollmentMismatch")
	}
	var ownAccount corev1.ServiceAccount
	if s.Reader.Get(ctx, types.NamespacedName{Namespace: s.Config.Namespace, Name: s.Config.FencerServiceAccount}, &ownAccount) != nil || string(ownAccount.UID) != s.Config.FencerServiceAccountUID {
		return fail("ServiceAccountReplaced")
	}
	for _, pin := range s.Config.MaterialPins {
		var secret corev1.Secret
		if s.Reader.Get(ctx, types.NamespacedName{Namespace: s.Config.Namespace, Name: pin.Name}, &secret) != nil || string(secret.UID) != pin.UID || secret.Immutable == nil || !*secret.Immutable || secret.Type != corev1.SecretTypeOpaque || len(secret.Data[pin.Key]) == 0 {
			return fail("MaterialReplaced")
		}
	}
	for _, subject := range s.Config.BootstrapSubjects {
		if subject.Username == serviceAccountUser(enrollment.Namespace, enrollment.OperatorServiceAccount) {
			return fail("ConfigInvalid")
		}
	}
	keyID := e2e2.KeyID(s.SigningKey.Public().(ed25519.PublicKey))
	found := false
	for _, key := range state.Authority.FencerKeys {
		if key.KeyID == keyID {
			found = true
		}
	}
	if !found {
		return fail("SigningKeyUnavailable")
	}
	return nil
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if !validRequestQuery(r) || r.URL.Fragment != "" || r.URL.RawPath != "" {
		httpError(w, http.StatusBadRequest, "RequestInvalid")
		return
	}
	if r.Method == http.MethodGet && (r.URL.Path == "/healthz" || r.URL.Path == "/readyz") {
		if r.URL.Path == "/readyz" {
			if _, _, err := s.read(r.Context()); err != nil {
				httpError(w, http.StatusServiceUnavailable, "JournalUnavailable")
				return
			}
		}
		writeJSON(w, map[string]bool{"ready": true})
		return
	}
	if r.Method != http.MethodPost {
		httpError(w, http.StatusMethodNotAllowed, "MethodDenied")
		return
	}
	if r.URL.Path == "/admit" {
		raw, err := readBody(w, r, maxAdmissionBytes)
		var review admissionv1.AdmissionReview
		if err != nil || !withinParts(raw, maxAdmissionParts) {
			httpError(w, http.StatusBadRequest, "AdmissionInvalid")
			return
		}
		problems, err := kubejson.UnmarshalStrict(raw, &review)
		if err != nil || len(problems) != 0 || review.APIVersion != "admission.k8s.io/v1" || review.Kind != "AdmissionReview" || review.Request == nil {
			httpError(w, http.StatusBadRequest, "AdmissionInvalid")
			return
		}
		writeJSON(w, admissionv1.AdmissionReview{TypeMeta: metav1.TypeMeta{APIVersion: "admission.k8s.io/v1", Kind: "AdmissionReview"}, Response: s.Admit(r.Context(), review.Request)})
		return
	}
	prefix := "/v1/installations/" + s.Config.InstallationID + "/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		httpError(w, http.StatusNotFound, "NotFound")
		return
	}
	header := r.Header.Values("Authorization")
	if len(header) != 1 || !strings.HasPrefix(header[0], "Bearer ") {
		httpError(w, http.StatusUnauthorized, "AuthenticationDenied")
		return
	}
	token := strings.TrimPrefix(header[0], "Bearer ")
	if token == "" || len(token) > 16384 || strings.ContainsAny(token, " \r\n\t") {
		httpError(w, http.StatusUnauthorized, "AuthenticationDenied")
		return
	}
	raw, err := readBody(w, r, 4096)
	if err != nil {
		httpError(w, http.StatusBadRequest, "RequestInvalid")
		return
	}
	var session *Session
	switch strings.TrimPrefix(r.URL.Path, prefix) {
	case "acquire":
		var body acquireRequest
		if journal.DecodeStrict(raw, &body, 4096) != nil || body.BootstrapGeneration < 1 || body.ExpectedLeaseHolderIdentity == "" {
			httpError(w, http.StatusBadRequest, "RequestInvalid")
			return
		}
		session, err = s.Acquire(r.Context(), token, body.BootstrapGeneration, body.ExpectedLeaseHolderIdentity)
	case "barriers", "ready":
		var body hashRequest
		if journal.DecodeStrict(raw, &body, 4096) != nil || len(body.GrantHash) != 64 {
			httpError(w, http.StatusBadRequest, "RequestInvalid")
			return
		}
		if strings.HasSuffix(r.URL.Path, "/barriers") {
			session, err = s.Barriers(r.Context(), token, body.GrantHash)
		} else {
			session, err = s.Ready(r.Context(), token, body.GrantHash)
		}
	default:
		httpError(w, http.StatusNotFound, "NotFound")
		return
	}
	if err != nil {
		status := http.StatusConflict
		if Reason(err) == "AuthenticationDenied" || Reason(err) == "BoundPodRequired" {
			status = http.StatusUnauthorized
		}
		httpError(w, status, Reason(err))
		return
	}
	writeJSON(w, response{Grant: session.Grant(), GrantHash: session.hash, Active: session.ready})
}

// Kubernetes admission sends its remaining deadline as ?timeout=<seconds>s.
// Accept only that bounded canonical parameter on the admission endpoint;
// installation, health and grant APIs do not accept query parameters.
func validRequestQuery(r *http.Request) bool {
	if r.URL.RawQuery == "" {
		return !r.URL.ForceQuery
	}
	if r.Method != http.MethodPost || r.URL.Path != "/admit" || !strings.HasPrefix(r.URL.RawQuery, "timeout=") {
		return false
	}
	value := strings.TrimPrefix(r.URL.RawQuery, "timeout=")
	seconds, err := strconv.Atoi(strings.TrimSuffix(value, "s"))
	return err == nil && seconds >= 1 && seconds <= 30 && value == strconv.Itoa(seconds)+"s"
}

const bodyTimeout = 5 * time.Second

// readBody allows a short time for the whole body. The deadline is lifted after a
// complete body, because the server watches the connection during the handler. After
// a failure it stays, so the server does not wait for the rest of the body either.
func readBody(w http.ResponseWriter, r *http.Request, max int) ([]byte, error) {
	if whole, ok := r.Body.(wholeBody); ok && len(whole.raw) <= max {
		return whole.raw, nil
	}
	connection := http.NewResponseController(w)
	limited := connection.SetReadDeadline(time.Now().Add(bodyTimeout)) == nil
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(max)))
	if err != nil {
		return nil, fail("RequestInvalid")
	}
	if limited {
		_ = connection.SetReadDeadline(time.Time{})
	}
	return raw, nil
}

// wholeBody is a body that Handler has already read: readBody takes it without a copy.
type wholeBody struct {
	*bytes.Reader
	raw []byte
}

func (wholeBody) Close() error { return nil }

const (
	workSlots   = 8
	intakeSlots = 32
	// Reviews above smallBody bytes are counted separately: anyone who reaches the
	// port can send them, and each one costs megabytes until it is answered.
	smallBody   = 64 << 10
	largeSlots  = 4
	largeQueue  = 32
	largeWait   = time.Second
	readyMaxAge = time.Second
	readyLimit  = 30 * time.Second
)

// intake bounds unfinished bodies. A new body replaces the oldest unfinished one:
// the API server sends its body at once, so clients that hold a body open push out
// each other and never an admission request.
type intake struct {
	mu   sync.Mutex
	open []unfinished
}

type unfinished struct {
	connection *http.ResponseController
	since      time.Time
}

func (i *intake) enter(connection *http.ResponseController) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if len(i.open) >= intakeSlots {
		i.dropOldest(0)
	}
	i.open = append(i.open, unfinished{connection, time.Now()})
}

// dropOldest is called with the lock held.
func (i *intake) dropOldest(age time.Duration) {
	if len(i.open) > 0 && time.Since(i.open[0].since) >= age {
		_ = i.open[0].connection.SetReadDeadline(time.Unix(1, 0))
		i.open = i.open[1:]
	}
}

// leave returns before the handler does, so no deadline is ever set on a finished
// request.
func (i *intake) leave(connection *http.ResponseController) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if n := slices.IndexFunc(i.open, func(u unfinished) bool { return u.connection == connection }); n >= 0 {
		i.open = slices.Delete(i.open, n, n+1)
	}
}

// large bounds the reviews above smallBody. A slot is held from the rest of the body
// to the answer, and only one such review is parsed at a time.
type large struct {
	queue      chan struct{}
	slots      chan struct{}
	parse      chan struct{}
	unfinished intake
}

// enter waits for a slot. A body that is still unfinished after largeWait gives its
// slot back, slots of complete ones are only waited for. The queue is bounded too:
// everyone in it already holds smallBody bytes.
func (l *large) enter(ctx context.Context) bool {
	select {
	case l.queue <- struct{}{}:
		defer func() { <-l.queue }()
	default:
		return false
	}
	timer := time.NewTicker(largeWait / 4)
	defer timer.Stop()
	limit := time.NewTimer(bodyTimeout)
	defer limit.Stop()
	for {
		select {
		case l.slots <- struct{}{}:
			return true
		case <-timer.C:
			l.unfinished.mu.Lock()
			l.unfinished.dropOldest(largeWait)
			l.unfinished.mu.Unlock()
		case <-limit.C:
			return false
		case <-ctx.Done():
			return false
		}
	}
}

func (l *large) leave() { <-l.slots }

// readiness answers every probe from one shared check: a probe needs no
// credentials, and each check reads the journal.
type readiness struct {
	service http.Handler
	mu      sync.Mutex
	running chan struct{}
	at      time.Time
	status  int
	body    []byte
}

type readyWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (w *readyWriter) Header() http.Header           { return w.header }
func (w *readyWriter) WriteHeader(status int)        { w.status = status }
func (w *readyWriter) Write(raw []byte) (int, error) { return w.body.Write(raw) }

func (p *readiness) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	for p.running != nil || p.status == 0 || time.Since(p.at) > readyMaxAge {
		if p.running == nil {
			p.running = make(chan struct{})
			go p.check(r.Clone(context.WithoutCancel(r.Context())))
		}
		running := p.running
		p.mu.Unlock()
		select {
		case <-running:
		case <-r.Context().Done():
			return
		}
		p.mu.Lock()
		if p.running == nil {
			break
		}
	}
	status, body := p.status, p.body
	p.mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (p *readiness) check(r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), readyLimit)
	defer cancel()
	result := &readyWriter{header: http.Header{}, status: http.StatusOK}
	defer func() {
		// Outside a server handler a panic would end the process.
		if recover() != nil {
			result = &readyWriter{status: http.StatusServiceUnavailable}
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		p.at, p.status, p.body = time.Now(), result.status, result.body.Bytes()
		close(p.running)
		p.running = nil
	}()
	p.service.ServeHTTP(result, r.WithContext(ctx))
}

// Handler bounds the journal replays of the service. A request takes a work slot
// only when its body is complete. Unfinished bodies, large reviews and readiness
// probes are bounded separately, so none can hold the slots of admission or the
// grant API.
func Handler(service http.Handler) http.Handler {
	work, small := make(chan struct{}, workSlots), &intake{}
	bulk := &large{queue: make(chan struct{}, largeQueue), slots: make(chan struct{}, largeSlots), parse: make(chan struct{}, 1)}
	ready := &readiness{service: service}
	// receive reads the body. A nil done means that the request is already answered.
	receive := func(w http.ResponseWriter, r *http.Request) (done func()) {
		if r.Method != http.MethodPost {
			return func() {}
		}
		maximum := 4096
		// A refusal must not wait for the rest of a body it never reads.
		w.Header().Set("Connection", "close")
		if r.URL.Path == "/admit" {
			maximum = maxAdmissionBytes
		} else if len(r.Header.Values("Authorization")) != 1 {
			httpError(w, http.StatusUnauthorized, "AuthenticationDenied")
			return nil
		}
		connection := http.NewResponseController(w)
		limited := connection.SetReadDeadline(time.Now().Add(bodyTimeout)) == nil
		body := http.MaxBytesReader(w, r.Body, int64(maximum))
		small.enter(connection)
		raw, err := io.ReadAll(io.LimitReader(body, smallBody+1))
		small.leave(connection)
		done = func() {}
		if err == nil && len(raw) > smallBody {
			if !bulk.enter(r.Context()) {
				httpError(w, http.StatusServiceUnavailable, "FencerBusy")
				return nil
			}
			done = bulk.leave
			if limited {
				_ = connection.SetReadDeadline(time.Now().Add(bodyTimeout))
			}
			bulk.unfinished.enter(connection)
			whole := bytes.NewBuffer(make([]byte, 0, maximum+bytes.MinRead))
			whole.Write(raw)
			_, err = whole.ReadFrom(body)
			bulk.unfinished.leave(connection)
			raw = whole.Bytes()
		}
		if err != nil {
			done()
			httpError(w, http.StatusBadRequest, "RequestInvalid")
			return nil
		}
		if limited {
			_ = connection.SetReadDeadline(time.Time{})
		}
		w.Header().Del("Connection")
		if len(raw) > smallBody {
			select {
			case bulk.parse <- struct{}{}:
				done = func() { <-bulk.parse; bulk.leave() }
			case <-r.Context().Done():
				done()
				return nil
			}
		}
		r.Body = wholeBody{bytes.NewReader(raw), raw}
		return done
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/readyz" && validRequestQuery(r) {
			ready.ServeHTTP(w, r)
			return
		}
		if r.URL.Path != "/healthz" {
			done := receive(w, r)
			if done == nil {
				return
			}
			defer done()
			select {
			case work <- struct{}{}:
				defer func() { <-work }()
			default:
				httpError(w, http.StatusServiceUnavailable, "FencerBusy")
				return
			}
		}
		service.ServeHTTP(w, r)
	})
}
func writeJSON(w http.ResponseWriter, value any) {
	raw, err := json.Marshal(value)
	if err != nil {
		httpError(w, http.StatusInternalServerError, "EncodingInvalid")
		return
	}
	_, _ = w.Write(raw)
}
func httpError(w http.ResponseWriter, status int, reason string) {
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"reason":"` + reason + `"}`))
}
