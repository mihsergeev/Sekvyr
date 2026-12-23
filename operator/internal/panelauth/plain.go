package panelauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/mihsergeev/Sekvyr/operator/internal/e2e2"
)

// PlainValue is accepted only from an authenticated fixed-origin legacy Plain
// endpoint. It is deliberately not verification.Value or an E2E2 Accepted.
type PlainValue struct{ path, name, value string }

func (PlainValue) String() string   { return "plain source value [redacted]" }
func (PlainValue) GoString() string { return "plain source value [redacted]" }
func (v PlainValue) Path() string   { return v.path }
func (v PlainValue) Name() string   { return v.name }
func (v PlainValue) Data() []byte   { return []byte(v.value) }

type PlainSnapshot struct {
	values                      []PlainValue
	valid                       bool
	project, environment, group string
	folder                      string
}

// Panel limits: a name is a String(200) column and a folder at most 200
// characters plus the slash added by normalization. An import accepts 5000 keys.
const (
	maxPlainValues     = 5000
	maxPlainNameRunes  = 200
	maxPlainPathRunes  = 400
	maxPlainValueBytes = 8 << 20
)

// KeyDetail describes one source key for a status message. Folder and name are
// not secret. They are quoted and cut, because the panel accepts any text there.
func KeyDetail(path, name string) string {
	cut := func(value string) string {
		if runes := []rune(value); len(runes) > 120 {
			return strconv.Quote(string(runes[:120])) + "..."
		}
		return strconv.Quote(value)
	}
	return "name " + cut(name) + " in folder " + cut(path)
}

func (PlainSnapshot) String() string   { return "authenticated plain snapshot [redacted]" }
func (PlainSnapshot) GoString() string { return "authenticated plain snapshot [redacted]" }
func (s *PlainSnapshot) Valid() bool   { return s != nil && s.valid }
func (s *PlainSnapshot) Matches(project, environment, group string) bool {
	return s.Valid() && s.project == project && s.environment == environment && s.group == group
}

// CompleteFor reports whether the panel confirmed that it returned every
// readable key of this folder. A panel before 1.2.5 ignores the folder request
// and keeps one value per name across the whole environment, so a key missing
// from such an answer may still exist.
func (s *PlainSnapshot) CompleteFor(folder string) bool {
	return s.Valid() && s.folder != "" && s.folder == folder
}
func (s *PlainSnapshot) Values() []PlainValue {
	if s == nil {
		return nil
	}
	return append([]PlainValue{}, s.values...)
}

func plainSlug(value string) bool {
	if len(value) < 1 || len(value) > 63 || value[0] == '-' || value[len(value)-1] == '-' {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// plainMetadata accepts every name and folder the panel can store. A folder is an
// opaque label there: "..", a backslash or a decomposed letter has no special
// meaning, is compared as bytes and never becomes a file path. Rejecting such a
// key here would stop every binding of the environment, not only its own.
func plainMetadata(value string, runes int) bool {
	return value != "" && utf8.ValidString(value) && utf8.RuneCountInString(value) <= runes && strings.IndexFunc(value, func(c rune) bool {
		return c < 0x20 || c == 0x7f
	}) < 0
}

func plainPath(value string) bool {
	if !plainMetadata(value, maxPlainPathRunes) || value[0] != '/' {
		return false
	}
	return value == "/" || !strings.HasSuffix(value, "/") && !strings.Contains(value, "//")
}

// PlainSecrets never falls back from E2E2: callers must first authorize an
// explicit Plain binding. Encrypted projects/keys are rejected, even over TLS.
// The folder is requested explicitly; an older panel ignores it, see CompleteFor.
func (c *Client) PlainSecrets(ctx context.Context, s Session, group, project, environment, folder string) (*PlainSnapshot, error) {
	if !plainPath(folder) || !plainSlug(project) || !plainSlug(environment) || group != "" && !plainSlug(group) {
		return nil, failure("ScopeDenied")
	}
	query := url.Values{"project": {project}, "env": {environment}, "folder": {folder}}
	if group != "" {
		query.Set("group", group)
	}
	raw, err := c.boundedGET(ctx, s, "/api/v1/machine/secrets?"+query.Encode(), 32<<20)
	if err != nil {
		var typed *Error
		if errors.As(err, &typed) && typed.Reason == "CanonicalSnapshotUnavailable" {
			return nil, failure("SourceUnavailable")
		}
		return nil, err
	}
	snapshot, err := DecodePlainSnapshot(raw, project, environment)
	if err == nil && snapshot.folder != "" && snapshot.folder != folder {
		return nil, failure("ScopeDenied")
	}
	if err == nil {
		snapshot.group = group
	}
	return snapshot, err
}

// DecodePlainSnapshot validates the complete bounded response before any
// selection or Kubernetes mutation. No response field is a trust authority.
func DecodePlainSnapshot(raw []byte, project, environment string) (*PlainSnapshot, error) {
	var wire struct {
		Project     string `json:"project"`
		Environment string `json:"environment"`
		Values      []struct {
			Name  string `json:"name"`
			Path  string `json:"path"`
			Value string `json:"value"`
		} `json:"values"`
		E2E        *bool           `json:"e2e"`
		ProjectKey json.RawMessage `json:"project_key"`
		Folder     *string         `json:"folder,omitempty"`
	}
	// One value is an object and three strings. The parser reads past the key
	// limit, so that a long list is reported as SourceBounds below.
	canonicalize := func(raw []byte) ([]byte, error) {
		return e2e2.CanonicalWide(raw, 32<<20, 4*maxPlainValues*4+64, 4*maxPlainValues)
	}
	canonical, err := canonicalize(raw)
	if err != nil {
		return nil, failure("SourceInvalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(canonical))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&wire) != nil || wire.E2E == nil || wire.Values == nil {
		return nil, failure("SourceInvalid")
	}
	round, err := json.Marshal(wire)
	if err != nil {
		return nil, failure("SourceInvalid")
	}
	round, err = canonicalize(round)
	if err != nil || !bytes.Equal(round, canonical) {
		return nil, failure("SourceInvalid")
	}
	if *wire.E2E || !bytes.Equal(wire.ProjectKey, []byte("null")) {
		return nil, failure("UpgradeRequired")
	}
	if !plainSlug(project) || !plainSlug(environment) || wire.Project != project || wire.Environment != environment {
		return nil, failure("ScopeDenied")
	}
	folder := ""
	if wire.Folder != nil {
		if folder = *wire.Folder; !plainPath(folder) {
			return nil, failure("SourceInvalid")
		}
	}
	if len(wire.Values) > maxPlainValues {
		return nil, &Error{Reason: "SourceBounds", Detail: "more than " + strconv.Itoa(maxPlainValues) + " keys"}
	}
	seen, total := map[string]bool{}, 0
	values := make([]PlainValue, 0, len(wire.Values))
	for _, value := range wire.Values {
		if !plainMetadata(value.Name, maxPlainNameRunes) || !plainPath(value.Path) {
			return nil, &Error{Reason: "SourceInvalid", Detail: KeyDetail(value.Path, value.Name)}
		}
		key := value.Path + "\x00" + value.Name
		if seen[key] {
			return nil, &Error{Reason: "DuplicateSourceKey", Detail: KeyDetail(value.Path, value.Name)}
		}
		seen[key] = true
		if len(value.Value) > maxPlainValueBytes-total {
			return nil, &Error{Reason: "SourceBounds", Detail: "values exceed 8 MiB at " + KeyDetail(value.Path, value.Name)}
		}
		total += len(value.Value)
		values = append(values, PlainValue{value.Path, value.Name, value.Value})
	}
	return &PlainSnapshot{values: values, valid: true, project: project, environment: environment, folder: folder}, nil
}
