package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"testing"

	"go.opentelemetry.io/otel/trace/noop"
)

// Android asks with no session and follows no redirect.
func TestAssetLinksAnswerWithoutASession(t *testing.T) {
	rec := httptest.NewRecorder()
	mustRoutes(t, noop.NewTracerProvider()).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/assetlinks.json", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}
	if got := rec.Header().Values("Set-Cookie"); len(got) != 0 {
		t.Errorf("Set-Cookie = %q, want none", got)
	}

	var statements []struct {
		Relation []string
		Target   struct {
			Namespace    string
			PackageName  string   `json:"package_name"`
			Fingerprints []string `json:"sha256_cert_fingerprints"`
		}
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &statements); err != nil {
		t.Fatal(err)
	}
	if len(statements) != 1 {
		t.Fatalf("%d statements, want 1", len(statements))
	}
	s := statements[0]
	if !slices.Contains(s.Relation, "delegate_permission/common.handle_all_urls") {
		t.Errorf("relation = %q, want the one for links", s.Relation)
	}
	if s.Target.Namespace != "android_app" || s.Target.PackageName != "com.github.melancholic.fintrace" {
		t.Errorf("target = %s %s, want the mobile app", s.Target.Namespace, s.Target.PackageName)
	}
	if len(s.Target.Fingerprints) == 0 {
		t.Error("no fingerprint")
	}
	// A fingerprint in lower case or without colons is ignored by Android without a word.
	sha256 := regexp.MustCompile(`^([0-9A-F]{2}:){31}[0-9A-F]{2}$`)
	for _, f := range s.Target.Fingerprints {
		if !sha256.MatchString(f) {
			t.Errorf("fingerprint %q is not colon-separated upper-case SHA-256", f)
		}
	}
}
