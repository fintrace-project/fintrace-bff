package proxy

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestCoreRoutesAreServedByCore(t *testing.T) {
	path := os.Getenv("CORE_OPENAPI")
	if path == "" {
		t.Skip("CORE_OPENAPI names no Core spec")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read Core's spec: %v", err)
	}
	var spec struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatalf("parse Core's spec: %v", err)
	}
	if len(spec.Paths) == 0 {
		t.Fatal("Core's spec lists no paths")
	}

	for _, route := range coreProxiedRoutes {
		method, routePath, _ := strings.Cut(route, " ")
		if _, ok := spec.Paths[routePath][strings.ToLower(method)]; !ok {
			t.Errorf("%s is allowlisted, but Core's spec has no such operation", route)
		}
	}
}
