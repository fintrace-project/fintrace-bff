package server

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/fintrace-project/fintrace-bff/internal/config"
	"github.com/fintrace-project/fintrace-bff/internal/httperr"
	"github.com/fintrace-project/fintrace-bff/internal/server/proxy"
	"github.com/fintrace-project/fintrace-bff/internal/session"
)

const healthzPath = "/healthz"
const assetLinksPath = "/.well-known/assetlinks.json"
const authSignInPath = "/auth/login"
const authCallbackPath = "/auth/callback"
const authSessionStatePath = "/auth/session"
const authSignOutPath = "/auth/logout"

// Android reads it to let the mobile app open this host's sign-in link; the fingerprint is its release key's.
//
//go:embed assetlinks.json
var assetLinks []byte

type Authenticator interface {
	SignIn(http.ResponseWriter, *http.Request)
	Callback(http.ResponseWriter, *http.Request)
	SessionState(http.ResponseWriter, *http.Request)
	SignOut(http.ResponseWriter, *http.Request)
	BearerFromSession(http.Handler) http.Handler
	VerifyBearer(http.Handler) http.Handler
}

func RoutesHandler(
	tp trace.TracerProvider,
	auth Authenticator,
	cfg config.Config,
	proxies proxy.UpstreamProxies,
) (http.Handler, error) {
	mux := http.NewServeMux()
	authn := authenticate(auth)

	// Registered routes
	registerHealth(mux)
	registerAssetLinks(mux)
	registerAuth(mux, auth)
	registerNotFound(mux)
	proxy.RegisterWebRoutes(mux, proxies.Web)
	proxy.RegisterCoreRoutes(mux, authn, proxies.Core)
	proxy.RegisterImporterRoutes(mux, authn, proxies.MOKImporter)

	// Wrappers
	h, err := withCSRF(mux, cfg)
	if err != nil {
		return nil, err
	}

	return withTracing(withSecurityHeaders(h, cfg), tp), nil
}

func withCSRF(handler http.Handler, cfg config.Config) (http.Handler, error) {
	p := http.NewCrossOriginProtection()
	origin := cfg.PublicOrigin.String()
	err := p.AddTrustedOrigin(origin)
	if err != nil {
		return nil, fmt.Errorf("csrf: trust %s: %w", origin, err)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hasBearer(r) && strings.HasPrefix(r.URL.Path, "/api/") {
			handler.ServeHTTP(w, r)
			return
		}

		err := p.Check(r)
		if err == nil && isUnsafe(r.Method) && r.Header.Get("Origin") == "" {
			err = errors.New("missing Origin header")
		}
		if err != nil {
			slog.WarnContext(r.Context(), "cross-origin request refused",
				"method", r.Method, "path", r.URL.Path, "origin", r.Header.Get("Origin"), "error", err)
			http.Error(w, "cross-origin request refused", http.StatusForbidden)
			return
		}
		handler.ServeHTTP(w, r)
	}), nil
}

func withTracing(next http.Handler, tp trace.TracerProvider) http.Handler {
	return otelhttp.NewHandler(next, "fintrace-bff",
		otelhttp.WithPublicEndpointFn(func(*http.Request) bool { return true }),
		otelhttp.WithTracerProvider(tp),
		otelhttp.WithPropagators(propagation.TraceContext{}),
		otelhttp.WithFilter(func(r *http.Request) bool { return r.URL.Path != healthzPath }),
	)
}

func registerHealth(mux *http.ServeMux) {
	const path = http.MethodGet + " " + healthzPath

	healthzHandler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"status":"UP"}`)
	}

	mux.HandleFunc(path, healthzHandler)
	slog.Info("route registered", "pattern", path)
}

func registerAssetLinks(mux *http.ServeMux) {
	const path = http.MethodGet + " " + assetLinksPath
	mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(assetLinks)
	})
	slog.Info("route registered", "pattern", path)
}

func registerAuth(mux *http.ServeMux, auth Authenticator) {
	registerAuthSignIn(mux, auth)
	registerAuthCallback(mux, auth)
	registerAuthSessionState(mux, auth)
	registerAuthSignOut(mux, auth)
}

func registerAuthSignIn(mux *http.ServeMux, auth Authenticator) {
	const path = http.MethodGet + " " + authSignInPath
	mux.HandleFunc(path, auth.SignIn)
	slog.Info("route registered", "pattern", path)
}

func registerAuthCallback(mux *http.ServeMux, auth Authenticator) {
	const path = http.MethodGet + " " + authCallbackPath
	mux.HandleFunc(path, auth.Callback)
	slog.Info("route registered", "pattern", path)
}

func registerAuthSessionState(mux *http.ServeMux, auth Authenticator) {
	const path = http.MethodGet + " " + authSessionStatePath
	mux.HandleFunc(path, auth.SessionState)
	slog.Info("route registered", "pattern", path)
}

func registerAuthSignOut(mux *http.ServeMux, auth Authenticator) {
	const path = http.MethodPost + " " + authSignOutPath
	mux.HandleFunc(path, auth.SignOut)
	slog.Info("route registered", "pattern", path)
}

func registerNotFound(mux *http.ServeMux) {
	notFound := func(w http.ResponseWriter, r *http.Request) {
		httperr.Write(w, r, http.StatusNotFound, httperr.RouteNotFound, "no such route")
	}
	for _, path := range []string{"/api/", "/auth/"} {
		mux.HandleFunc(path, notFound)
		slog.Info("route registered", "pattern", path)
	}
}

func isUnsafe(s string) bool {
	return s != http.MethodGet && s != http.MethodOptions && s != http.MethodHead
}

func authenticate(auth Authenticator) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		byToken := auth.VerifyBearer(next)
		bySession := auth.BearerFromSession(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if hasBearer(r) {
				byToken.ServeHTTP(w, r)
				return
			}
			bySession.ServeHTTP(w, r)
		})
	}
}

func hasBearer(r *http.Request) bool {
	_, ok := session.BearerToken(r)
	return ok
}
