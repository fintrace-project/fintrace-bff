# fintrace-bff

The front door of [fintrace](https://github.com/fintrace-project/fintrace-core), a personal finance ledger.
Browsers talk only to this service (a "backend for frontend"). It signs users in, keeps their sessions, and
passes requests on to the services behind it.

Written in Go, on the standard library's HTTP server and proxy.

## What it does

- **Signs users in** through OpenID Connect. The tokens stay on the server; the browser only gets a session
  cookie.
- **Proxies an explicit list of routes.** An API route that is not on the list answers 404, even if Core has it.
- **Protects the browser**: security headers, a content security policy, and refusal of cross-origin changes.

| Path | Goes to |
| --- | --- |
| `/auth/login`, `/callback`, `/session`, `/logout` | the BFF itself |
| `/healthz` | the BFF itself |
| `/.well-known/assetlinks.json` | the BFF itself: lets Android open the mobile app's sign-in link |
| `/api/v1/…` (listed routes) | [`fintrace-core`](https://github.com/fintrace-project/fintrace-core) |
| `POST /api/v1/workspaces/{id}/import` | [`fintrace-mok-importer`](https://github.com/fintrace-project/fintrace-mok-importer) |
| everything else, `GET` only | [`fintrace-web`](https://github.com/fintrace-project/fintrace-web) |

API clients without a browser can send an `Authorization: Bearer` token instead of using a session.

Sessions are kept in memory, so restarting the service signs everyone out.

## Run it

You need the Go version in `go.mod`, and an OpenID Connect provider with a client for the BFF whose redirect
URI is `<BFF_PUBLIC_ORIGIN>/auth/callback`. The provider must be reachable when the BFF starts.

```bash
export FINTRACE_OAUTH2_ISSUER_URI=https://<keycloak-host>/realms/<realm>
export BFF_OAUTH2_CLIENT_ID=fintrace-bff
export BFF_OAUTH2_CLIENT_SECRET=<secret>
export BFF_PUBLIC_ORIGIN=http://localhost:8100
export BFF_CORE_URL=http://localhost:8080
export BFF_MOK_IMPORTER_URL=http://localhost:8090
export BFF_WEB_URL=http://localhost:5173
BFF_LISTEN_ADDR=:8100 go run ./cmd/fintrace-bff
```

All of those but `BFF_LISTEN_ADDR` are required. `BFF_PUBLIC_ORIGIN` must match what the browser's address
bar shows, exactly, or sign-in and every change will be refused.

The optional ones:

| Variable | Default | Meaning |
| --- | --- | --- |
| `BFF_LISTEN_ADDR` | `:8080` | Address to listen on |
| `BFF_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARN` or `ERROR` |
| `BFF_SESSION_IDLE` | `168h` | How long an unused session lasts |
| `BFF_SESSION_MAX` | `720h` | How long any session lasts |
| `BFF_CONTENT_SECURITY_POLICY` | built in | Replaces the policy; a Vite dev server needs a looser one |

## Test

```bash
go vet ./...
go test -race ./...
```

One test checks the route list against Core's API and is skipped unless `CORE_OPENAPI` names a spec:

```bash
CORE_OPENAPI=/path/to/fintrace-core/openapi.json go test ./internal/server/proxy
```

CI runs it against the Core release pinned in `core-api.properties`, along with `gofmt` and `golangci-lint`.

## Finding your way around

| Package | What is there |
| --- | --- |
| `cmd/fintrace-bff` | The entry point |
| `internal/config` | Reading and checking the environment |
| `internal/server` | Routes, headers and cross-origin checks |
| `internal/server/proxy` | The upstreams and the list of allowed routes |
| `internal/session` | Sign-in, sign-out, sessions and token refresh |
| `internal/csp` | The content security policy |

**To expose a new Core endpoint**, add it to the list in `internal/server/proxy/routes.go`.

## Docker and releases

`docker build -t fintrace-bff .` compiles the binary inside the image; nothing has to be built first. Pushing
a `vX.Y.Z` tag publishes `ghcr.io/fintrace-project/fintrace-bff`.

## Licence

No licence has been chosen yet, so all rights are reserved.
