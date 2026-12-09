# Unlike the Kotlin services, the binary is built here: a Go build needs no warm daemon, and
# compiling in the image keeps run-local.sh and the release job free of a separate build step.
# Both stages pinned by digest so a base update is a commit, and an unchanged release still rebuilds for
# it (§7.8); Dependabot moves the digests
FROM golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5 AS build
WORKDIR /src

COPY go.mod go.sum* ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY . .
# Static, so it runs on distroless with no libc
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/fintrace-bff ./cmd/fintrace-bff

# No shell and no package manager; ships CA certificates for the realm and tzdata for TZ
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/fintrace-bff /fintrace-bff

EXPOSE 8080
# Exec form, so SIGTERM from `docker stop` reaches the binary and shuts it down gracefully
ENTRYPOINT ["/fintrace-bff"]
