# AGENTS.md

## Overview

`github.com/qvik/go-oidc-mle` (package `oidc`) is a Go library wrapping `golang.org/x/oauth2` and `github.com/coreos/go-oidc/v3` to implement the OIDC authorization code flow with optional Message Level Encryption (MLE) using encrypted request objects and JWE responses.

## Repository Layout

- `config.go` — `Config` struct for client initialization
- `oidc.go` — `OIDCInterface`, `OIDCClient`, `OIDCClientEncrypted`, `Tokens`, `Must`, `NewClient`, `NewClientMLE`
- `jwks.go` — `RemoteKeyStore` (`NewRemoteKeyStore`, thread-safe JWKS cache honoring `Cache-Control` headers), `fetchKeys`, `doRequest`
- `utils.go` — internal helpers, JOSE algorithm allowlists, and `encrypterContextKey` / `mockEncrypter` test hook
- `go_oidc_mle_suite_test.go`, `*_test.go` — Ginkgo v2 + Gomega unit test suite
- `examples/mle/main.go`, `examples/normal/main.go` — runnable Signicat demo programs
- `.golangci.yml` — golangci-lint v2 configuration
- `.github/workflows/ci.yml` — CI checks (lint, `go mod tidy -diff`, `govulncheck`, cross-platform race tests)

## Commands

Run these before finishing changes:

```bash
go test -race -cover ./...
golangci-lint run
go mod tidy -diff
```

When changing dependencies or the Go version, also run:

```bash
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
```

Do not commit generated coverage files such as `coverage.out`.

## Coding Conventions

- **Comments:** Do **not** add unnecessary comments. Never add comments that narrate what the code obviously does, restate variable/function names, or explain straightforward test steps. Only write:
  - Go doc comments on exported symbols (`type`, `func`, `const`, `var`).
  - Short "why" comments for non-obvious invariants, locking requirements (e.g., caller must hold a mutex), or subtle workarounds.
- **Public API compatibility:** Preserve exported types, struct field names, and `OIDCInterface` signatures unless a breaking change is explicitly requested. Pre-existing naming such as `ClientId`, `RedirectUri`, `IdToken`, and `ById` is intentional (`.golangci.yml` disables `ST1003` for this reason).
- **Linter rules:** Follow `.golangci.yml` (v2, `standard` linters plus `staticcheck` with `all`, excluding `QF1003` and `ST1003`).
- **JOSE package version:** Library code imports `github.com/go-jose/go-jose/v4` (and `v4/jwt`). Do not re-introduce `go-jose/v3`. Note that `go-jose/v4/jwt` rejects asymmetric JWE key algorithms in `jwt.ParseSignedAndEncrypted`, so encrypted UserInfo responses are parsed via `jose.ParseEncryptedCompact` + `jwt.ParseSigned` with explicit algorithm allowlists.
- **Error handling:** Wrap underlying errors with `fmt.Errorf("...: %w", err)` so callers can inspect root causes with `errors.Is` / `errors.As`.
- **HTTP & context:** Pass `ctx context.Context` per call rather than storing it in structs, and route custom HTTP calls through `doRequest(ctx, req)` so callers and tests can inject a custom `*http.Client` via `oauth2.HTTPClient` in `context.Context`.
- **Concurrency:** Keep `RemoteKeyStore` safe for concurrent use—keep mutable fields (`keys`, `expiry`) unexported, access them under `r.mutex`, and return copies of keys rather than pointers into the cached slice.
- **Go version:** Respect the minimum Go version in `go.mod` (CI tests against both the `go.mod` version and latest stable Go across Linux, macOS, and Windows).

## Testing Guidelines

- Write unit tests using **Ginkgo v2** (`Describe`, `It`, `BeforeEach`) and **Gomega** (`Expect`).
- Tests must be deterministic and make **no real network calls**:
  - Mock HTTP requests using `newMockClient(MockRoundTrip)` injected via `context.WithValue(ctx, oauth2.HTTPClient, mockClient)`.
  - Mock JWE encryption errors/outputs using `encrypterContextKey` and `mockEncrypter` when needed.
  - Reuse shared RSA fixture keys generated in `BeforeSuite` (`go_oidc_mle_suite_test.go`) rather than calling `rsa.GenerateKey` in individual specs.
- Always run tests with `-race`. In concurrent tests, call `defer GinkgoRecover()` inside spawned goroutines.
- Keep test coverage high for any new or modified code paths.

## Git & Commits

- Follow Conventional Commits (`feat:`, `fix:`, `chore:`, `ci:`, `docs:`, etc.) with concise, imperative subjects and keep commit message lines to 80 characters or fewer.
