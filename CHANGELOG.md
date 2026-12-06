# Changelog

All notable changes to this project—including breaking API updates and migration
instructions—are documented in this file. Because this library does not publish
tagged releases yet, entries are grouped by date.

## 2026-12-06

### Breaking Changes & Migration

#### 1. Per-call `context.Context`

`OIDCClient`, `OIDCClientEncrypted`, and `RemoteKeyStore` no longer store the initialization `context.Context`. Pass a request-scoped `ctx` (such as `r.Context()` in HTTP handlers) as the first argument to every client and key store method:

```go
// Before
url, err := client.AuthRequestURL(state, options)
tokens, err := client.Exchange(code, exchangeOpts)
tokens, err := client.ExchangeWithNonce(code, nonce, exchangeOpts)
idToken, err := client.Verify(rawIDToken)
err = client.UserInfo(tokenSource, &userInfo)
err = client.HandleCallback(state, nonce, r.URL.Query(), &userInfo)
key, err := keyStore.ByUse("enc")
key, err := keyStore.ById(kid)

// After
url, err := client.AuthRequestURL(r.Context(), state, options)
tokens, err := client.Exchange(r.Context(), code, exchangeOpts)
tokens, err := client.ExchangeWithNonce(r.Context(), code, nonce, exchangeOpts)
idToken, err := client.Verify(r.Context(), rawIDToken)
err = client.UserInfo(r.Context(), tokenSource, &userInfo)
err = client.HandleCallback(r.Context(), state, nonce, r.URL.Query(), &userInfo)
key, err := keyStore.ByUse(r.Context(), "enc")
key, err := keyStore.ById(r.Context(), kid)
```

If you inject a custom `*http.Client` via `oauth2.HTTPClient`, attach it to the `ctx` passed to each call as well as to `NewClient` / `NewClientMLE`.

#### 2. Migration from `go-jose/v3` to `go-jose/v4`

- The library now uses `github.com/go-jose/go-jose/v4`. If your code references `*jose.JSONWebKey` returned by `RemoteKeyStore`, update your import from `github.com/go-jose/go-jose/v3` to `github.com/go-jose/go-jose/v4`.
- JWE and JWS parsing now enforces explicit algorithm allowlists: `PBES2*` and `RSA1_5` key encryption algorithms and symmetric `HS*` JWS signature algorithms are rejected.

#### 3. Encapsulated `RemoteKeyStore`

Mutable fields on `RemoteKeyStore` (`JSONWebKeySet`, `Context`, `JwksURI`, `Expiry`) are no longer exported to prevent races with concurrent JWKS refreshes. Use the constructor and thread-safe methods instead:

```go
// Before
store := &oidc.RemoteKeyStore{Context: ctx, JwksURI: jwksURI}
exp := store.Expiry

// After
store, err := oidc.NewRemoteKeyStore(ctx, jwksURI)
exp := store.Expiry()
```

#### 4. Removed `EncrypterContextKey`

The internal testing constant `EncrypterContextKey` is no longer exported.

### Notable Behavioral Changes

- **`Exchange` and `UserInfo` error wrapping:** Underlying errors are now wrapped with `%w` instead of discarded. Replace exact error string equality checks with `errors.Is`, `errors.As`, or prefix matching.
- **Destination pointer validation:** Passing a non-pointer struct to `UserInfo` or `HandleCallback` now returns an unmarshal error instead of silently succeeding.
- **Request object `enc` algorithm:** `NewClientMLE` now selects the strongest supported content encryption algorithm from `request_object_encryption_enc_values_supported` in discovery metadata (falling back to `A256CBC-HS512` if omitted, or returning an error if none are supported).
- **Immutable inputs:** `NewClient` / `NewClientMLE` no longer mutate `config.Scopes`, and `OIDCClientEncrypted.AuthRequestURL` no longer mutates the caller's `opts` map.
