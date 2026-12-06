package oidc

import (
	"context"
	"fmt"
	"net/http"
	"slices"

	"github.com/go-jose/go-jose/v4"
)

// contextKey is a custom type for context keys to avoid collisions.
type contextKey string

// EncrypterContextKey is the context key for injecting a mock encrypter during testing.
const EncrypterContextKey contextKey = "EncrypterContextKey"

// Scope value that the client uses to request openid connect authentication
const scopeOpenID string = "openid"

// TODO(janne): find a better way to enable mocking with go-jose
// mockEncrypter is only used to enable mocking the jose.Encrypter for testing
// purposes. However, we need to define it here to be able to get the value
// from the context during runtime.
type mockEncrypter struct {
	encryption jose.JSONWebEncryption
	opts       jose.EncrypterOptions
	error      error
}

func (m *mockEncrypter) Encrypt(_ []byte) (*jose.JSONWebEncryption, error) {
	if m.error != nil {
		return nil, m.error
	}
	return &m.encryption, nil
}

func (m *mockEncrypter) EncryptWithAuthData(_ []byte, _ []byte) (*jose.JSONWebEncryption, error) {
	if m.error != nil {
		return nil, m.error
	}
	return &m.encryption, nil
}

func (m *mockEncrypter) Options() jose.EncrypterOptions {
	return m.opts
}

// newEncrypter is a convenience method for creating a jose.Encrypter using a specified JWK.
func newEncrypter(ctx context.Context, key *jose.JSONWebKey, enc jose.ContentEncryption, alg jose.KeyAlgorithm, options jose.EncrypterOptions) (jose.Encrypter, error) {
	encrypter, err := jose.NewEncrypter(enc, jose.Recipient{
		Algorithm: alg,
		Key:       key,
	}, &options)
	if err != nil {
		return nil, err
	}

	if e, ok := ctx.Value(EncrypterContextKey).(mockEncrypter); ok {
		return &e, nil
	}
	return encrypter, nil
}

// statusCodeIs2xx checks if the status code is between 200 and 299 range inclusive.
func statusCodeIs2xx(statusCode int) bool {
	return statusCode >= http.StatusOK && statusCode < http.StatusMultipleChoices
}

// addOpenIdToScope adds "openid" to the scope if not present
func addOpenIdToScope(scope []string) []string {
	if slices.Contains(scope, scopeOpenID) {
		return scope
	}

	return append([]string{scopeOpenID}, scope...)
}

// allowedKeyAlgorithms excludes PBES2 (DoS vector) and RSA1_5 (rejected by
// go-jose/v4 JWT parsing due to padding oracle risks).
var allowedKeyAlgorithms = []jose.KeyAlgorithm{
	jose.RSA_OAEP,
	jose.RSA_OAEP_256,
	jose.A128KW,
	jose.A192KW,
	jose.A256KW,
	jose.DIRECT,
	jose.ECDH_ES,
	jose.ECDH_ES_A128KW,
	jose.ECDH_ES_A192KW,
	jose.ECDH_ES_A256KW,
	jose.A128GCMKW,
	jose.A192GCMKW,
	jose.A256GCMKW,
}

// allowedContentEncryptions lists supported JWE content encryption algorithms
// in preference order.
var allowedContentEncryptions = []jose.ContentEncryption{
	jose.A256CBC_HS512,
	jose.A256GCM,
	jose.A192CBC_HS384,
	jose.A192GCM,
	jose.A128CBC_HS256,
	jose.A128GCM,
}

// allowedSignatureAlgorithms excludes symmetric HMAC algorithms to prevent
// asymmetric-to-HMAC key confusion.
var allowedSignatureAlgorithms = []jose.SignatureAlgorithm{
	jose.RS256,
	jose.RS384,
	jose.RS512,
	jose.ES256,
	jose.ES384,
	jose.ES512,
	jose.PS256,
	jose.PS384,
	jose.PS512,
	jose.EdDSA,
}

func selectRequestObjectEnc(supported []string) (jose.ContentEncryption, error) {
	if len(supported) == 0 {
		return jose.A256CBC_HS512, nil
	}
	for _, alg := range allowedContentEncryptions {
		if slices.Contains(supported, string(alg)) {
			return alg, nil
		}
	}
	return "", fmt.Errorf("no supported request object content encryption algorithm in %v", supported)
}
