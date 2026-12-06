// Package oidc provides OpenID Connect wrapper that implements message level encryption using the optional
// encrypted request object.
package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"
)

// OIDCInterface defines the functions that the clients must implement.
type OIDCInterface interface {
	Exchange(ctx context.Context, code string, options map[string]string) (*Tokens, error)
	ExchangeWithNonce(ctx context.Context, code, nonce string, options map[string]string) (*Tokens, error)
	AuthRequestURL(ctx context.Context, state string, options map[string]any) (string, error)
	Verify(ctx context.Context, token string) (*oidc.IDToken, error)
	UserInfo(ctx context.Context, token oauth2.TokenSource, user any) error
	HandleCallback(ctx context.Context, state, nonce string, queryParams url.Values, user any) error
}

// Must is a convenience function to make sure that the OIDC client is
// successfully initialised. If the client initialization fails the function
// panics.
func Must(client OIDCInterface, err error) OIDCInterface {
	if err != nil {
		panic(err)
	}

	return client
}

// NewClient initializes and returns OIDClient that can be used to implement
// OIDC authorization code flow. Discovery is used to read the provider's oidc
// configuration.
func NewClient(ctx context.Context, config *Config) (*OIDCClient, error) {
	scopes := addOpenIdToScope(config.Scopes)
	oidcProvider, err := oidc.NewProvider(ctx, config.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("unable to initialize client: %w", err)
	}

	oidcConfig := &oidc.Config{
		ClientID: config.ClientId,
	}

	oauth2Config := oauth2.Config{
		ClientID:     config.ClientId,
		ClientSecret: config.ClientSecret,
		Endpoint:     oidcProvider.Endpoint(),
		RedirectURL:  config.RedirectUri,
		Scopes:       scopes,
	}

	return &OIDCClient{
		oauth2Config: &oauth2Config,
		oidcConfig:   oidcConfig,
		provider:     oidcProvider,
	}, nil
}

// NewClientMLE initialises and returns OIDClientEncrypted which can be used
// to implement OIDC authorization code flow with message level encryption.
// Discovery is used to read the provider's oidc configuration.
func NewClientMLE(ctx context.Context, config *Config) (*OIDCClientEncrypted, error) {
	scopes := addOpenIdToScope(config.Scopes)
	oidcProvider, err := oidc.NewProvider(ctx, config.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("unable to initialize client: %w", err)
	}

	var endpoints providerEndpoints
	err = oidcProvider.Claims(&endpoints)
	if err != nil {
		return nil, err
	}

	requestObjectEnc, err := selectRequestObjectEnc(endpoints.RequestObjectEncValuesSupported)
	if err != nil {
		return nil, err
	}

	remoteKeySet, err := providerRemoteKeys(ctx, endpoints.JwksURL)
	if err != nil {
		return nil, err
	}

	oidcConfig := &oidc.Config{
		ClientID: config.ClientId,
	}
	oauth2Config := oauth2.Config{
		ClientID:     config.ClientId,
		ClientSecret: config.ClientSecret,
		Endpoint:     oidcProvider.Endpoint(),
		RedirectURL:  config.RedirectUri,
		Scopes:       scopes,
	}

	var localKey jose.JSONWebKey
	err = json.Unmarshal([]byte(config.LocalJWK), &localKey)
	if err != nil {
		return nil, err
	}

	return &OIDCClientEncrypted{
		oauth2Config:     &oauth2Config,
		oidcConfig:       oidcConfig,
		provider:         oidcProvider,
		decryptionKey:    &localKey,
		remoteKeySet:     remoteKeySet,
		requestObjectEnc: requestObjectEnc,
	}, nil
}

// Tokens combines both the oauth2 token and the oidc specific idToken
type Tokens struct {
	Oauth2Token *oauth2.Token
	IdToken     *oidc.IDToken
}

// OIDCClient wraps oauth2 and go-oidc libraries and provides
// convenience functions for implementing OIDC authorization code flow.
type OIDCClient struct {
	oauth2Config *oauth2.Config
	oidcConfig   *oidc.Config
	provider     *oidc.Provider
}

// Exchange exchanges the authorization code to a token.
func (o *OIDCClient) Exchange(ctx context.Context, code string, options map[string]string) (*Tokens, error) {
	opts := make([]oauth2.AuthCodeOption, 0, len(options))
	for key, value := range options {
		opts = append(opts, oauth2.SetAuthURLParam(key, value))
	}
	oauth2Token, err := o.oauth2Config.Exchange(ctx, code, opts...)
	if err != nil {
		return nil, fmt.Errorf("unable to exchange code for token: %w", err)
	}
	rawIDToken, ok := oauth2Token.Extra("id_token").(string)
	if !ok {
		return nil, errors.New("no id_token field in oauth2 token")
	}

	idToken, err := o.Verify(ctx, rawIDToken)
	if err != nil {
		return nil, fmt.Errorf("unable to verify signature: %w", err)
	}
	return &Tokens{
		Oauth2Token: oauth2Token,
		IdToken:     idToken,
	}, nil
}

// ExchangeWithNonce exchanges the authorization code to a token and verifies the nonce
func (o *OIDCClient) ExchangeWithNonce(ctx context.Context, code, nonce string, options map[string]string) (*Tokens, error) {
	tokens, err := o.Exchange(ctx, code, options)
	if err != nil {
		return nil, err
	}

	if tokens.IdToken.Nonce != nonce {
		return nil, fmt.Errorf("nonce is not the one specified. expected '%s', got '%s'", nonce, tokens.IdToken.Nonce)
	}

	return tokens, nil
}

// AuthRequestURL returns the URL for authorization request.
func (o *OIDCClient) AuthRequestURL(_ context.Context, state string, options map[string]any) (string, error) {
	opts := make([]oauth2.AuthCodeOption, 0, len(options))
	for key, value := range options {
		switch v := value.(type) {
		case []string:
			opts = append(opts, oauth2.SetAuthURLParam(key, strings.Join(v, " ")))
		case string:
			opts = append(opts, oauth2.SetAuthURLParam(key, v))
		default:
			return "", fmt.Errorf("unknown request option type: '%T'", v)
		}
	}

	return o.oauth2Config.AuthCodeURL(state, opts...), nil
}

// Verify verifies the signature of the token. Note that the possible nonce in
// the token is not verified; use ExchangeWithNonce for nonce validation.
func (o *OIDCClient) Verify(ctx context.Context, token string) (*oidc.IDToken, error) {
	verifier := o.provider.Verifier(o.oidcConfig)
	return verifier.Verify(ctx, token)
}

// UserInfo fetches user information from provider's user info endpoint.
func (o *OIDCClient) UserInfo(ctx context.Context, token oauth2.TokenSource, user any) error {
	userInfo, err := o.provider.UserInfo(ctx, token)
	if err != nil {
		return fmt.Errorf("unable to fetch user info: %w", err)
	}
	err = userInfo.Claims(user)
	if err != nil {
		return fmt.Errorf("unable to marshal claims: %w", err)
	}
	return nil
}

// HandleCallback is a convenience function which exchanges the authorization
// code to token and then uses the token to request user information from user
// info endpoint. The implementation does not use message level encryption.
func (o *OIDCClient) HandleCallback(ctx context.Context, state, nonce string, queryParams url.Values, user any) error {
	return handleCallback(ctx, o, o.oauth2Config.ClientID, state, nonce, queryParams, user)
}

// OIDCClientEncrypted wraps oauth2 and oidc libraries and provides
// convenience functions for implementing OIDC authentication. The difference
// between OIDCClientEncrypted and OIDCClient is that the former uses message
// level encryption when communicating with the service provider.
type OIDCClientEncrypted struct {
	oauth2Config     *oauth2.Config
	oidcConfig       *oidc.Config
	provider         *oidc.Provider
	decryptionKey    *jose.JSONWebKey
	remoteKeySet     *RemoteKeyStore
	requestObjectEnc jose.ContentEncryption
}

// AuthRequestURL returns the authorization request URL with encrypted request object.
func (o *OIDCClientEncrypted) AuthRequestURL(ctx context.Context, state string, opts map[string]any) (string, error) {
	params := make(map[string]any, len(opts)+5)
	maps.Copy(params, opts)

	// Mandatory parameters override any conflicting caller-supplied options.
	params["response_type"] = "code"
	params["client_id"] = o.oauth2Config.ClientID
	params["redirect_uri"] = o.oauth2Config.RedirectURL
	params["scope"] = strings.Join(o.oauth2Config.Scopes, " ")
	params["state"] = state

	requestPayload, err := json.Marshal(params)
	if err != nil {
		return "", err
	}

	encryptionKey, err := o.remoteKeySet.ByUse(ctx, "enc")
	if err != nil {
		return "", err
	}

	enc := o.requestObjectEnc
	if enc == "" {
		enc = jose.A256CBC_HS512
	}
	alg := jose.KeyAlgorithm(encryptionKey.Algorithm)
	options := jose.EncrypterOptions{}
	options.WithType("JWE")
	encrypter, err := newEncrypter(ctx, encryptionKey, enc, alg, options)
	if err != nil {
		return "", err
	}

	data, err := encrypter.Encrypt(requestPayload)
	if err != nil {
		return "", err
	}

	serializedRequestObject, err := data.CompactSerialize()
	if err != nil {
		return "", err
	}

	authURL, err := url.Parse(o.oauth2Config.Endpoint.AuthURL)
	if err != nil {
		return "", fmt.Errorf("unable to parse authorization endpoint URL: %w", err)
	}
	q := authURL.Query()
	q.Set("request", serializedRequestObject)
	authURL.RawQuery = q.Encode()
	return authURL.String(), nil
}

// Verify verifies the signature of a token.
func (o *OIDCClientEncrypted) Verify(ctx context.Context, token string) (*oidc.IDToken, error) {
	verifier := o.provider.Verifier(o.oidcConfig)
	return verifier.Verify(ctx, token)
}

// Exchange exchanges the authorization code to a token.
func (o *OIDCClientEncrypted) Exchange(ctx context.Context, code string, options map[string]string) (*Tokens, error) {
	opts := make([]oauth2.AuthCodeOption, 0, len(options))
	for key, value := range options {
		opts = append(opts, oauth2.SetAuthURLParam(key, value))
	}
	oauth2Token, err := o.oauth2Config.Exchange(ctx, code, opts...)
	if err != nil {
		return nil, fmt.Errorf("unable to exchange authorization code to token: %w", err)
	}

	rawIDToken, ok := oauth2Token.Extra("id_token").(string)
	if !ok {
		return nil, errors.New("no id_token field in oauth2 token")
	}

	parsedJWE, err := jose.ParseEncrypted(rawIDToken, allowedKeyAlgorithms, allowedContentEncryptions)
	if err != nil {
		return nil, fmt.Errorf("unable to parse encrypted id_token: %w", err)
	}

	decryptedIdToken, err := parsedJWE.Decrypt(o.decryptionKey)
	if err != nil {
		return nil, fmt.Errorf("unable to decrypt id_token: %w", err)
	}

	idToken, err := o.Verify(ctx, string(decryptedIdToken))
	if err != nil {
		return nil, fmt.Errorf("unable to verify id_token signature: %w", err)
	}

	return &Tokens{
		Oauth2Token: oauth2Token,
		IdToken:     idToken,
	}, nil
}

// ExchangeWithNonce Exchanges the authorization code to a token and verifies nonce
func (o *OIDCClientEncrypted) ExchangeWithNonce(ctx context.Context, code, nonce string, options map[string]string) (*Tokens, error) {
	tokens, err := o.Exchange(ctx, code, options)
	if err != nil {
		return nil, err
	}

	if tokens.IdToken.Nonce != nonce {
		return nil, fmt.Errorf("nonce is not the one specified. expected '%s', got '%s'", nonce, tokens.IdToken.Nonce)
	}
	return tokens, nil
}

// providerEndpoints represents the provider's OIDC endpoints.
type providerEndpoints struct {
	AuthURL                         string   `json:"authorization_endpoint"`
	TokenURL                        string   `json:"token_endpoint"`
	JwksURL                         string   `json:"jwks_uri"`
	UserInfoURL                     string   `json:"userinfo_endpoint"`
	RequestObjectEncValuesSupported []string `json:"request_object_encryption_enc_values_supported"`
}

// UserInfo fetches user information from provider's user info endpoint.
func (o *OIDCClientEncrypted) UserInfo(ctx context.Context, tokenSource oauth2.TokenSource, destination any) error {
	var endpoints providerEndpoints
	err := o.provider.Claims(&endpoints)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoints.UserInfoURL, nil)
	if err != nil {
		return fmt.Errorf("unable to create userinfo request: %w", err)
	}

	token, err := tokenSource.Token()
	if err != nil {
		return fmt.Errorf("unable to get token: %w", err)
	}
	token.SetAuthHeader(req)

	response, err := doRequest(ctx, req)
	if err != nil {
		return fmt.Errorf("unable to execute request: %w", err)
	}
	defer func() { _ = response.Body.Close() }()

	body, err := io.ReadAll(response.Body)
	if err != nil {
		return fmt.Errorf("unable to read response body: %w", err)
	}
	if !statusCodeIs2xx(response.StatusCode) {
		return fmt.Errorf("unable to fetch user info, received status: %s", response.Status)
	}

	encryptedJWE, err := jose.ParseEncryptedCompact(string(body), allowedKeyAlgorithms, allowedContentEncryptions)
	if err != nil {
		return fmt.Errorf("unable to parse encrypted response: %w", err)
	}
	contentType, _ := encryptedJWE.Header.ExtraHeaders[jose.HeaderContentType].(string)
	if strings.ToUpper(contentType) != "JWT" {
		return fmt.Errorf("unable to parse encrypted response: %w", jwt.ErrInvalidContentType)
	}

	decryptedPayload, err := encryptedJWE.Decrypt(o.decryptionKey)
	if err != nil {
		return fmt.Errorf("unable to decrypt payload: %w", err)
	}

	decryptedData, err := jwt.ParseSigned(string(decryptedPayload), allowedSignatureAlgorithms)
	if err != nil {
		return fmt.Errorf("unable to parse signed response: %w", err)
	}

	if len(decryptedData.Headers) == 0 {
		return errors.New("decrypted user info token has no headers")
	}

	verificationKey, err := o.remoteKeySet.ById(ctx, decryptedData.Headers[0].KeyID)
	if err != nil {
		return fmt.Errorf("unable to find key with keyId '%s': %w", decryptedData.Headers[0].KeyID, err)
	}
	err = decryptedData.Claims(verificationKey, destination)
	if err != nil {
		return err
	}
	return nil
}

// HandleCallback is a convenience function which exchanges the authorization
// code to token and then uses the token to request user information from
// user info endpoint. The implementation uses message level encryption.
func (o *OIDCClientEncrypted) HandleCallback(ctx context.Context, state, nonce string, queryParams url.Values, user any) error {
	return handleCallback(ctx, o, o.oauth2Config.ClientID, state, nonce, queryParams, user)
}

func handleCallback(ctx context.Context, client OIDCInterface, clientID, state, nonce string, queryParams url.Values, user any) error {
	if errParam := queryParams.Get("error"); errParam != "" {
		errDescription := queryParams.Get("error_description")
		return fmt.Errorf("authorization failed. error: %s, description: %s", errParam, errDescription)
	}

	if queryParams.Get("state") != state {
		return errors.New("received state does not match the defined state")
	}

	code := queryParams.Get("code")
	if code == "" {
		return errors.New("authorization code missing")
	}
	options := map[string]string{
		"client_id": clientID,
	}

	var (
		tokens *Tokens
		err    error
	)
	if nonce != "" {
		tokens, err = client.ExchangeWithNonce(ctx, code, nonce, options)
	} else {
		tokens, err = client.Exchange(ctx, code, options)
	}
	if err != nil {
		return err
	}

	return client.UserInfo(ctx, oauth2.StaticTokenSource(tokens.Oauth2Token), user)
}
