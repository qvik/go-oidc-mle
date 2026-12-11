package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"
)

// RemoteKeyStore stores an OIDC provider's JWKs and caches them for the duration
// specified in the cache-control header. Keys are refreshed upon expiry, and
// when a requested key id is not in the cache (e.g. after the provider rotates
// its keys).
type RemoteKeyStore struct {
	keys         []jose.JSONWebKey
	jwksURI      string
	expiry       time.Time
	fetchTimeout time.Duration
	mutex        sync.Mutex
}

// defaultFetchTimeout bounds a key refresh, so a slow provider cannot stall
// lookups waiting on r.mutex when the HTTP client has no timeout.
const defaultFetchTimeout = 10 * time.Second

// NewRemoteKeyStore fetches and caches the provider's JWKS from jwksURI.
func NewRemoteKeyStore(ctx context.Context, jwksURI string) (*RemoteKeyStore, error) {
	keys, expiry, err := fetchKeys(ctx, jwksURI)
	if err != nil {
		return nil, err
	}
	return &RemoteKeyStore{
		keys:    keys,
		jwksURI: jwksURI,
		expiry:  expiry,
	}, nil
}

// Expiry returns the current cache expiration timestamp of the stored keys.
func (r *RemoteKeyStore) Expiry() time.Time {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	return r.expiry
}

// ByUse returns a key from RemoteKeyStore by use. If the keystore contains
// multiple keys with same use then first key will be returned.
func (r *RemoteKeyStore) ByUse(ctx context.Context, use string) (*jose.JSONWebKey, error) {
	return r.find(ctx, false, func(key jose.JSONWebKey) bool { return key.Use == use })
}

// ById returns a key from RemoteKeyStore by key id. If the RemoteKeyStore
// contains multiple keys with same id then first matching key is returned.
// If the key id is not cached, the keys are fetched again once.
func (r *RemoteKeyStore) ById(ctx context.Context, kid string) (*jose.JSONWebKey, error) {
	return r.find(ctx, true, func(key jose.JSONWebKey) bool { return key.KeyID == kid })
}

// find refreshes the keys if needed and returns the first key matching match.
// If refetchOnMiss is set and no cached key matches, the keys are fetched
// again once before giving up, so keys the provider has rotated in before the
// cache expires are found.
// The returned key is a copy, so it stays valid after the next refresh.
func (r *RemoteKeyStore) find(ctx context.Context, refetchOnMiss bool, match func(jose.JSONWebKey) bool) (*jose.JSONWebKey, error) {
	r.mutex.Lock()
	defer r.mutex.Unlock()

	refreshed, err := r.refreshIfExpiring(ctx)
	if err != nil {
		return nil, err
	}

	if key, ok := r.lookup(match); ok {
		return key, nil
	}

	if refetchOnMiss && !refreshed {
		if err := r.updateKeys(ctx); err != nil {
			return nil, err
		}
		if key, ok := r.lookup(match); ok {
			return key, nil
		}
	}

	return nil, errors.New("key not found")
}

// lookup returns a copy of the first cached key matching match. The caller
// must hold r.mutex.
func (r *RemoteKeyStore) lookup(match func(jose.JSONWebKey) bool) (*jose.JSONWebKey, bool) {
	for i := range r.keys {
		if match(r.keys[i]) {
			key := r.keys[i]
			return &key, true
		}
	}
	return nil, false
}

// refreshIfExpiring refreshes the cached keys if they expire within the next
// 10 minutes and reports whether a refresh happened. The caller must hold
// r.mutex.
func (r *RemoteKeyStore) refreshIfExpiring(ctx context.Context) (bool, error) {
	tenMinutesFromNow := time.Now().UTC().Add(10 * time.Minute)
	if tenMinutesFromNow.After(r.expiry) {
		return true, r.updateKeys(ctx)
	}
	return false, nil
}

// updateKeys updates the keys and expiration in RemoteKeyStore. The caller
// must hold r.mutex.
func (r *RemoteKeyStore) updateKeys(ctx context.Context) error {
	timeout := r.fetchTimeout
	if timeout <= 0 {
		timeout = defaultFetchTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	keys, expiry, err := fetchKeys(ctx, r.jwksURI)
	if err != nil {
		return err
	}
	r.keys = keys
	r.expiry = expiry
	return nil
}

// fetchKeys fetches the provider's JWKS from jwks_uri. The function respects
// cache headers and returns the expiry for the specified time period.
func fetchKeys(ctx context.Context, jwksUri string) ([]jose.JSONWebKey, time.Time, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksUri, nil)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("unable to create request: %w", err)
	}

	resp, err := doRequest(ctx, req)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("unable to fetch keys: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("unable to read response body: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, time.Time{}, fmt.Errorf("unable to get keys: %s %s", resp.Status, body)
	}

	var keySet jose.JSONWebKeySet
	err = json.Unmarshal(body, &keySet)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("unable to unmarshal keys: %w", err)
	}

	expiry, err := cacheExpiry(resp, time.Now().UTC())
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("unable to parse response cache headers: %w", err)
	}
	return keySet.Keys, expiry, nil
}

// cacheExpiry computes the response cache expiration per RFC 9111 freshness rules
// (Cache-Control max-age/no-cache/no-store, Age, and Expires/Date fallback).
func cacheExpiry(resp *http.Response, now time.Time) (time.Time, error) {
	var (
		hasMaxAge bool
		maxAge    time.Duration
		noCache   bool
		noStore   bool
	)

	for _, header := range resp.Header.Values("Cache-Control") {
		for _, part := range splitCacheControlDirectives(header) {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			name, value, hasValue := strings.Cut(part, "=")
			name = strings.ToLower(strings.TrimSpace(name))
			if hasValue {
				value = strings.Trim(strings.TrimSpace(value), `"`)
			}

			switch name {
			case "no-store":
				noStore = true
			case "no-cache":
				noCache = true
			case "max-age":
				seconds, err := strconv.ParseUint(value, 10, 64)
				if err != nil {
					return time.Time{}, err
				}
				hasMaxAge = true
				maxAge = secondsToDuration(seconds)
			}
		}
	}

	if noStore || noCache {
		return now, nil
	}

	age := parseAge(resp.Header.Get("Age"))

	if hasMaxAge {
		if remaining := maxAge - age; remaining > 0 {
			return now.Add(remaining), nil
		}
		return now, nil
	}

	if expiresHeader := strings.TrimSpace(resp.Header.Get("Expires")); expiresHeader != "" {
		expiresAt, err := http.ParseTime(expiresHeader)
		if err != nil {
			return now, nil
		}
		if dateHeader := strings.TrimSpace(resp.Header.Get("Date")); dateHeader != "" {
			if date, err := http.ParseTime(dateHeader); err == nil {
				if lifetime := expiresAt.Sub(date) - age; lifetime > 0 {
					return now.Add(lifetime), nil
				}
				return now, nil
			}
		}
		if expiresAt.After(now) {
			return expiresAt, nil
		}
	}

	return now, nil
}

func splitCacheControlDirectives(header string) []string {
	var parts []string
	start := 0
	inQuotes := false
	for i := range len(header) {
		switch header[i] {
		case '"':
			inQuotes = !inQuotes
		case ',':
			if !inQuotes {
				parts = append(parts, header[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, header[start:])
	return parts
}

func parseAge(header string) time.Duration {
	v := strings.TrimSpace(header)
	if v == "" {
		return 0
	}
	seconds, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		return 0
	}
	return secondsToDuration(seconds)
}

func secondsToDuration(seconds uint64) time.Duration {
	const maxSeconds = uint64(math.MaxInt64 / time.Second)
	if seconds > maxSeconds {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(seconds) * time.Second
}

// doRequest executes http request using either http.DefaultClient or the
// client specified in context if it's available.
func doRequest(ctx context.Context, request *http.Request) (*http.Response, error) {
	client := http.DefaultClient
	if c, ok := ctx.Value(oauth2.HTTPClient).(*http.Client); ok {
		client = c
	}
	return client.Do(request.WithContext(ctx))
}
