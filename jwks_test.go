package oidc

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"golang.org/x/oauth2"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// errorReader is a mock io.ReadCloser that returns an error when Read is called.
type errorReader struct {
	err error
}

func (e *errorReader) Read(p []byte) (n int, err error) {
	return 0, e.err
}

func (e *errorReader) Close() error {
	return nil
}

var _ = Describe("Jwks tests", func() {
	const uri = "https://example.com/oidc/jwks.json"

	Describe("RemoteKeyStore", func() {
		var (
			signKeyId        string
			signKeyJwk       *jose.JSONWebKey
			signKeyMarshaled []byte
			encKeyId         string
			encKeyJwk        *jose.JSONWebKey
			encKeyMarshaled  []byte
			err              error
		)

		BeforeEach(func() {
			signKeyId = generateId()
			signKeyJwk = &jose.JSONWebKey{
				Key:          testSignKey.Public(),
				Certificates: []*x509.Certificate{},
				KeyID:        signKeyId,
				Algorithm:    "RS256",
				Use:          "sig",
			}
			signKeyJwk.Certificates = nil
			signKeyMarshaled, err = signKeyJwk.MarshalJSON()
			Expect(err).To(BeNil())

			encKeyId = generateId()
			encKeyJwk = &jose.JSONWebKey{
				Key:          testEncKey.Public(),
				Certificates: []*x509.Certificate{},
				KeyID:        encKeyId,
				Algorithm:    "RSA-OAEP",
				Use:          "enc",
			}
			encKeyMarshaled, err = encKeyJwk.MarshalJSON()
			Expect(err).To(BeNil())
		})

		Describe("ByUse", func() {
			It("successfully returns a key by usage from the key store", func() {
				body := fmt.Sprintf(`{"keys":[%s, %s]}`, signKeyMarshaled, encKeyMarshaled)
				mockClient := newMockClient(func(req *http.Request) (*http.Response, error) {
					headers := http.Header{
						"Content-Type":  {"application/json"},
						"Cache-Control": {"max-age=3600"},
					}
					return newMockResponse(http.StatusOK, headers, body), nil
				})

				var expectedKeySet jose.JSONWebKeySet
				err = json.Unmarshal([]byte(body), &expectedKeySet)
				Expect(err).To(BeNil())

				ctx := context.Background()
				ctxWithClient := context.WithValue(ctx, oauth2.HTTPClient, mockClient)
				remoteKeys, err := NewRemoteKeyStore(ctxWithClient, uri)
				Expect(err).To(BeNil())

				actualEncKey, err := remoteKeys.ByUse(ctxWithClient, "enc")
				Expect(err).To(BeNil())
				actualSignKey, err := remoteKeys.ByUse(ctxWithClient, "sig")

				Expect(err).To(BeNil())
				Expect(*actualEncKey).To(Equal(expectedKeySet.Keys[1]))
				Expect(*actualSignKey).To(Equal(expectedKeySet.Keys[0]))
			})

			It("refreshes the keys if the keys have expired", func() {
				body := fmt.Sprintf(`{"keys":[%s]}`, signKeyMarshaled)
				numberOfCalls := 0
				mockClient := newMockClient(func(req *http.Request) (*http.Response, error) {
					var headers http.Header
					if numberOfCalls == 0 {
						headers = http.Header{
							"Content-Type": {"application/json"},
						}
						numberOfCalls++
					} else {
						headers = http.Header{
							"Content-Type":  {"application/json"},
							"Cache-Control": {"max-age=3600"},
						}
					}
					return newMockResponse(http.StatusOK, headers, body), nil
				})

				var expectedKeySet jose.JSONWebKeySet
				err = json.Unmarshal([]byte(body), &expectedKeySet)
				Expect(err).To(BeNil())

				ctx := context.Background()
				ctxWithClient := context.WithValue(ctx, oauth2.HTTPClient, mockClient)
				remoteKeys, err := NewRemoteKeyStore(ctxWithClient, uri)
				Expect(err).To(BeNil())

				now := time.Now().UTC()
				Expect(remoteKeys.Expiry()).Should(BeTemporally("<=", now))

				actualSignKey, err := remoteKeys.ByUse(ctxWithClient, "sig")
				Expect(err).To(BeNil())
				Expect(*actualSignKey).To(Equal(expectedKeySet.Keys[0]))
				Expect(remoteKeys.Expiry()).Should(BeTemporally(">=", now.Add(1*time.Hour)))
			})

			It("does not refresh the keys if keys are not expired", func() {
				body := fmt.Sprintf(`{"keys":[%s]}`, signKeyMarshaled)
				numberOfCalls := 0
				mockClient := newMockClient(func(req *http.Request) (*http.Response, error) {
					numberOfCalls++
					headers := http.Header{
						"Content-Type":  {"application/json"},
						"Cache-Control": {"max-age=3600"},
					}
					return newMockResponse(http.StatusOK, headers, body), nil
				})

				var expectedKeySet jose.JSONWebKeySet
				err = json.Unmarshal([]byte(body), &expectedKeySet)
				Expect(err).To(BeNil())

				ctx := context.Background()
				ctxWithClient := context.WithValue(ctx, oauth2.HTTPClient, mockClient)
				remoteKeys, err := NewRemoteKeyStore(ctxWithClient, uri)
				Expect(err).To(BeNil())

				now := time.Now().UTC()
				origExpiry := remoteKeys.Expiry()

				// First call
				actualSignKey, err := remoteKeys.ByUse(ctxWithClient, "sig")
				Expect(err).To(BeNil())
				Expect(*actualSignKey).To(Equal(expectedKeySet.Keys[0]))
				Expect(remoteKeys.Expiry()).Should(BeTemporally(">=", now.Add(59*time.Minute+59*time.Second)))

				// Second call
				_, err = remoteKeys.ByUse(ctxWithClient, "sig")
				Expect(err).To(BeNil())
				Expect(remoteKeys.Expiry()).Should(Equal(origExpiry))
				Expect(numberOfCalls).To(Equal(1))
			})

			It("returns an error without refetching if key cannot be found", func() {
				numberOfCalls := 0
				mockClient := newMockClient(func(req *http.Request) (*http.Response, error) {
					numberOfCalls++
					body := fmt.Sprintf(`{"keys":[%s]}`, signKeyMarshaled)
					if numberOfCalls > 1 {
						body = fmt.Sprintf(`{"keys":[%s, %s]}`, signKeyMarshaled, encKeyMarshaled)
					}
					headers := http.Header{
						"Content-Type":  {"application/json"},
						"Cache-Control": {"max-age=3600"},
					}
					return newMockResponse(http.StatusOK, headers, body), nil
				})

				ctx := context.Background()
				ctxWithClient := context.WithValue(ctx, oauth2.HTTPClient, mockClient)
				remoteKeys, err := NewRemoteKeyStore(ctxWithClient, uri)
				Expect(err).To(BeNil())

				actualEncKey, err := remoteKeys.ByUse(ctxWithClient, "enc")
				Expect(err).To(MatchError("key not found"))
				Expect(actualEncKey).To(BeNil())
				Expect(numberOfCalls).To(Equal(1))
			})

			It("returns an error if updateKeys fails during refresh", func() {
				body := fmt.Sprintf(`{"keys":[%s]}`, signKeyMarshaled)
				numberOfCalls := 0
				mockClient := newMockClient(func(req *http.Request) (*http.Response, error) {
					numberOfCalls++
					if numberOfCalls == 1 {
						// First call succeeds but with no cache-control (expires immediately)
						headers := http.Header{
							"Content-Type": {"application/json"},
						}
						return newMockResponse(http.StatusOK, headers, body), nil
					}
					// Second call fails
					return nil, errors.New("network error")
				})

				ctx := context.Background()
				ctxWithClient := context.WithValue(ctx, oauth2.HTTPClient, mockClient)
				remoteKeys, err := NewRemoteKeyStore(ctxWithClient, uri)
				Expect(err).To(BeNil())

				// Keys are expired, so ByUse will try to refresh and fail
				_, err = remoteKeys.ByUse(ctxWithClient, "sig")
				Expect(err).NotTo(BeNil())
				Expect(err.Error()).To(ContainSubstring("unable to fetch keys"))
			})
		})

		Describe("ById", func() {
			It("successfully returns a key by usage from the key store", func() {
				body := fmt.Sprintf(`{"keys":[%s, %s]}`, signKeyMarshaled, encKeyMarshaled)
				mockClient := newMockClient(func(req *http.Request) (*http.Response, error) {
					headers := http.Header{
						"Content-Type":  {"application/json"},
						"Cache-Control": {"max-age=3600"},
					}
					return newMockResponse(http.StatusOK, headers, body), nil
				})

				var expectedKeySet jose.JSONWebKeySet
				err = json.Unmarshal([]byte(body), &expectedKeySet)
				Expect(err).To(BeNil())

				ctx := context.Background()
				ctxWithClient := context.WithValue(ctx, oauth2.HTTPClient, mockClient)
				remoteKeys, err := NewRemoteKeyStore(ctxWithClient, uri)
				Expect(err).To(BeNil())

				actualEncKey, err := remoteKeys.ById(ctxWithClient, encKeyId)
				Expect(err).To(BeNil())
				actualSignKey, err := remoteKeys.ById(ctxWithClient, signKeyId)

				Expect(err).To(BeNil())
				Expect(*actualEncKey).To(Equal(expectedKeySet.Keys[1]))
				Expect(*actualSignKey).To(Equal(expectedKeySet.Keys[0]))
			})

			It("refreshes the keys if the keys have expired", func() {
				body := fmt.Sprintf(`{"keys":[%s]}`, signKeyMarshaled)
				numberOfCalls := 0
				mockClient := newMockClient(func(req *http.Request) (*http.Response, error) {
					var headers http.Header
					if numberOfCalls == 0 {
						headers = http.Header{
							"Content-Type": {"application/json"},
						}
						numberOfCalls++
					} else {
						headers = http.Header{
							"Content-Type":  {"application/json"},
							"Cache-Control": {"max-age=3600"},
						}
					}
					return newMockResponse(http.StatusOK, headers, body), nil
				})

				var expectedKeySet jose.JSONWebKeySet
				err = json.Unmarshal([]byte(body), &expectedKeySet)
				Expect(err).To(BeNil())

				ctx := context.Background()
				ctxWithClient := context.WithValue(ctx, oauth2.HTTPClient, mockClient)
				remoteKeys, err := NewRemoteKeyStore(ctxWithClient, uri)
				Expect(err).To(BeNil())

				now := time.Now().UTC()
				Expect(remoteKeys.Expiry()).Should(BeTemporally("<=", now))

				actualSignKey, err := remoteKeys.ById(ctxWithClient, signKeyId)
				Expect(err).To(BeNil())
				Expect(*actualSignKey).To(Equal(expectedKeySet.Keys[0]))
				Expect(remoteKeys.Expiry()).Should(BeTemporally(">=", now.Add(1*time.Hour)))
			})

			It("returns an error if key cannot be found", func() {
				body := fmt.Sprintf(`{"keys":[%s]}`, signKeyMarshaled)
				mockClient := newMockClient(func(req *http.Request) (*http.Response, error) {
					headers := http.Header{
						"Content-Type":  {"application/json"},
						"Cache-Control": {"max-age=3600"},
					}
					return newMockResponse(http.StatusOK, headers, body), nil
				})

				ctx := context.Background()
				ctxWithClient := context.WithValue(ctx, oauth2.HTTPClient, mockClient)
				remoteKeys, err := NewRemoteKeyStore(ctxWithClient, uri)
				Expect(err).To(BeNil())

				actualSignKey, err := remoteKeys.ById(ctxWithClient, generateId())
				Expect(err).NotTo(BeNil())
				Expect(err.Error()).To(Equal("key not found"))
				Expect(actualSignKey).To(BeNil())
			})

			It("refetches the keys if the key id is not cached", func() {
				rotatedKeyId := generateId()
				rotatedKeyJwk := *signKeyJwk
				rotatedKeyJwk.KeyID = rotatedKeyId
				rotatedKeyMarshaled, err := rotatedKeyJwk.MarshalJSON()
				Expect(err).To(BeNil())

				numberOfCalls := 0
				mockClient := newMockClient(func(req *http.Request) (*http.Response, error) {
					numberOfCalls++
					body := fmt.Sprintf(`{"keys":[%s]}`, signKeyMarshaled)
					if numberOfCalls > 1 {
						body = fmt.Sprintf(`{"keys":[%s]}`, rotatedKeyMarshaled)
					}
					headers := http.Header{
						"Content-Type":  {"application/json"},
						"Cache-Control": {"max-age=3600"},
					}
					return newMockResponse(http.StatusOK, headers, body), nil
				})

				ctx := context.Background()
				ctxWithClient := context.WithValue(ctx, oauth2.HTTPClient, mockClient)
				remoteKeys, err := NewRemoteKeyStore(ctxWithClient, uri)
				Expect(err).To(BeNil())

				actualSignKey, err := remoteKeys.ById(ctxWithClient, rotatedKeyId)
				Expect(err).To(BeNil())
				Expect(actualSignKey.KeyID).To(Equal(rotatedKeyId))
				Expect(numberOfCalls).To(Equal(2))

				_, err = remoteKeys.ById(ctxWithClient, rotatedKeyId)
				Expect(err).To(BeNil())
				Expect(numberOfCalls).To(Equal(2))
			})

			It("refetches the keys only once per lookup if the key id stays unknown", func() {
				body := fmt.Sprintf(`{"keys":[%s]}`, signKeyMarshaled)
				numberOfCalls := 0
				mockClient := newMockClient(func(req *http.Request) (*http.Response, error) {
					numberOfCalls++
					headers := http.Header{
						"Content-Type":  {"application/json"},
						"Cache-Control": {"max-age=3600"},
					}
					return newMockResponse(http.StatusOK, headers, body), nil
				})

				ctx := context.Background()
				ctxWithClient := context.WithValue(ctx, oauth2.HTTPClient, mockClient)
				remoteKeys, err := NewRemoteKeyStore(ctxWithClient, uri)
				Expect(err).To(BeNil())

				_, err = remoteKeys.ById(ctxWithClient, generateId())
				Expect(err).To(MatchError("key not found"))
				Expect(numberOfCalls).To(Equal(2))
			})

			It("does not refetch the keys again if they were just refreshed on expiry", func() {
				body := fmt.Sprintf(`{"keys":[%s]}`, signKeyMarshaled)
				numberOfCalls := 0
				mockClient := newMockClient(func(req *http.Request) (*http.Response, error) {
					numberOfCalls++
					headers := http.Header{
						"Content-Type": {"application/json"},
					}
					return newMockResponse(http.StatusOK, headers, body), nil
				})

				ctx := context.Background()
				ctxWithClient := context.WithValue(ctx, oauth2.HTTPClient, mockClient)
				remoteKeys, err := NewRemoteKeyStore(ctxWithClient, uri)
				Expect(err).To(BeNil())

				_, err = remoteKeys.ById(ctxWithClient, generateId())
				Expect(err).To(MatchError("key not found"))
				Expect(numberOfCalls).To(Equal(2))
			})

			It("returns an error and keeps the cached keys if the refetch fails", func() {
				body := fmt.Sprintf(`{"keys":[%s]}`, signKeyMarshaled)
				numberOfCalls := 0
				mockClient := newMockClient(func(req *http.Request) (*http.Response, error) {
					numberOfCalls++
					if numberOfCalls > 1 {
						return nil, errors.New("network error")
					}
					headers := http.Header{
						"Content-Type":  {"application/json"},
						"Cache-Control": {"max-age=3600"},
					}
					return newMockResponse(http.StatusOK, headers, body), nil
				})

				ctx := context.Background()
				ctxWithClient := context.WithValue(ctx, oauth2.HTTPClient, mockClient)
				remoteKeys, err := NewRemoteKeyStore(ctxWithClient, uri)
				Expect(err).To(BeNil())

				_, err = remoteKeys.ById(ctxWithClient, generateId())
				Expect(err).NotTo(BeNil())
				Expect(err.Error()).To(ContainSubstring("unable to fetch keys"))

				actualSignKey, err := remoteKeys.ById(ctxWithClient, signKeyId)
				Expect(err).To(BeNil())
				Expect(actualSignKey.KeyID).To(Equal(signKeyId))
				Expect(numberOfCalls).To(Equal(2))
			})

			It("returns an error if updateKeys fails during refresh", func() {
				body := fmt.Sprintf(`{"keys":[%s]}`, signKeyMarshaled)
				numberOfCalls := 0
				mockClient := newMockClient(func(req *http.Request) (*http.Response, error) {
					numberOfCalls++
					if numberOfCalls == 1 {
						// First call succeeds but with no cache-control (expires immediately)
						headers := http.Header{
							"Content-Type": {"application/json"},
						}
						return newMockResponse(http.StatusOK, headers, body), nil
					}
					// Second call fails
					return nil, errors.New("network error")
				})

				ctx := context.Background()
				ctxWithClient := context.WithValue(ctx, oauth2.HTTPClient, mockClient)
				remoteKeys, err := NewRemoteKeyStore(ctxWithClient, uri)
				Expect(err).To(BeNil())

				// Keys are expired, so ById will try to refresh and fail
				_, err = remoteKeys.ById(ctxWithClient, signKeyId)
				Expect(err).NotTo(BeNil())
				Expect(err.Error()).To(ContainSubstring("unable to fetch keys"))
			})
		})

		Context("when the provider hangs", func() {
			var (
				remoteKeys    *RemoteKeyStore
				ctxWithClient context.Context
			)

			BeforeEach(func() {
				numberOfCalls := 0
				mockClient := newMockClient(func(req *http.Request) (*http.Response, error) {
					numberOfCalls++
					if numberOfCalls > 1 {
						<-req.Context().Done()
						return nil, req.Context().Err()
					}
					headers := http.Header{
						"Content-Type":  {"application/json"},
						"Cache-Control": {"max-age=3600"},
					}
					return newMockResponse(http.StatusOK, headers, fmt.Sprintf(`{"keys":[%s]}`, signKeyMarshaled)), nil
				})

				lookupCtx, cancel := context.WithCancel(context.Background())
				DeferCleanup(cancel)
				ctxWithClient = context.WithValue(lookupCtx, oauth2.HTTPClient, mockClient)
				var err error
				remoteKeys, err = NewRemoteKeyStore(ctxWithClient, uri)
				Expect(err).To(BeNil())
				remoteKeys.fetchTimeout = 10 * time.Millisecond
			})

			lookupErr := func(lookup func() error) <-chan error {
				errs := make(chan error, 1)
				go func() {
					defer GinkgoRecover()
					errs <- lookup()
				}()
				return errs
			}

			It("times out the refetch of an uncached key id", func() {
				errs := lookupErr(func() error {
					_, err := remoteKeys.ById(ctxWithClient, generateId())
					return err
				})
				Eventually(errs).Should(Receive(MatchError(context.DeadlineExceeded)))
			})

			It("times out the refresh of expiring keys", func() {
				remoteKeys.mutex.Lock()
				remoteKeys.expiry = time.Now()
				remoteKeys.mutex.Unlock()

				errs := lookupErr(func() error {
					_, err := remoteKeys.ByUse(ctxWithClient, "sig")
					return err
				})
				Eventually(errs).Should(Receive(MatchError(context.DeadlineExceeded)))
			})
		})

		Describe("concurrent access", func() {
			It("is safe to read and refresh keys from multiple goroutines", func() {
				body := fmt.Sprintf(`{"keys":[%s, %s]}`, signKeyMarshaled, encKeyMarshaled)
				// No Cache-Control header means the keys expire immediately, so
				// every lookup triggers a refresh (a write to the key store).
				// Combined with concurrent readers this exercises the read/write
				// path that must be serialised by the mutex. The round trip uses
				// no shared mutable state, so it is itself safe to call
				// concurrently.
				mockClient := newMockClient(func(req *http.Request) (*http.Response, error) {
					headers := http.Header{
						"Content-Type": {"application/json"},
					}
					return newMockResponse(http.StatusOK, headers, body), nil
				})

				ctx := context.Background()
				ctxWithClient := context.WithValue(ctx, oauth2.HTTPClient, mockClient)
				remoteKeys, err := NewRemoteKeyStore(ctxWithClient, uri)
				Expect(err).To(BeNil())

				const goroutines = 16
				const iterations = 50
				var wg sync.WaitGroup
				for g := range goroutines {
					wg.Go(func() {
						defer GinkgoRecover()
						for i := range iterations {
							if (g+i)%2 == 0 {
								key, err := remoteKeys.ByUse(ctxWithClient, "enc")
								Expect(err).To(BeNil())
								Expect(key.KeyID).To(Equal(encKeyId))
							} else {
								key, err := remoteKeys.ById(ctxWithClient, signKeyId)
								Expect(err).To(BeNil())
								Expect(key.KeyID).To(Equal(signKeyId))
							}
						}
					})
				}
				wg.Wait()
			})
		})
	})

	Describe("fetchKeys", func() {
		It("updates the keys successfully", func() {
			signKeyId := generateId()
			signKeyJwk := &jose.JSONWebKey{
				Key:          testSignKey.Public(),
				Certificates: []*x509.Certificate{},
				KeyID:        signKeyId,
				Algorithm:    "RS256",
				Use:          "sig",
			}
			signKeyJwk.Certificates = nil
			signKeyMarshaled, err := signKeyJwk.MarshalJSON()
			Expect(err).To(BeNil())

			encKeyId := generateId()
			encKeyJwk := &jose.JSONWebKey{
				Key:          testEncKey.Public(),
				Certificates: []*x509.Certificate{},
				KeyID:        encKeyId,
				Algorithm:    "RSA-OAEP",
				Use:          "enc",
			}
			encKeyMarshaled, err := encKeyJwk.MarshalJSON()
			Expect(err).To(BeNil())

			body := fmt.Sprintf(`{"keys":[%s, %s]}`, signKeyMarshaled, encKeyMarshaled)
			mockClient := newMockClient(func(req *http.Request) (*http.Response, error) {
				headers := http.Header{
					"Content-Type": {"application/json"},
				}
				return newMockResponse(http.StatusOK, headers, body), nil
			})

			var expectedKeySet jose.JSONWebKeySet
			err = json.Unmarshal([]byte(body), &expectedKeySet)
			Expect(err).To(BeNil())

			ctx := context.Background()
			ctxWithClient := context.WithValue(ctx, oauth2.HTTPClient, mockClient)
			jwks, expiry, err := fetchKeys(ctxWithClient, uri)

			now := time.Now().UTC()
			Expect(jwks).To(Equal(expectedKeySet.Keys))
			Expect(expiry).Should(BeTemporally("<=", now))
			Expect(err).To(BeNil())
		})

		It("fails when request cannot be created", func() {
			invalidUri := string([]byte{0x7f})
			jwks, expiry, err := fetchKeys(context.Background(), invalidUri)
			invalidCharacter := "\u007f"
			expectedError := fmt.Sprintf("unable to create request: parse %q: net/url: invalid control character in URL", invalidCharacter)
			Expect(jwks).To(BeNil())
			Expect(err).NotTo(BeNil())
			Expect(expiry).To(Equal(time.Time{}))
			Expect(err.Error()).To(Equal(expectedError))
		})

		It("fails when request to uri fails", func() {
			mockClient := newMockClient(func(req *http.Request) (*http.Response, error) {
				return &http.Response{}, errors.New("request failed")
			})

			ctx := context.Background()
			ctxWithClient := context.WithValue(ctx, oauth2.HTTPClient, mockClient)
			jwks, expiry, err := fetchKeys(ctxWithClient, uri)

			expectedError := "unable to fetch keys: Get \"https://example.com/oidc/jwks.json\": request failed"
			Expect(jwks).To(BeNil())
			Expect(err).NotTo(BeNil())
			Expect(expiry).To(Equal(time.Time{}))
			Expect(err.Error()).To(Equal(expectedError))
		})

		It("fails when response is not HTTP 200", func() {
			body := `{"error": "internal server error"}`
			mockClient := newMockClient(func(req *http.Request) (*http.Response, error) {
				headers := http.Header{
					"Content-Type": {"application/json"},
				}
				return newMockResponse(http.StatusInternalServerError, headers, body), nil
			})

			ctx := context.Background()
			ctxWithClient := context.WithValue(ctx, oauth2.HTTPClient, mockClient)
			jwks, expiry, err := fetchKeys(ctxWithClient, uri)

			expectedError := fmt.Sprintf("unable to get keys: %s %s", http.StatusText(http.StatusInternalServerError), body)
			Expect(jwks).To(BeNil())
			Expect(err).NotTo(BeNil())
			Expect(expiry).To(Equal(time.Time{}))
			Expect(err.Error()).To(Equal(expectedError))
		})

		It("fails when response body cannot be read", func() {
			mockClient := newMockClient(func(req *http.Request) (*http.Response, error) {
				headers := http.Header{
					"Content-Type": {"application/json"},
				}
				return &http.Response{
					Status:     http.StatusText(http.StatusOK),
					StatusCode: http.StatusOK,
					Header:     headers,
					Body:       &errorReader{err: errors.New("read error")},
				}, nil
			})

			ctx := context.Background()
			ctxWithClient := context.WithValue(ctx, oauth2.HTTPClient, mockClient)
			jwks, expiry, err := fetchKeys(ctxWithClient, uri)

			Expect(jwks).To(BeNil())
			Expect(err).NotTo(BeNil())
			Expect(expiry).To(Equal(time.Time{}))
			Expect(err.Error()).To(ContainSubstring("unable to read response body"))
		})

		It("fails when response cache headers cannot be parsed", func() {
			signKeyId := generateId()
			signKeyJwk := &jose.JSONWebKey{
				Key:          testSignKey.Public(),
				Certificates: []*x509.Certificate{},
				KeyID:        signKeyId,
				Algorithm:    "RS256",
				Use:          "sig",
			}
			signKeyJwk.Certificates = nil
			signKeyMarshaled, err := signKeyJwk.MarshalJSON()
			Expect(err).To(BeNil())

			encKeyId := generateId()
			encKeyJwk := &jose.JSONWebKey{
				Key:          testEncKey.Public(),
				Certificates: []*x509.Certificate{},
				KeyID:        encKeyId,
				Algorithm:    "RSA-OAEP",
				Use:          "enc",
			}
			encKeyMarshaled, err := encKeyJwk.MarshalJSON()
			Expect(err).To(BeNil())

			body := fmt.Sprintf(`{"keys":[%s, %s]}`, signKeyMarshaled, encKeyMarshaled)
			mockClient := newMockClient(func(req *http.Request) (*http.Response, error) {
				headers := http.Header{
					"Content-Type":  {"application/json"},
					"Cache-Control": {"max-age=INVALID"},
				}
				return newMockResponse(http.StatusOK, headers, body), nil
			})

			ctx := context.Background()
			ctxWithClient := context.WithValue(ctx, oauth2.HTTPClient, mockClient)
			jwks, expiry, err := fetchKeys(ctxWithClient, uri)

			expectedError := `unable to parse response cache headers: strconv.ParseUint: parsing "INVALID": invalid syntax`
			Expect(jwks).To(BeNil())
			Expect(err).NotTo(BeNil())
			Expect(expiry).To(Equal(time.Time{}))
			Expect(err.Error()).To(Equal(expectedError))
		})

		It("sets the expiration correctly from response cache control headers", func() {
			signKeyId := generateId()
			signKeyJwk := &jose.JSONWebKey{
				Key:          testSignKey.Public(),
				Certificates: []*x509.Certificate{},
				KeyID:        signKeyId,
				Algorithm:    "RS256",
				Use:          "sig",
			}
			signKeyJwk.Certificates = nil
			signKeyMarshaled, err := signKeyJwk.MarshalJSON()
			Expect(err).To(BeNil())

			encKeyId := generateId()
			encKeyJwk := &jose.JSONWebKey{
				Key:          testEncKey.Public(),
				Certificates: []*x509.Certificate{},
				KeyID:        encKeyId,
				Algorithm:    "RSA-OAEP",
				Use:          "enc",
			}
			encKeyMarshaled, err := encKeyJwk.MarshalJSON()
			Expect(err).To(BeNil())

			body := fmt.Sprintf(`{"keys":[%s, %s]}`, signKeyMarshaled, encKeyMarshaled)
			mockClient := newMockClient(func(req *http.Request) (*http.Response, error) {
				headers := http.Header{
					"Content-Type":  {"application/json"},
					"Cache-Control": {"max-age=3600"},
				}
				return newMockResponse(http.StatusOK, headers, body), nil
			})

			var expectedKeySet jose.JSONWebKeySet
			err = json.Unmarshal([]byte(body), &expectedKeySet)
			Expect(err).To(BeNil())

			now := time.Now().UTC()
			ctx := context.Background()
			ctxWithClient := context.WithValue(ctx, oauth2.HTTPClient, mockClient)
			jwks, expiry, err := fetchKeys(ctxWithClient, uri)

			Expect(jwks).To(Equal(expectedKeySet.Keys))
			Expect(expiry).Should(BeTemporally(">", now))
			Expect(expiry).Should(BeTemporally("<=", now.Add(1*time.Hour+1*time.Second)))
			Expect(err).To(BeNil())
		})
	})

	Describe("cacheExpiry", func() {
		now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

		It("returns now when no cache headers are present", func() {
			resp := &http.Response{Header: http.Header{}}
			exp, err := cacheExpiry(resp, now)
			Expect(err).To(BeNil())
			Expect(exp).To(Equal(now))
		})

		It("parses max-age with surrounding directives, quotes, and case insensitivity", func() {
			resp := &http.Response{
				Header: http.Header{
					"Cache-Control": {`public, private="a,b", MAX-AGE="1800", `},
				},
			}
			exp, err := cacheExpiry(resp, now)
			Expect(err).To(BeNil())
			Expect(exp).To(Equal(now.Add(30 * time.Minute)))
		})

		It("subtracts Age from max-age and clamps expired results to now", func() {
			resp := &http.Response{
				Header: http.Header{
					"Cache-Control": {"max-age=3600"},
					"Age":           {"600"},
				},
			}
			exp, err := cacheExpiry(resp, now)
			Expect(err).To(BeNil())
			Expect(exp).To(Equal(now.Add(50 * time.Minute)))

			resp.Header.Set("Age", "4000")
			exp, err = cacheExpiry(resp, now)
			Expect(err).To(BeNil())
			Expect(exp).To(Equal(now))
		})

		It("ignores invalid Age headers", func() {
			resp := &http.Response{
				Header: http.Header{
					"Cache-Control": {"max-age=600"},
					"Age":           {"not-a-number"},
				},
			}
			exp, err := cacheExpiry(resp, now)
			Expect(err).To(BeNil())
			Expect(exp).To(Equal(now.Add(10 * time.Minute)))
		})

		It("treats no-store and no-cache as immediately expired even with max-age", func() {
			for _, directive := range []string{"no-store", "no-cache"} {
				resp := &http.Response{
					Header: http.Header{
						"Cache-Control": {"max-age=3600", directive},
					},
				}
				exp, err := cacheExpiry(resp, now)
				Expect(err).To(BeNil())
				Expect(exp).To(Equal(now))
			}
		})

		It("clamps overflowing max-age values instead of wrapping negative", func() {
			resp := &http.Response{
				Header: http.Header{
					"Cache-Control": {"max-age=18446744073709551615"},
				},
			}
			exp, err := cacheExpiry(resp, now)
			Expect(err).To(BeNil())
			Expect(exp.After(now)).To(BeTrue())
		})

		It("returns an error for invalid max-age values", func() {
			resp := &http.Response{
				Header: http.Header{
					"Cache-Control": {"max-age=INVALID"},
				},
			}
			_, err := cacheExpiry(resp, now)
			Expect(err).NotTo(BeNil())
		})

		It("falls back to Expires and adjusts for Date and Age", func() {
			serverDate := now.Add(-5 * time.Minute)
			serverExpires := serverDate.Add(1 * time.Hour)
			resp := &http.Response{
				Header: http.Header{
					"Date":    {serverDate.Format(http.TimeFormat)},
					"Expires": {serverExpires.Format(http.TimeFormat)},
					"Age":     {"300"},
				},
			}
			exp, err := cacheExpiry(resp, now)
			Expect(err).To(BeNil())
			Expect(exp).To(Equal(now.Add(55 * time.Minute)))
		})

		It("uses Expires directly when Date header is absent", func() {
			future := now.Add(20 * time.Minute)
			resp := &http.Response{
				Header: http.Header{
					"Expires": {future.Format(http.TimeFormat)},
				},
			}
			exp, err := cacheExpiry(resp, now)
			Expect(err).To(BeNil())
			Expect(exp).To(Equal(future))
		})

		It("treats invalid or past Expires headers as immediately expired", func() {
			for _, val := range []string{"0", "-1", now.Add(-time.Minute).Format(http.TimeFormat)} {
				resp := &http.Response{
					Header: http.Header{
						"Expires": {val},
					},
				}
				exp, err := cacheExpiry(resp, now)
				Expect(err).To(BeNil())
				Expect(exp).To(Equal(now))
			}

			resp := &http.Response{
				Header: http.Header{
					"Date":    {now.Format(http.TimeFormat)},
					"Expires": {now.Add(-time.Minute).Format(http.TimeFormat)},
				},
			}
			exp, err := cacheExpiry(resp, now)
			Expect(err).To(BeNil())
			Expect(exp).To(Equal(now))
		})
	})
})
