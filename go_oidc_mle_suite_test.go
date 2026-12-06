package oidc

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var (
	testSignKey     *rsa.PrivateKey
	testEncKey      *rsa.PrivateKey
	testLocalEncKey *rsa.PrivateKey
	testWrongKey    *rsa.PrivateKey
)

var _ = BeforeSuite(func() {
	var err error
	testSignKey, err = rsa.GenerateKey(rand.Reader, 2048)
	Expect(err).To(BeNil())
	testEncKey, err = rsa.GenerateKey(rand.Reader, 2048)
	Expect(err).To(BeNil())
	testLocalEncKey, err = rsa.GenerateKey(rand.Reader, 2048)
	Expect(err).To(BeNil())
	testWrongKey, err = rsa.GenerateKey(rand.Reader, 2048)
	Expect(err).To(BeNil())
})

func TestGoOidcMle(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "go-oidc-mle suite")
}
