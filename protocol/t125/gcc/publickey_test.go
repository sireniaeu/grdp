package gcc

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/tomatome/grdp/glog"
)

func TestMain(m *testing.M) {
	// GetPublicKey logs via glog on a failed parse; NONE avoids the
	// "logger not inited" panic without needing a logger.
	glog.SetLevel(glog.NONE)
	os.Exit(m.Run())
}

// selfSignedCert builds a self-signed RSA certificate and returns its DER
// encoding together with the public key it carries.
func selfSignedCert(t *testing.T, extra []pkix.Extension) ([]byte, *rsa.PublicKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:    big.NewInt(1),
		Subject:         pkix.Name{CommonName: "grdp-test"},
		NotBefore:       time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:        time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
		ExtraExtensions: extra,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return der, &key.PublicKey
}

// criticalAKI returns an authority key identifier extension marked critical,
// which RFC 5280 forbids and Go's x509 parser therefore rejects.
func criticalAKI(t *testing.T) pkix.Extension {
	t.Helper()
	value, err := asn1.Marshal(struct {
		KeyID []byte `asn1:"tag:0"`
	}{KeyID: []byte{1, 2, 3, 4}})
	if err != nil {
		t.Fatalf("marshal AKI: %v", err)
	}
	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 35}, Critical: true, Value: value}
}

func chainFor(der []byte) *X509CertificateChain {
	return &X509CertificateChain{CertBlobArray: []CertBlob{{AbCert: der}}}
}

func assertSameKey(t *testing.T, got, want *rsa.PublicKey) {
	t.Helper()
	if got == nil {
		t.Fatal("got nil public key")
	}
	if got.N.Cmp(want.N) != 0 || got.E != want.E {
		t.Fatalf("recovered key does not match the certificate key")
	}
}

// A conforming certificate parses fully.
func TestGetPublicKeyStandardCert(t *testing.T) {
	der, want := selfSignedCert(t, nil)
	if _, err := x509.ParseCertificate(der); err != nil {
		t.Fatalf("precondition: standard cert should parse, got %v", err)
	}
	got, err := chainFor(der).GetPublicKey()
	if err != nil {
		t.Fatalf("GetPublicKey: %v", err)
	}
	assertSameKey(t, got, want)
}

// A certificate that marks the authority key identifier critical is rejected by
// x509.ParseCertificate, but GetPublicKey still recovers the key.
func TestGetPublicKeyCriticalAKIFallback(t *testing.T) {
	der, want := selfSignedCert(t, []pkix.Extension{criticalAKI(t)})
	if _, err := x509.ParseCertificate(der); err == nil {
		t.Fatal("precondition: strict parser should reject a critical AKI")
	}
	got, err := chainFor(der).GetPublicKey()
	if err != nil {
		t.Fatalf("GetPublicKey fallback: %v", err)
	}
	assertSameKey(t, got, want)
}

// subjectPublicKeyInfo reproduces exactly what x509 records as cert.RawSubjectPublicKeyInfo.
func TestSubjectPublicKeyInfoMatchesParsed(t *testing.T) {
	der, _ := selfSignedCert(t, nil)
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	spki, err := subjectPublicKeyInfo(der)
	if err != nil {
		t.Fatalf("subjectPublicKeyInfo: %v", err)
	}
	if !bytes.Equal(spki, cert.RawSubjectPublicKeyInfo) {
		t.Fatalf("subjectPublicKeyInfo mismatch:\n got  = %x\n want = %x", spki, cert.RawSubjectPublicKeyInfo)
	}
}

// Invalid input returns an error rather than panic or a nil key.
func TestGetPublicKeyInvalidDER(t *testing.T) {
	if _, err := chainFor([]byte("not a certificate")).GetPublicKey(); err == nil {
		t.Fatal("expected an error for invalid DER, got nil")
	}
}
