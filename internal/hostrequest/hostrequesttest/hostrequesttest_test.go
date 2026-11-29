package hostrequesttest

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ddz/cayk/internal/hostrequest"
)

// A made-up request verifies, and its wrapped certificate opens for the
// host it was
// made for and no other.
func TestAWrappedCertificateOpensForItsHost(t *testing.T) {
	folder := t.TempDir()
	host := Make(t, "web1.example.com")
	request, err := hostrequest.Read(host.Write(t, folder))
	if err != nil {
		t.Fatal(err)
	}
	facts, err := hostrequest.Verify(request, hostrequest.Options{Roots: []*x509.Certificate{host.Maker}, Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if facts.Comment != "web1.example.com" || facts.Clock != 123456 || facts.ResetCount != 3 {
		t.Errorf("the facts are %+v", facts)
	}
	wrapped, err := hostrequest.Wrap(request, facts, []byte("a certificate"), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	location := filepath.Join(folder, request.Name+hostrequest.WrappedCertificateSuffix)
	if err := wrapped.Write(location); err != nil {
		t.Fatal(err)
	}

	opened, err := host.Open(location)
	if err != nil || !bytes.Equal(opened, []byte("a certificate")) {
		t.Errorf("the host opened %q, %v", opened, err)
	}
	if _, err := Make(t, "web2.example.com").Open(location); err == nil || !strings.Contains(err.Error(), "another endorsement key") {
		t.Errorf("another host opening it said %v", err)
	}
	sibling := *host
	sibling.attestationName = append([]byte{}, host.attestationName...)
	sibling.attestationName[5] ^= 1
	if _, err := sibling.Open(location); err == nil || !strings.Contains(err.Error(), "another attestation key") {
		t.Errorf("the host opening it with another attestation key said %v", err)
	}
}
