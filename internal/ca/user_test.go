package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/userrequest"
	"github.com/ddz/cayk/internal/userrequest/userrequesttest"
)

// The arguments that sign a request from cayk user in folder for
// alice, trusting its made-up Yubico. It has nothing of Apple's.
func userSignArguments(folder, archive string, more ...string) []string {
	arguments := []string{
		"sign", "--yubico-ca", filepath.Join(folder, "yubico-ca.pem"), "--store", folder,
		"-I", "alice@example.com", "-n", "alice",
	}
	return append(append(arguments, more...), archive)
}

func TestSignWrapsACertificateForARequestFromCaykUser(t *testing.T) {
	folder := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	made := userrequesttest.Make(t, userrequesttest.Spec{Key: key, NoAppAttest: true})
	archive := made.Write(t, folder)
	authority := authorityKey(t)

	run := command(t, authority, userSignArguments(folder, archive, "-V", "+1d")...)

	if run.status != 0 {
		t.Fatalf("status %d: %s", run.status, run.err.String())
	}
	for _, want := range []string{"None: the request is cayk user's", "only the request's YubiKey opens"} {
		if !strings.Contains(run.out.String(), want) {
			t.Errorf("the output lacks %q: %s", want, run.out.String())
		}
	}
	// The certificate is given out wrapped and no other way.
	if _, err := os.Stat(filepath.Join(folder, made.Name+"-cert.pub")); !errors.Is(err, os.ErrNotExist) {
		t.Error("the certificate was saved unwrapped")
	}
	wrapped, err := userrequest.ReadWrappedCertificate(filepath.Join(folder, made.Name+"-cert.zip"))
	if err != nil {
		t.Fatal(err)
	}
	private, err := key.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	contents, err := userrequest.Open(wrapped, key.Public(), private.ECDH)
	if err != nil {
		t.Fatal(err)
	}
	parsed, comment, _, _, err := ssh.ParseAuthorizedKey(contents)
	if err != nil {
		t.Fatal(err)
	}
	certificate := parsed.(*ssh.Certificate)
	signer, _ := ssh.NewPublicKey(authority.Public())
	checker := ssh.CertChecker{IsUserAuthority: func(candidate ssh.PublicKey) bool {
		return string(candidate.Marshal()) == string(signer.Marshal())
	}}
	if err := checker.CheckCert("alice", certificate); err != nil {
		t.Errorf("alice's certificate is not valid: %v", err)
	}
	if certificate.CertType != ssh.UserCert || comment != "Authentication 9A (YubiKey 12345678)" {
		t.Errorf("the certificate is of type %d, with the comment %q", certificate.CertType, comment)
	}

	// The ledger records it as a YubiKey's request with no App
	// Attest key, and so signs it once.
	ledger, err := os.ReadFile(ledgerIn(folder))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ledger), `"yubiKeySerial":12345678`) || strings.Contains(string(ledger), "appAttest") {
		t.Errorf("the ledger records %s", ledger)
	}
	again := command(t, authority, userSignArguments(folder, archive)...)
	if again.status != 1 || !strings.Contains(again.err.String(), "this request was signed on") {
		t.Errorf("signing it again: status %d: %s", again.status, again.err.String())
	}
}

func TestARequestFromCaykUserIsRefusedWhenAppAttestIsRequired(t *testing.T) {
	folder := t.TempDir()
	made := userrequesttest.Make(t, userrequesttest.Spec{NoAppAttest: true})
	archive := made.Write(t, folder)

	run := &run{}
	program := run.program(t, authorityKey(t))
	run.status = program.run(userSignArguments(folder, archive, "--require-app-attest"))

	if run.status != 1 || !strings.Contains(run.err.String(), "no App Attest file, which is required") {
		t.Errorf("status %d: %s", run.status, run.err.String())
	}
	if run.opened != 0 {
		t.Error("the authority's key was asked for")
	}
	if _, err := os.Stat(filepath.Join(folder, made.Name+"-cert.zip")); !errors.Is(err, os.ErrNotExist) {
		t.Error("a certificate was written")
	}
}

func TestTheCaykAppsRequestIsSignedWhenAppAttestIsRequired(t *testing.T) {
	folder := t.TempDir()
	archive := userrequesttest.Make(t, userrequesttest.Spec{}).Write(t, folder)

	run := command(t, authorityKey(t), signArguments(folder, archive, "--require-app-attest")...)

	if run.status != 0 {
		t.Fatalf("status %d: %s", run.status, run.err.String())
	}
	if _, err := os.Stat(filepath.Join(folder, "yubikey-12345678-9A-cert.pub")); err != nil {
		t.Errorf("its certificate was not saved as before: %v", err)
	}
}
