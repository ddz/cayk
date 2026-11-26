package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/ca/internal/requesttest"
)

// A run of the command with a key in memory standing in for the YubiKey's.
type run struct {
	out, err bytes.Buffer
	// opened counts how often the authority's key was asked for.
	opened int
	status int
}

func (run *run) program(t *testing.T, key crypto.Signer) program {
	t.Helper()
	signer, err := ssh.NewSignerFromSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	return program{
		out: &run.out,
		err: &run.err,
		now: time.Now,
		openAuthority: func(uint32) (*authority, error) {
			run.opened++
			return &authority{signer: signer, name: "a key in memory", close: func() {}}, nil
		},
	}
}

func command(t *testing.T, key crypto.Signer, arguments ...string) *run {
	t.Helper()
	run := &run{}
	run.status = run.program(t, key).run(arguments)
	return run
}

func authorityKey(t *testing.T) crypto.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// The arguments that sign the request in folder for alice, trusting its made-up authorities.
func signArguments(folder, archive string, more ...string) []string {
	arguments := []string{
		"sign", "-I", "alice@example.com", "-n", "alice,admin",
		"-yubico-ca", filepath.Join(folder, "yubico-ca.pem"), "-apple-root", filepath.Join(folder, "apple-root.pem"),
		"-ledger", filepath.Join(folder, "signed.jsonl"),
	}
	return append(append(arguments, more...), archive)
}

func readCertificate(t *testing.T, path string) (*ssh.Certificate, string) {
	t.Helper()
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	key, comment, _, rest, err := ssh.ParseAuthorizedKey(contents)
	if err != nil || len(rest) != 0 {
		t.Fatalf("%s is not one key: %v", path, err)
	}
	certificate, isCertificate := key.(*ssh.Certificate)
	if !isCertificate {
		t.Fatalf("%s holds a %s, not a certificate", path, key.Type())
	}
	return certificate, comment
}

func TestSignWritesACertificateSSHAccepts(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]crypto.Signer{"ECDSA": authorityKey(t), "RSA": rsaKey, "Ed25519": ed25519Key} {
		t.Run(name, func(t *testing.T) {
			folder := t.TempDir()
			made := requesttest.Make(t, requesttest.Spec{})
			archive := made.Write(t, folder)

			run := command(t, key, signArguments(folder, archive, "-V", "+2d")...)

			if run.status != 0 {
				t.Fatalf("status %d: %s", run.status, run.err.String())
			}
			path := filepath.Join(folder, "yubikey-12345678-9A-cert.pub")
			certificate, comment := readCertificate(t, path)
			authority, _ := ssh.NewPublicKey(key.Public())
			checker := ssh.CertChecker{
				IsUserAuthority: func(candidate ssh.PublicKey) bool {
					return bytes.Equal(candidate.Marshal(), authority.Marshal())
				},
			}
			if err := checker.CheckCert("alice", certificate); err != nil {
				t.Errorf("alice's certificate is not valid: %v", err)
			}
			if err := checker.CheckCert("mallory", certificate); err == nil {
				t.Error("the certificate is valid for mallory")
			}
			requested, _, _, _, _ := ssh.ParseAuthorizedKey(made.PublicKey)
			if !bytes.Equal(certificate.Key.Marshal(), requested.Marshal()) {
				t.Error("the certificate is for another key than the request's")
			}
			if certificate.KeyId != "alice@example.com" || comment != "Authentication 9A (YubiKey 12345678)" {
				t.Errorf("the identity is %q and the comment %q", certificate.KeyId, comment)
			}
			lasts := time.Unix(int64(certificate.ValidBefore), 0).Sub(time.Now())
			if lasts < 47*time.Hour || lasts > 49*time.Hour || certificate.CertType != ssh.UserCert {
				t.Errorf("the certificate lasts %v and is of type %d", lasts, certificate.CertType)
			}
			// An RSA authority signs with SHA-2, which sshd accepts, not with SHA-1.
			if name == "RSA" && certificate.Signature.Format != ssh.KeyAlgoRSASHA256 {
				t.Errorf("the RSA authority signed with %s", certificate.Signature.Format)
			}

			// OpenSSH reads it as its own.
			if keygen, err := exec.LookPath("ssh-keygen"); err == nil {
				listing, err := exec.Command(keygen, "-L", "-f", path).CombinedOutput()
				for _, want := range []string{"user certificate", `Key ID: "alice@example.com"`, "alice", "admin", "permit-pty"} {
					if err != nil || !strings.Contains(string(listing), want) {
						t.Errorf("ssh-keygen -L does not show %q: %v\n%s", want, err, listing)
					}
				}
			}
		})
	}
}

func TestARequestIsSignedOnce(t *testing.T) {
	folder := t.TempDir()
	archive := requesttest.Make(t, requesttest.Spec{}).Write(t, folder)
	key := authorityKey(t)
	if first := command(t, key, signArguments(folder, archive)...); first.status != 0 {
		t.Fatalf("the first time: %s", first.err.String())
	}
	certificate := filepath.Join(folder, "again-cert.pub")

	second := command(t, key, signArguments(folder, archive, "-o", certificate)...)

	if second.status != 1 || !strings.Contains(second.err.String(), "this request was signed on") {
		t.Errorf("status %d: %s", second.status, second.err.String())
	}
	if second.opened != 0 {
		t.Error("the authority's key was asked for")
	}
	if _, err := os.Stat(certificate); !errors.Is(err, os.ErrNotExist) {
		t.Error("a second certificate was written")
	}
}

func TestTheLedgerRecordsWhatWasSigned(t *testing.T) {
	folder := t.TempDir()
	archive := requesttest.Make(t, requesttest.Spec{}).Write(t, folder)

	if run := command(t, authorityKey(t), signArguments(folder, archive)...); run.status != 0 {
		t.Fatal(run.err.String())
	}

	path := filepath.Join(folder, "signed.jsonl")
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"attestationSerial":"`, `"yubiKeySerial":12345678`, `"identity":"alice@example.com"`, `"principals":["alice","admin"]`, `"appAttestCounter":7`} {
		if !strings.Contains(string(contents), want) {
			t.Errorf("the ledger lacks %s: %s", want, contents)
		}
	}
	if strings.Count(string(contents), "\n") != 1 {
		t.Errorf("the ledger has more than one line: %s", contents)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("the ledger's mode is %v", info.Mode().Perm())
	}
}

func TestALedgerThatCannotBeReadSignsNothing(t *testing.T) {
	folder := t.TempDir()
	archive := requesttest.Make(t, requesttest.Spec{}).Write(t, folder)
	if err := os.WriteFile(filepath.Join(folder, "signed.jsonl"), []byte("not JSON\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	run := command(t, authorityKey(t), signArguments(folder, archive)...)

	if run.status != 1 || run.opened != 0 || !strings.Contains(run.err.String(), "ledger can't be read") {
		t.Errorf("status %d, opened %d: %s", run.status, run.opened, run.err.String())
	}
}

func TestARefusedRequestIsNotSigned(t *testing.T) {
	folder := t.TempDir()
	archive := requesttest.Make(t, requesttest.Spec{Development: true}).Write(t, folder)

	run := command(t, authorityKey(t), signArguments(folder, archive)...)

	if run.status != 1 || run.opened != 0 || !strings.Contains(run.err.String(), "development environment") {
		t.Errorf("status %d, opened %d: %s", run.status, run.opened, run.err.String())
	}
	if _, err := os.Stat(filepath.Join(folder, "signed.jsonl")); !errors.Is(err, os.ErrNotExist) {
		t.Error("a ledger was written")
	}
	// The same request is signed once development keys are allowed.
	if allowed := command(t, authorityKey(t), signArguments(folder, archive, "-allow-development")...); allowed.status != 0 {
		t.Errorf("allowed: %s", allowed.err.String())
	}
}

func TestSignNeedsAnIdentityAndPrincipals(t *testing.T) {
	folder := t.TempDir()
	archive := requesttest.Make(t, requesttest.Spec{}).Write(t, folder)
	for name, arguments := range map[string][]string{
		"no identity":    {"sign", "-n", "alice", archive},
		"no principals":  {"sign", "-I", "alice", archive},
		"only commas":    {"sign", "-I", "alice", "-n", " , ", archive},
		"a bad validity": {"sign", "-I", "alice", "-n", "alice", "-V", "forever", archive},
		"no request":     {"sign", "-I", "alice", "-n", "alice"},
		"no command":     {},
		"another":        {"revoke"},
	} {
		run := command(t, authorityKey(t), arguments...)

		if run.status != 2 || run.opened != 0 {
			t.Errorf("%s: status %d, opened %d: %s", name, run.status, run.opened, run.err.String())
		}
	}
}

func TestVerifyPrintsWhatARequestAttestsAndSignsNothing(t *testing.T) {
	folder := t.TempDir()
	archive := requesttest.Make(t, requesttest.Spec{}).Write(t, folder)

	run := command(t, authorityKey(t), "verify",
		"-yubico-ca", filepath.Join(folder, "yubico-ca.pem"), "-apple-root", filepath.Join(folder, "apple-root.pem"), archive)

	if run.status != 0 || run.opened != 0 {
		t.Fatalf("status %d, opened %d: %s", run.status, run.opened, run.err.String())
	}
	for _, want := range []string{"YubiKey serial number: 12345678", "PIN policy: once", "Touch policy: cached", "Attestation certificate serial: ", "Verified."} {
		if !strings.Contains(run.out.String(), want) {
			t.Errorf("the output lacks %q:\n%s", want, run.out.String())
		}
	}
	// With the pinned authorities, a made-up request is refused.
	if pinned := command(t, authorityKey(t), "verify", archive); pinned.status != 1 {
		t.Errorf("the pinned authorities accepted a made-up request: %s", pinned.out.String())
	}
}

func TestPublicKeyPrintsTheAuthoritysKey(t *testing.T) {
	key := authorityKey(t)

	run := command(t, key, "public-key")

	want, _ := ssh.NewPublicKey(key.Public())
	printed, comment, _, _, err := ssh.ParseAuthorizedKey(run.out.Bytes())
	if err != nil || !bytes.Equal(printed.Marshal(), want.Marshal()) || comment != "Cayk CA (a key in memory)" {
		t.Errorf("printed %q: %v", run.out.String(), err)
	}
}

func TestAValidityIsCountedInItsUnits(t *testing.T) {
	const day = 24 * time.Hour
	for text, want := range map[string]time.Duration{
		"52w": 364 * day, "+52w": 364 * day, "90d": 90 * day, "12h": 12 * time.Hour, "1w2d": 9 * day, "30m": 30 * time.Minute,
	} {
		if got, err := parseValidity(text); err != nil || got != want {
			t.Errorf("%s is %v: %v", text, got, err)
		}
	}
	for _, text := range []string{"", "+", "52", "w", "1y", "-1d", "0d", "1.5d", "forever"} {
		if got, err := parseValidity(text); err == nil {
			t.Errorf("%q is %v", text, got)
		}
	}
}
