package ca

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

	"github.com/ddz/cayk/internal/ca/requesttest"
)

// A run of the command with a key in memory standing in for the
// YubiKey's.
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
		out:    &run.out,
		err:    &run.err,
		now:    time.Now,
		random: rand.Reader,
		openAuthority: func(uint32) (*authority, error) {
			run.opened++
			return &authority{signer: signer, name: "a key in memory", yubiKey: 87654321, close: func() {}}, nil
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

// The arguments that sign the request in folder for alice, trusting its
// made-up authorities.
func signArguments(folder, archive string, more ...string) []string {
	arguments := append(trusting(folder), "-I", "alice@example.com", "-n", "alice,admin")
	return append(append(arguments, more...), archive)
}

// cayk ca sign with its own options for a made-up request in folder,
// and nothing for ssh-keygen yet.
func trusting(folder string) []string {
	return []string{
		"sign",
		"--yubico-ca", filepath.Join(folder, "yubico-ca.pem"), "--apple-root", filepath.Join(folder, "apple-root.pem"),
		"--ledger", filepath.Join(folder, "ca-ledger.jsonl"),
	}
}

// ssh-keygen makes the certificates, so the tests that sign need one.
func needsKeygen(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen is not on the path")
	}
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

func TestSignHasSSHKeygenSignWithTheAuthoritysKey(t *testing.T) {
	needsKeygen(t)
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

			run := command(t, key, signArguments(folder, archive, "-V", "+2d", "-O", "no-pty")...)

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
			// ssh-keygen's other options reach it.
			if _, pty := certificate.Extensions["permit-pty"]; pty {
				t.Errorf("the extensions are %v", certificate.Extensions)
			}
			// An RSA authority signs with SHA-2, which sshd
			// accepts, not with SHA-1.
			if name == "RSA" && certificate.Signature.Format != ssh.KeyAlgoRSASHA512 {
				t.Errorf("the RSA authority signed with %s", certificate.Signature.Format)
			}
			// ssh-keygen speaks of the certificate, not of
			// the folder ca worked in.
			if !strings.Contains(run.err.String(), "Signed user key yubikey-12345678-9A-cert.pub") {
				t.Errorf("ssh-keygen said: %s", run.err.String())
			}
		})
	}
}

// ca adds nothing to what ssh-keygen was asked for but the serial
// number: no principals, no end.
func TestSignLeavesTheCertificateToSSHKeygen(t *testing.T) {
	needsKeygen(t)
	folder := t.TempDir()
	archive := requesttest.Make(t, requesttest.Spec{}).Write(t, folder)

	run := command(t, authorityKey(t), append(trusting(folder), "-I", "anyone", archive)...)

	if run.status != 0 {
		t.Fatalf("status %d: %s", run.status, run.err.String())
	}
	certificate, _ := readCertificate(t, filepath.Join(folder, "yubikey-12345678-9A-cert.pub"))
	if len(certificate.ValidPrincipals) != 0 || certificate.Serial != 0 || certificate.ValidBefore != ssh.CertTimeInfinity {
		t.Errorf("the principals are %v, the serial %d, the end %d", certificate.ValidPrincipals, certificate.Serial, certificate.ValidBefore)
	}
	ledger, _ := os.ReadFile(filepath.Join(folder, "ca-ledger.jsonl"))
	if !strings.Contains(string(ledger), `"principals":[]`) || strings.Contains(string(ledger), "validBefore") {
		t.Errorf("the ledger says: %s", ledger)
	}
}

// The ledger says which serial numbers were given out, so the next is
// one more than its greatest.
func TestCertificatesAreNumberedInTheOrderTheyAreSigned(t *testing.T) {
	needsKeygen(t)
	key, ledger := authorityKey(t), filepath.Join(t.TempDir(), "ca-ledger.jsonl")
	sign := func() uint64 {
		folder := t.TempDir()
		archive := requesttest.Make(t, requesttest.Spec{}).Write(t, folder)
		run := command(t, key, append(trusting(folder), "--ledger", ledger, "-I", "alice", archive)...)
		if run.status != 0 {
			t.Fatalf("status %d: %s", run.status, run.err.String())
		}
		certificate, _ := readCertificate(t, filepath.Join(folder, "yubikey-12345678-9A-cert.pub"))
		return certificate.Serial
	}

	if first, second, third := sign(), sign(), sign(); first != 0 || second != 1 || third != 2 {
		t.Errorf("the serial numbers are %d, %d and %d", first, second, third)
	}

	// A ledger that was added to by hand, out of order, is still
	// counted from its greatest.
	file, err := os.OpenFile(ledger, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	file.WriteString(`{"attestationSerial":"AA","certificateSerial":40}` + "\n" + `{"attestationSerial":"BB","certificateSerial":7}` + "\n")
	file.Close()
	if next := sign(); next != 41 {
		t.Errorf("after 40 comes %d", next)
	}
}

func TestTheSameRequestTwiceInOneRunIsRefused(t *testing.T) {
	folder, other := t.TempDir(), t.TempDir()
	first := requesttest.Make(t, requesttest.Spec{}).Write(t, folder)
	second := filepath.Join(other, filepath.Base(first))
	contents, _ := os.ReadFile(first)
	if err := os.WriteFile(second, contents, 0o600); err != nil {
		t.Fatal(err)
	}

	run := command(t, authorityKey(t), append(trusting(folder), "-I", "alice", first, second)...)

	if run.status != 1 || run.opened != 0 || !strings.Contains(run.err.String(), "the same request as one before it") {
		t.Errorf("status %d, opened %d: %s", run.status, run.opened, run.err.String())
	}
}

func TestARequestIsSignedOnce(t *testing.T) {
	needsKeygen(t)
	folder := t.TempDir()
	archive := requesttest.Make(t, requesttest.Spec{}).Write(t, folder)
	key := authorityKey(t)
	if first := command(t, key, signArguments(folder, archive)...); first.status != 0 {
		t.Fatalf("the first time: %s", first.err.String())
	}
	certificate := filepath.Join(folder, "yubikey-12345678-9A-cert.pub")
	if err := os.Remove(certificate); err != nil {
		t.Fatal(err)
	}

	second := command(t, key, signArguments(folder, archive)...)

	if second.status != 1 || !strings.Contains(second.err.String(), "this request was signed on") {
		t.Errorf("status %d: %s", second.status, second.err.String())
	}
	if _, err := os.Stat(certificate); !errors.Is(err, os.ErrNotExist) {
		t.Error("a second certificate was written")
	}
}

func TestTheLedgerRecordsWhatWasSigned(t *testing.T) {
	needsKeygen(t)
	folder := t.TempDir()
	archive := requesttest.Make(t, requesttest.Spec{}).Write(t, folder)

	if run := command(t, authorityKey(t), signArguments(folder, archive, "-V", "+1d")...); run.status != 0 {
		t.Fatal(run.err.String())
	}

	path := filepath.Join(folder, "ca-ledger.jsonl")
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"attestationSerial":"`, `"yubiKeySerial":12345678`, `"identity":"alice@example.com"`, `"principals":["alice","admin"]`, `"appAttestCounter":7`, `"validBefore":"2`} {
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
	if err := os.WriteFile(filepath.Join(folder, "ca-ledger.jsonl"), []byte("not JSON\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	run := command(t, authorityKey(t), signArguments(folder, archive)...)

	if run.status != 1 || !strings.Contains(run.err.String(), "ledger can't be read") {
		t.Errorf("status %d: %s", run.status, run.err.String())
	}
}

func TestARefusedRequestIsNotSigned(t *testing.T) {
	needsKeygen(t)
	folder := t.TempDir()
	archive := requesttest.Make(t, requesttest.Spec{Development: true}).Write(t, folder)

	run := command(t, authorityKey(t), signArguments(folder, archive)...)

	if run.status != 1 || run.opened != 0 || !strings.Contains(run.err.String(), "development environment") {
		t.Errorf("status %d, opened %d: %s", run.status, run.opened, run.err.String())
	}
	if _, err := os.Stat(filepath.Join(folder, "ca-ledger.jsonl")); !errors.Is(err, os.ErrNotExist) {
		t.Error("a ledger was written")
	}
	// The same request is signed once development keys are allowed,
	// with one dash as with two.
	if allowed := command(t, authorityKey(t), signArguments(folder, archive, "-allow-development")...); allowed.status != 0 {
		t.Errorf("allowed: %s", allowed.err.String())
	}
}

// ssh-keygen wants an identity, and says so itself.
func TestWhatSSHKeygenRefusesIsNotRecorded(t *testing.T) {
	needsKeygen(t)
	folder := t.TempDir()
	archive := requesttest.Make(t, requesttest.Spec{}).Write(t, folder)

	run := command(t, authorityKey(t), append(trusting(folder), "-n", "alice", archive)...)

	if run.status != 1 || !strings.Contains(run.err.String(), "ssh-keygen did not sign") {
		t.Errorf("status %d: %s", run.status, run.err.String())
	}
	for _, name := range []string{"ca-ledger.jsonl", "yubikey-12345678-9A-cert.pub"} {
		if _, err := os.Stat(filepath.Join(folder, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s was written", name)
		}
	}
}

func TestSignRefusesACommandLineItCannotActOn(t *testing.T) {
	folder := t.TempDir()
	archive := requesttest.Make(t, requesttest.Spec{}).Write(t, folder)
	for name, arguments := range map[string][]string{
		"no request":          {"sign", "-I", "alice", "-n", "alice"},
		"a public key":        {"sign", "-I", "alice", "key.pub"},
		"another key":         {"sign", "-I", "alice", "-s", "other", archive},
		"another agent":       {"sign", "-I", "alice", "-U", archive},
		"a token":             {"sign", "-I", "alice", "-D", "module.so", archive},
		"a serial number":     {"sign", "-I", "alice", "-z", "7", archive},
		"an unknown option":   {"sign", "--principals", "alice", archive},
		"an option cut short": {"sign", archive, "--ledger"},
		"no command":          {},
		"another":             {"revoke"},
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

// Holding the YubiKey is what keeps two runs from one ledger, so each
// YubiKey has its own.
func TestSignKeepsTheLedgerOfTheAuthoritysYubiKey(t *testing.T) {
	needsKeygen(t)
	folder, data := t.TempDir(), t.TempDir()
	t.Setenv("CAYK_DATA", data)
	archive := requesttest.Make(t, requesttest.Spec{}).Write(t, folder)

	run := command(t, authorityKey(t), "sign",
		"--yubico-ca", filepath.Join(folder, "yubico-ca.pem"), "--apple-root", filepath.Join(folder, "apple-root.pem"), "-I", "alice", archive)

	if run.status != 0 {
		t.Fatalf("status %d: %s", run.status, run.err.String())
	}
	if _, err := os.Stat(filepath.Join(data, "87654321", "ca-ledger.jsonl")); err != nil {
		t.Errorf("the ledger is not where it was to be: %v", err)
	}
}

func TestTheLedgerIsInTheFolderOfTheAuthoritysYubiKey(t *testing.T) {
	for name, item := range map[string]struct {
		environment map[string]string
		system      string
		want        string
	}{
		"the variable the flake sets": {
			map[string]string{"CAYK_DATA": "/src/cayk", "XDG_DATA_HOME": "/data", "HOME": "/home/ca"}, "linux", "/src/cayk/12345678/ca-ledger.jsonl",
		},
		"XDG_DATA_HOME":            {map[string]string{"XDG_DATA_HOME": "/data", "HOME": "/home/ca"}, "linux", "/data/cayk/12345678/ca-ledger.jsonl"},
		"XDG_DATA_HOME on a Mac":   {map[string]string{"XDG_DATA_HOME": "/data", "HOME": "/Users/ca"}, "darwin", "/data/cayk/12345678/ca-ledger.jsonl"},
		"a relative XDG_DATA_HOME": {map[string]string{"XDG_DATA_HOME": "data", "HOME": "/home/ca"}, "linux", "/home/ca/.local/share/cayk/12345678/ca-ledger.jsonl"},
		"Linux with neither":       {map[string]string{"HOME": "/home/ca"}, "linux", "/home/ca/.local/share/cayk/12345678/ca-ledger.jsonl"},
		"a Mac with neither":       {map[string]string{"HOME": "/Users/ca"}, "darwin", "/Users/ca/Library/Application Support/cayk/12345678/ca-ledger.jsonl"},
	} {
		path, err := defaultLedgerPath(func(variable string) string { return item.environment[variable] }, item.system, 12345678)

		if err != nil || path != item.want {
			t.Errorf("%s: the ledger is %s: %v", name, path, err)
		}
	}
	if path, err := defaultLedgerPath(func(string) string { return "" }, "linux", 12345678); err == nil {
		t.Errorf("with no folder to keep it in, the ledger is %s", path)
	}
}
