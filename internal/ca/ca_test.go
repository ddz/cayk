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

	"github.com/ddz/cayk/internal/userrequest/userrequesttest"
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
			return &authority{signer: signer, name: "a key in memory", folder: "87654321", close: func() {}}, nil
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

// cayk ca sign trusting the made-up authorities of a request in folder,
// with nothing yet of what goes in the certificate.
func trusting(folder string) []string {
	return []string{
		"sign",
		"--yubico-ca", filepath.Join(folder, "yubico-ca.pem"), "--apple-root", filepath.Join(folder, "apple-root.pem"),
		"--store", folder,
	}
}

// ledgerIn is the ledger of the made-up authority in a store.
func ledgerIn(store string) string {
	return filepath.Join(store, "87654321", "ca-ledger.jsonl")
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

func TestSignSignsWithTheAuthoritysKey(t *testing.T) {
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
			made := userrequesttest.Make(t, userrequesttest.Spec{})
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
			// What -O says is in it.
			if _, pty := certificate.Extensions["permit-pty"]; pty {
				t.Errorf("the extensions are %v", certificate.Extensions)
			}
			// An RSA authority signs with SHA-2, which sshd
			// accepts, not with SHA-1.
			if name == "RSA" && certificate.Signature.Format != ssh.KeyAlgoRSASHA256 && certificate.Signature.Format != ssh.KeyAlgoRSASHA512 {
				t.Errorf("the RSA authority signed with %s", certificate.Signature.Format)
			}
			if !strings.Contains(run.out.String(), "Signed. The certificate is "+path) {
				t.Errorf("sign said: %s", run.out.String())
			}
		})
	}
}

// OpenSSH reads a certificate cayk ca made as what it is.
func TestSSHKeygenReadsTheCertificate(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen is not on the path")
	}
	folder := t.TempDir()
	archive := userrequesttest.Make(t, userrequesttest.Spec{}).Write(t, folder)
	if run := command(t, authorityKey(t), signArguments(folder, archive, "-V", "+2d", "-O", "no-pty", "-O", "force-command=/bin/date")...); run.status != 0 {
		t.Fatalf("status %d: %s", run.status, run.err.String())
	}

	listed, err := exec.Command(keygen, "-L", "-f", filepath.Join(folder, "yubikey-12345678-9A-cert.pub")).CombinedOutput()

	if err != nil {
		t.Fatalf("ssh-keygen -L: %v: %s", err, listed)
	}
	for _, want := range []string{"user certificate", `Key ID: "alice@example.com"`, "Serial: 0", "alice\n", "admin\n", "force-command /bin/date", "permit-user-rc"} {
		if !strings.Contains(string(listed), want) {
			t.Errorf("ssh-keygen -L lacks %q:\n%s", want, listed)
		}
	}
	if strings.Contains(string(listed), "permit-pty") || strings.Contains(string(listed), "forever") {
		t.Errorf("ssh-keygen -L says:\n%s", listed)
	}
}

// A certificate holds what was asked for and the serial number: with
// no -V it has no end.
func TestSignAddsNothingThatWasNotAskedFor(t *testing.T) {
	folder := t.TempDir()
	archive := userrequesttest.Make(t, userrequesttest.Spec{}).Write(t, folder)

	run := command(t, authorityKey(t), append(trusting(folder), "-I", "anyone", "-n", "anyone", archive)...)

	if run.status != 0 {
		t.Fatalf("status %d: %s", run.status, run.err.String())
	}
	certificate, _ := readCertificate(t, filepath.Join(folder, "yubikey-12345678-9A-cert.pub"))
	if len(certificate.ValidPrincipals) != 1 || certificate.Serial != 0 || certificate.ValidAfter != 0 || certificate.ValidBefore != ssh.CertTimeInfinity {
		t.Errorf("the principals are %v, the serial %d, the end %d", certificate.ValidPrincipals, certificate.Serial, certificate.ValidBefore)
	}
	ledger, _ := os.ReadFile(ledgerIn(folder))
	if !strings.Contains(string(ledger), `"principals":["anyone"]`) || strings.Contains(string(ledger), "validBefore") {
		t.Errorf("the ledger says: %s", ledger)
	}
}

// The ledger says which serial numbers were given out, so the next is
// one more than its greatest.
func TestCertificatesAreNumberedInTheOrderTheyAreSigned(t *testing.T) {
	key, store := authorityKey(t), t.TempDir()
	ledger := ledgerIn(store)
	sign := func() uint64 {
		folder := t.TempDir()
		archive := userrequesttest.Make(t, userrequesttest.Spec{}).Write(t, folder)
		run := command(t, key, append(trusting(folder), "--store", store, "-I", "alice", "-n", "alice", archive)...)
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
	first := userrequesttest.Make(t, userrequesttest.Spec{}).Write(t, folder)
	second := filepath.Join(other, filepath.Base(first))
	contents, _ := os.ReadFile(first)
	if err := os.WriteFile(second, contents, 0o600); err != nil {
		t.Fatal(err)
	}

	run := command(t, authorityKey(t), append(trusting(folder), "-I", "alice", "-n", "alice", first, second)...)

	if run.status != 1 || run.opened != 0 || !strings.Contains(run.err.String(), "the same request as one before it") {
		t.Errorf("status %d, opened %d: %s", run.status, run.opened, run.err.String())
	}
}

func TestARequestIsSignedOnce(t *testing.T) {
	folder := t.TempDir()
	archive := userrequesttest.Make(t, userrequesttest.Spec{}).Write(t, folder)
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
	folder := t.TempDir()
	archive := userrequesttest.Make(t, userrequesttest.Spec{}).Write(t, folder)

	if run := command(t, authorityKey(t), signArguments(folder, archive, "-V", "+1d")...); run.status != 0 {
		t.Fatal(run.err.String())
	}

	path := ledgerIn(folder)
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
	archive := userrequesttest.Make(t, userrequesttest.Spec{}).Write(t, folder)
	if err := os.Mkdir(filepath.Dir(ledgerIn(folder)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ledgerIn(folder), []byte("not JSON\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	run := command(t, authorityKey(t), signArguments(folder, archive)...)

	if run.status != 1 || !strings.Contains(run.err.String(), "ledger can't be read") {
		t.Errorf("status %d: %s", run.status, run.err.String())
	}
}

func TestARefusedRequestIsNotSigned(t *testing.T) {
	folder := t.TempDir()
	archive := userrequesttest.Make(t, userrequesttest.Spec{Development: true}).Write(t, folder)

	run := command(t, authorityKey(t), signArguments(folder, archive)...)

	if run.status != 1 || run.opened != 0 || !strings.Contains(run.err.String(), "development environment") {
		t.Errorf("status %d, opened %d: %s", run.status, run.opened, run.err.String())
	}
	if _, err := os.Stat(ledgerIn(folder)); !errors.Is(err, os.ErrNotExist) {
		t.Error("a ledger was written")
	}
	// The same request is signed once development keys are allowed,
	// with one dash as with two.
	if allowed := command(t, authorityKey(t), signArguments(folder, archive, "-allow-development")...); allowed.status != 0 {
		t.Errorf("allowed: %s", allowed.err.String())
	}
}

func TestSignRefusesACommandLineItCannotActOn(t *testing.T) {
	folder := t.TempDir()
	archive := userrequesttest.Make(t, userrequesttest.Spec{}).Write(t, folder)
	for name, arguments := range map[string][]string{
		"no request":          append(trusting(folder), "-I", "alice", "-n", "alice"),
		"no identity":         append(trusting(folder), "-n", "alice", archive),
		"no principals":       append(trusting(folder), "-I", "alice", "-n", ",", archive),
		"a time that is none": append(trusting(folder), "-I", "alice", "-n", "alice", "-V", "soon", archive),
		"no time at all":      append(trusting(folder), "-I", "alice", "-n", "alice", "-V", "+0d", archive),
		"an option of no use": append(trusting(folder), "-I", "alice", "-n", "alice", "-O", "pty", archive),
		"an unknown option":   append(trusting(folder), "--principals", "alice", archive),
		"an option cut short": append(trusting(folder), "-I"),
		"no command":          {},
		"another":             {"revoke"},
	} {
		run := command(t, authorityKey(t), arguments...)

		if run.status != 2 || run.opened != 0 {
			t.Errorf("%s: status %d, opened %d: %s", name, run.status, run.opened, run.err.String())
		}
	}
	for _, name := range []string{"87654321", "yubikey-12345678-9A-cert.pub"} {
		if _, err := os.Stat(filepath.Join(folder, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s was written", name)
		}
	}
}

func TestValidityIsATimeFromNow(t *testing.T) {
	for text, want := range map[string]int64{"+52w": 52 * 7 * 24 * 3600, "2d": 2 * 24 * 3600, "+1d12h30m": 36*3600 + 30*60, "1h5s": 3605} {
		if seconds, err := parseValidity(text); err != nil || seconds != want {
			t.Errorf("%s is %d seconds: %v", text, seconds, err)
		}
	}
	for _, text := range []string{"", "+", "w", "+1y", "always", "-1d", "+90", "20300101", "+1d:+2d", "+99999999999w"} {
		if seconds, err := parseValidity(text); err == nil {
			t.Errorf("%q is %d seconds", text, seconds)
		}
	}
}

func TestOptionsSayWhatACertificatePermits(t *testing.T) {
	user, err := permissions(false, nil)
	if err != nil || len(user.Extensions) != 5 || len(user.CriticalOptions) != 0 {
		t.Errorf("a user's certificate permits %v and requires %v: %v", user.Extensions, user.CriticalOptions, err)
	}
	if _, x11 := user.Extensions["permit-X11-forwarding"]; !x11 {
		t.Errorf("a user's certificate permits %v", user.Extensions)
	}
	host, err := permissions(true, nil)
	if err != nil || len(host.Extensions) != 0 || len(host.CriticalOptions) != 0 {
		t.Errorf("a host's certificate permits %v and requires %v: %v", host.Extensions, host.CriticalOptions, err)
	}
	narrow, err := permissions(false, []string{"clear", "permit-pty", "permit-x11-forwarding", "no-x11-forwarding", "force-command=/bin/date", "source-address=10.0.0.0/8", "verify-required", "no-touch-required"})
	if err != nil {
		t.Fatal(err)
	}
	if _, pty := narrow.Extensions["permit-pty"]; !pty || len(narrow.Extensions) != 2 {
		t.Errorf("it permits %v", narrow.Extensions)
	}
	if narrow.CriticalOptions["force-command"] != "/bin/date" || narrow.CriticalOptions["source-address"] != "10.0.0.0/8" || len(narrow.CriticalOptions) != 3 {
		t.Errorf("it requires %v", narrow.CriticalOptions)
	}
	for _, option := range []string{"pty", "no-such-thing", "force-command", "force-command=", "permit-pty=yes", "extension:name=value"} {
		if _, err := permissions(false, []string{option}); err == nil {
			t.Errorf("-O %s was taken", option)
		}
	}
}

func TestVerifyPrintsWhatARequestAttestsAndSignsNothing(t *testing.T) {
	folder := t.TempDir()
	archive := userrequesttest.Make(t, userrequesttest.Spec{}).Write(t, folder)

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
// YubiKey has its own, in the store the environment names when no
// option does.
func TestSignKeepsTheLedgerOfTheAuthoritysYubiKey(t *testing.T) {
	folder, store := t.TempDir(), t.TempDir()
	t.Setenv("CAYK_CA_STORE", store)
	archive := userrequesttest.Make(t, userrequesttest.Spec{}).Write(t, folder)

	run := command(t, authorityKey(t), "sign",
		"--yubico-ca", filepath.Join(folder, "yubico-ca.pem"), "--apple-root", filepath.Join(folder, "apple-root.pem"), "-I", "alice", "-n", "alice", archive)

	if run.status != 0 {
		t.Fatalf("status %d: %s", run.status, run.err.String())
	}
	if _, err := os.Stat(ledgerIn(store)); err != nil {
		t.Errorf("the ledger is not where it was to be: %v", err)
	}
	if !strings.Contains(run.out.String(), "Ledger: "+ledgerIn(store)) {
		t.Errorf("sign said: %s", run.out.String())
	}
}

// With neither, the store is beside cayk host's.
func TestTheStoreIsBesideTheHosts(t *testing.T) {
	t.Setenv("CAYK_CA_STORE", "")
	run := &run{}
	flags := run.program(t, authorityKey(t)).flags("sign", "")
	if store := storeFlag(flags); *store != "/var/lib/cayk/ca" {
		t.Errorf("the store is %s", *store)
	}
}
