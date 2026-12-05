package user

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/certs"
	"github.com/ddz/cayk/internal/userrequest"
	"github.com/ddz/cayk/internal/userrequest/userrequesttest"
)

const rightPIN = "246810"

// A fakeCard is a made-up YubiKey with a key in memory, which does
// ECDH once it is given the right PIN.
type fakeCard struct {
	yubiKey *userrequesttest.YubiKey
	// noKey is a slot 9A the YubiKey attests nothing of.
	noKey bool
	// prompts counts how often the PIN was asked for, and opens how
	// often the YubiKey was opened.
	prompts, opens int
	// looks counts how often the agent looked at the YubiKey to see
	// who it is, and attests how often it attested its key.
	looks, attests int
	closed         bool
	// verified is whether the PIN was given since it was opened,
	// which a slot whose PIN policy is once asks for no more of.
	verified bool
	closing  sync.Mutex
	// touched, when it is made, is what a signature waits for once
	// the PIN is given, as a YubiKey waits for a touch.
	touched chan struct{}
	// keepsPIN is a YubiKey that has its PIN still when it is
	// opened again, as one that was not reset has.
	keepsPIN bool
}

func (card *fakeCard) Attest(slot piv.Slot) (*x509.Certificate, error) {
	if slot != piv.SlotAuthentication {
		return nil, errors.New("the wrong slot")
	}
	if card.noKey {
		return nil, errors.New("smart card error 6a80: incorrect parameter in command data field")
	}
	card.attests++
	return card.yubiKey.Attest(), nil
}

func (card *fakeCard) AttestationCertificate() (*x509.Certificate, error) {
	return card.yubiKey.F9, nil
}

func (card *fakeCard) PrivateKey(slot piv.Slot, public crypto.PublicKey, auth piv.KeyAuth) (crypto.PrivateKey, error) {
	key, isEC := card.yubiKey.Key.(*ecdsa.PrivateKey)
	if !isEC {
		return card.yubiKey.Key, nil
	}
	private, err := key.ECDH()
	if err != nil {
		return nil, err
	}
	return &fakeKey{card: card, private: private, auth: auth}, nil
}

func (card *fakeCard) Close() error {
	card.closing.Lock()
	defer card.closing.Unlock()
	card.closed = true
	if !card.keepsPIN {
		card.verified = false
	}
	return nil
}

// isClosed is for a test that asks while the agent may be letting go.
func (card *fakeCard) isClosed() bool {
	card.closing.Lock()
	defer card.closing.Unlock()
	return card.closed
}

func (key *fakeKey) Public() crypto.PublicKey { return key.card.yubiKey.Key.Public() }

// Sign signs as a slot whose PIN policy is once does: it asks for the
// PIN the first time since the YubiKey was opened.
func (key *fakeKey) Sign(random io.Reader, digest []byte, options crypto.SignerOpts) ([]byte, error) {
	if !key.card.verified {
		key.card.prompts++
		pin, err := key.auth.PINPrompt()
		if err != nil {
			return nil, err
		}
		if pin != rightPIN {
			return nil, piv.AuthErr{Retries: 2}
		}
		key.card.verified = true
	}
	if key.card.touched != nil {
		<-key.card.touched
	}
	return key.card.yubiKey.Key.Sign(random, digest, options)
}

type fakeKey struct {
	card    *fakeCard
	private *ecdh.PrivateKey
	auth    piv.KeyAuth
}

func (key *fakeKey) ECDH(peer *ecdh.PublicKey) ([]byte, error) {
	key.card.prompts++
	pin, err := key.auth.PINPrompt()
	if err != nil {
		return nil, err
	}
	if pin != rightPIN {
		return nil, piv.AuthErr{Retries: 2}
	}
	return key.private.ECDH(peer)
}

// A run of the command against a made-up YubiKey.
type run struct {
	out, err bytes.Buffer
	status   int
}

func command(t *testing.T, yubiKey *fakeCard, pin string, arguments ...string) *run {
	t.Helper()
	// A test that names no store keeps nothing in its user's own.
	if !slices.Contains(arguments, "--store") {
		t.Setenv(storeVariable, filepath.Join(t.TempDir(), "store"))
	}
	run := &run{}
	program := program{
		out: &run.out,
		err: &run.err,
		openCard: func(serial uint32) (card, uint32, error) {
			if serial != 0 && serial != userrequesttest.Serial {
				return nil, 0, errors.New("that YubiKey is not connected")
			}
			yubiKey.opens++
			yubiKey.closed = false
			return yubiKey, userrequesttest.Serial, nil
		},
		eachCard: func(visit func(card card, serial uint32)) []error {
			if yubiKey != nil {
				visit(yubiKey, userrequesttest.Serial)
			}
			return nil
		},
		askPIN: func(uint32) (string, error) { return pin, nil },
		now:    time.Now,
	}
	run.status = program.run(arguments)
	return run
}

func newCard(t *testing.T, curve elliptic.Curve) *fakeCard {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeCard{yubiKey: userrequesttest.NewYubiKey(t, key)}
}

const requestName9A = "yubikey-12345678-9A"

// An authority that verifies a request as cayk ca does, trusting the
// made-up Yubico, and wraps a certificate for alice.
type authority struct {
	signer ssh.Signer
	// change alters the certificate before it is signed.
	change func(*ssh.Certificate)
}

func newAuthority(t *testing.T) *authority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	return &authority{signer: signer}
}

// sign answers the request at location with a wrapped certificate
// beside it, and returns where that is.
func (authority *authority) sign(t *testing.T, card *fakeCard, location string) string {
	t.Helper()
	files, err := userrequest.Read(location)
	if err != nil {
		t.Fatal(err)
	}
	options := userrequest.DefaultOptions()
	if options.YubicoAuthorities, err = certs.Parse(card.yubiKey.CA); err != nil {
		t.Fatal(err)
	}
	facts, err := userrequest.Verify(files, options)
	if err != nil {
		t.Fatalf("the authority refuses the request: %v", err)
	}
	certificate := &ssh.Certificate{
		Key:             facts.PublicKey,
		Serial:          3,
		CertType:        ssh.UserCert,
		KeyId:           "alice@example.com",
		ValidPrincipals: []string{"alice", "admin"},
		ValidAfter:      uint64(time.Now().Add(-time.Minute).Unix()),
		ValidBefore:     uint64(time.Now().Add(time.Hour).Unix()),
	}
	if authority.change != nil {
		authority.change(certificate)
	}
	if err := certificate.SignCert(rand.Reader, authority.signer); err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(certificate)), "\n") + " " + facts.Comment + "\n"
	wrapped, err := userrequest.Wrap(files, facts, []byte(line))
	if err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(filepath.Dir(location), files.Name+userrequest.WrappedCertificateSuffix)
	if err := wrapped.Write(output); err != nil {
		t.Fatal(err)
	}
	return output
}

// request has cayk user save a request in folder, and returns where it
// is.
func request(t *testing.T, card *fakeCard, folder string, more ...string) string {
	t.Helper()
	location := filepath.Join(folder, requestName9A+".zip")
	run := command(t, card, "", append([]string{"request", "--output", location}, more...)...)
	if run.status != 0 {
		t.Fatalf("request: status %d: %s", run.status, run.err.String())
	}
	return location
}

func TestARequestIsSignedAndItsCertificateImported(t *testing.T) {
	for name, curve := range map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384()} {
		t.Run(name, func(t *testing.T) {
			folder, store := t.TempDir(), filepath.Join(t.TempDir(), "cayk", "user")
			card := newCard(t, curve)
			authority := newAuthority(t)
			authorityFile := filepath.Join(folder, "ca.pub")
			if err := os.WriteFile(authorityFile, ssh.MarshalAuthorizedKey(authority.signer.PublicKey()), 0o644); err != nil {
				t.Fatal(err)
			}

			location := request(t, card, folder)
			if card.prompts != 0 {
				t.Error("request asked for the PIN")
			}
			wrapped := authority.sign(t, card, location)
			run := command(t, card, rightPIN, "import", "--store", store, "--authority", authorityFile, wrapped)

			if run.status != 0 {
				t.Fatalf("import: status %d: %s", run.status, run.err.String())
			}
			if card.prompts != 1 || !card.closed {
				t.Errorf("the PIN was asked for %d times, and the YubiKey let go: %v", card.prompts, card.closed)
			}
			certificateFile := filepath.Join(store, requestName9A+"-cert.pub")
			for _, want := range []string{"Identity: alice@example.com, serial 3", "Principals: alice, admin", "CertificateFile " + certificateFile} {
				if !strings.Contains(run.out.String(), want) {
					t.Errorf("the output lacks %q: %s", want, run.out.String())
				}
			}
			if !strings.Contains(run.err.String(), "touch the YubiKey if it blinks") {
				t.Errorf("nothing said a PIN or a touch may be asked for: %s", run.err.String())
			}

			contents, err := os.ReadFile(certificateFile)
			if err != nil {
				t.Fatal(err)
			}
			parsed, comment, _, _, err := ssh.ParseAuthorizedKey(contents)
			if err != nil {
				t.Fatal(err)
			}
			certificate, isCertificate := parsed.(*ssh.Certificate)
			if !isCertificate || comment != "Authentication 9A (YubiKey 12345678)" {
				t.Fatalf("what was kept is a %s with the comment %q", parsed.Type(), comment)
			}
			key, _ := ssh.NewPublicKey(card.yubiKey.Key.Public())
			if !bytes.Equal(certificate.Key.Marshal(), key.Marshal()) {
				t.Error("the certificate is for another key")
			}
			publicKey, err := os.ReadFile(filepath.Join(store, requestName9A+".pub"))
			if err != nil {
				t.Fatal(err)
			}
			if kept, _, _, _, err := ssh.ParseAuthorizedKey(publicKey); err != nil || !bytes.Equal(kept.Marshal(), key.Marshal()) {
				t.Errorf("the public key was not kept beside it: %v", err)
			}
			if info, _ := os.Stat(store); info.Mode().Perm() != 0o700 {
				t.Errorf("the store's mode is %v", info.Mode().Perm())
			}
		})
	}
}

func TestRequestSavesTheKeyAndItsAttestation(t *testing.T) {
	folder := t.TempDir()
	card := newCard(t, elliptic.P256())

	location := filepath.Join(folder, "request.zip")
	run := command(t, card, "", "request", "--output", location, "--comment", "alice@laptop")

	if run.status != 0 {
		t.Fatalf("status %d: %s", run.status, run.err.String())
	}
	for _, want := range []string{"slot 9A of YubiKey 12345678", "PIN policy: once", "Touch policy: cached", "Comment: alice@laptop"} {
		if !strings.Contains(run.out.String(), want) {
			t.Errorf("the output lacks %q: %s", want, run.out.String())
		}
	}
	files, err := userrequest.Read(location)
	if err != nil {
		t.Fatal(err)
	}
	if files.Name != requestName9A || files.AppAttest != nil || !strings.HasSuffix(string(files.PublicKey), " alice@laptop\n") {
		t.Errorf("the request is %s, with the public key %q", files.Name, files.PublicKey)
	}

	// Two requests are told apart, as the authority's ledger needs.
	again := filepath.Join(folder, "again.zip")
	if run := command(t, card, "", "request", "--output", again); run.status != 0 {
		t.Fatal(run.err.String())
	}
	second, err := userrequest.Read(again)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(files.Attestation, second.Attestation) {
		t.Error("two requests hold the same attestation")
	}
}

func TestPublicKeyPrintsTheKey(t *testing.T) {
	card := newCard(t, elliptic.P384())

	run := command(t, card, "", "public-key")

	if run.status != 0 {
		t.Fatalf("status %d: %s", run.status, run.err.String())
	}
	key, _ := ssh.NewPublicKey(card.yubiKey.Key.Public())
	want := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(key)), "\n") + " Authentication 9A (YubiKey 12345678)\n"
	if run.out.String() != want {
		t.Errorf("it printed %q", run.out.String())
	}
}

func TestAKeyThatCannotBeRequestedFor(t *testing.T) {
	t.Run("an RSA key", func(t *testing.T) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		card := &fakeCard{yubiKey: userrequesttest.NewYubiKey(t, key)}

		run := command(t, card, "", "request", "--output", filepath.Join(t.TempDir(), "request.zip"))

		if run.status != 1 || !strings.Contains(run.err.String(), "P-256 or P-384") {
			t.Errorf("status %d: %s", run.status, run.err.String())
		}
	})
	t.Run("one the YubiKey does not attest", func(t *testing.T) {
		card := newCard(t, elliptic.P256())
		card.noKey = true
		output := filepath.Join(t.TempDir(), "request.zip")

		run := command(t, card, "", "request", "--output", output)

		if run.status != 1 || !strings.Contains(run.err.String(), "only for one it generated there") {
			t.Errorf("status %d: %s", run.status, run.err.String())
		}
		if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
			t.Error("a request was saved")
		}
	})
}

func TestACertificateThatIsNotImported(t *testing.T) {
	for name, test := range map[string]struct {
		// arrange returns the YubiKey import is run against, its
		// PIN as typed, and more arguments.
		arrange func(t *testing.T, card *fakeCard, authority *authority, folder string) (*fakeCard, string, []string)
		want    string
	}{
		"with the wrong PIN": {
			arrange: func(t *testing.T, card *fakeCard, _ *authority, _ string) (*fakeCard, string, []string) {
				return card, "000000", nil
			},
			want: "the PIN is wrong: 2 tries are left",
		},
		"by a YubiKey with another key": {
			arrange: func(t *testing.T, _ *fakeCard, _ *authority, _ string) (*fakeCard, string, []string) {
				return newCard(t, elliptic.P256()), rightPIN, nil
			},
			want: "wrapped for another key",
		},
		"signed by another authority than the one named": {
			arrange: func(t *testing.T, card *fakeCard, _ *authority, folder string) (*fakeCard, string, []string) {
				other := filepath.Join(folder, "other.pub")
				if err := os.WriteFile(other, ssh.MarshalAuthorizedKey(newAuthority(t).signer.PublicKey()), 0o644); err != nil {
					t.Fatal(err)
				}
				return card, rightPIN, []string{"--authority", other}
			},
			want: "not by the authority",
		},
		"that is a host's": {
			arrange: func(t *testing.T, card *fakeCard, authority *authority, _ string) (*fakeCard, string, []string) {
				authority.change = func(certificate *ssh.Certificate) { certificate.CertType = ssh.HostCert }
				return card, rightPIN, nil
			},
			want: "a host's certificate, not a user's",
		},
		"that has expired": {
			arrange: func(t *testing.T, card *fakeCard, authority *authority, _ string) (*fakeCard, string, []string) {
				authority.change = func(certificate *ssh.Certificate) {
					certificate.ValidBefore = uint64(time.Now().Add(-time.Minute).Unix())
				}
				return card, rightPIN, nil
			},
			want: "expired",
		},
		"for another key": {
			arrange: func(t *testing.T, card *fakeCard, authority *authority, _ string) (*fakeCard, string, []string) {
				other, _ := ssh.NewPublicKey(newCard(t, elliptic.P256()).yubiKey.Key.Public())
				authority.change = func(certificate *ssh.Certificate) { certificate.Key = other }
				return card, rightPIN, nil
			},
			want: "for another key than the one in slot 9A",
		},
	} {
		t.Run(name, func(t *testing.T) {
			folder, store := t.TempDir(), t.TempDir()
			card := newCard(t, elliptic.P256())
			authority := newAuthority(t)
			importing, pin, more := test.arrange(t, card, authority, folder)
			wrapped := authority.sign(t, card, request(t, card, folder))

			run := command(t, importing, pin, append(append([]string{"import", "--store", store}, more...), wrapped)...)

			if run.status != 1 || !strings.Contains(run.err.String(), test.want) {
				t.Errorf("status %d: %s", run.status, run.err.String())
			}
			if kept, _ := os.ReadDir(store); len(kept) != 0 {
				t.Errorf("something was kept: %v", kept)
			}
		})
	}
}

func TestACertificateWrappedForAnotherRequestDoesNotOpen(t *testing.T) {
	folder := t.TempDir()
	card := newCard(t, elliptic.P256())
	location := authorityAnswer(t, card, folder)
	wrapped, err := userrequest.ReadWrappedCertificate(location)
	if err != nil {
		t.Fatal(err)
	}
	// The attestation of a later request for the same key.
	wrapped.Attestation = card.yubiKey.AttestationFile()
	if err := wrapped.Write(location); err != nil {
		t.Fatal(err)
	}

	run := command(t, card, rightPIN, "import", "--store", t.TempDir(), location)

	if run.status != 1 || !strings.Contains(run.err.String(), "does not open") {
		t.Errorf("status %d: %s", run.status, run.err.String())
	}
}

func authorityAnswer(t *testing.T, card *fakeCard, folder string) string {
	t.Helper()
	return newAuthority(t).sign(t, card, request(t, card, folder))
}

func TestTheStoreIsTheUsersOwn(t *testing.T) {
	t.Setenv("HOME", "/home/alice")
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv(storeVariable, "")
	if got := defaultStore(); got != "/home/alice/.local/share/cayk/user" {
		t.Errorf("with nothing set it is %s", got)
	}
	t.Setenv("XDG_DATA_HOME", "/data")
	if got := defaultStore(); got != "/data/cayk/user" {
		t.Errorf("with XDG_DATA_HOME it is %s", got)
	}
	t.Setenv("XDG_DATA_HOME", "relative")
	if got := defaultStore(); got != "/home/alice/.local/share/cayk/user" {
		t.Errorf("with a relative XDG_DATA_HOME it is %s", got)
	}
	t.Setenv(storeVariable, "/elsewhere")
	if got := defaultStore(); got != "/elsewhere" {
		t.Errorf("with %s it is %s", storeVariable, got)
	}
}

func TestACommandLineThatCannotBeActedOn(t *testing.T) {
	card := newCard(t, elliptic.P256())
	for name, arguments := range map[string][]string{
		"no command":           {},
		"an unknown command":   {"generate"},
		"import with no file":  {"import"},
		"a comment of 2 lines": {"request", "--comment", "one\ntwo"},
	} {
		t.Run(name, func(t *testing.T) {
			if run := command(t, card, "", arguments...); run.status != 2 {
				t.Errorf("status %d: %s", run.status, run.err.String())
			}
		})
	}
}

// keep saves a certificate for a made-up key in store under name, as
// import would, lasting until the given time, or without end when that
// is zero.
func keep(t *testing.T, store, name string, until time.Time) {
	t.Helper()
	keepFor(t, store, name, until, newCard(t, elliptic.P256()))
}

// keepFor is keep for the key of a made-up YubiKey.
func keepFor(t *testing.T, store, name string, until time.Time, card *fakeCard) {
	t.Helper()
	key, _ := ssh.NewPublicKey(card.yubiKey.Key.Public())
	certificate := &ssh.Certificate{
		Key: key, Serial: 9, CertType: ssh.UserCert, KeyId: "alice@example.com",
		ValidPrincipals: []string{"alice", "admin"}, ValidBefore: ssh.CertTimeInfinity,
	}
	if !until.IsZero() {
		certificate.ValidBefore = uint64(until.Unix())
	}
	if err := certificate.SignCert(rand.Reader, newAuthority(t).signer); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(store, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store, name+"-cert.pub"), ssh.MarshalAuthorizedKey(certificate), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store, name+".pub"), ssh.MarshalAuthorizedKey(key), 0o644); err != nil {
		t.Fatal(err)
	}
}

// keepKeyAlone keeps a new key's public key under a name, as cayk user
// public-key does, and no certificate.
func keepKeyAlone(t *testing.T, store, name string) *fakeCard {
	t.Helper()
	card := newCard(t, elliptic.P256())
	key, _ := ssh.NewPublicKey(card.yubiKey.Key.Public())
	if err := os.MkdirAll(store, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store, name+".pub"), ssh.MarshalAuthorizedKey(key), 0o644); err != nil {
		t.Fatal(err)
	}
	return card
}

// directives are the lines of ssh's configuration that are not
// comments or empty.
func directives(output string) []string {
	var lines []string
	for _, line := range strings.Split(output, "\n") {
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	return lines
}

func TestConfigPrintsTheCertificatesAsSSHConfiguration(t *testing.T) {
	store := filepath.Join(t.TempDir(), "a store")
	keep(t, store, "yubikey-22222222-9A", time.Now().Add(time.Hour))
	keep(t, store, "yubikey-11111111-9A", time.Time{})
	keep(t, store, "yubikey-33333333-9A", time.Now().Add(-time.Hour))
	// A key with no certificate yet.
	keepKeyAlone(t, store, "yubikey-44444444-9A")

	run := command(t, nil, "", "config", "--store", store)

	if run.status != 0 {
		t.Fatalf("status %d: %s", run.status, run.err.String())
	}
	// The agent, then each key in the order of their names, with its
	// certificate when it has one that is valid, and a path that has
	// a space in it in quotes. Everything else is a comment.
	want := []string{
		`IdentityAgent "` + filepath.Join(store, "agent.sock") + `"`,
		`IdentityFile "` + filepath.Join(store, "yubikey-11111111-9A.pub") + `"`,
		`CertificateFile "` + filepath.Join(store, "yubikey-11111111-9A-cert.pub") + `"`,
		`IdentityFile "` + filepath.Join(store, "yubikey-22222222-9A.pub") + `"`,
		`CertificateFile "` + filepath.Join(store, "yubikey-22222222-9A-cert.pub") + `"`,
		`IdentityFile "` + filepath.Join(store, "yubikey-33333333-9A.pub") + `"`,
		`IdentityFile "` + filepath.Join(store, "yubikey-44444444-9A.pub") + `"`,
	}
	if got := directives(run.out.String()); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("the directives are %q", got)
	}
	for _, want := range []string{
		"# yubikey-11111111-9A\n", "#   Identity: alice@example.com, serial 9", "#   Principals: alice, admin",
		"#   Valid: without end", "#   Valid until ", "#   Expired on ",
		`# CertificateFile "` + filepath.Join(store, "yubikey-33333333-9A-cert.pub") + `"`,
		"#   Certificate: none yet, so the key is offered alone",
	} {
		if !strings.Contains(run.out.String(), want) {
			t.Errorf("the output lacks %q: %s", want, run.out.String())
		}
	}
}

func TestConfigWithNothingKeptIsOnlyComments(t *testing.T) {
	run := command(t, nil, "", "config", "--store", filepath.Join(t.TempDir(), "none"))

	if run.status != 0 || len(directives(run.out.String())) != 0 || !strings.Contains(run.out.String(), "# There are none.") {
		t.Errorf("status %d: %s%s", run.status, run.out.String(), run.err.String())
	}
}

func TestConfigLeavesOutAFileThatIsNotACertificate(t *testing.T) {
	store := t.TempDir()
	keep(t, store, "yubikey-11111111-9A", time.Time{})
	if err := os.WriteFile(filepath.Join(store, "yubikey-22222222-9A-cert.pub"), []byte("not a certificate\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	run := command(t, nil, "", "config", "--store", store)

	if run.status != 1 || !strings.Contains(run.err.String(), "can't be read as what it is named for, and is left out") {
		t.Errorf("status %d: %s", run.status, run.err.String())
	}
	if got := directives(run.out.String()); len(got) != 3 || !strings.Contains(got[2], "yubikey-11111111-9A-cert.pub") {
		t.Errorf("the directives are %q", got)
	}
}

func TestConfigFindsAYubiKeyThatIsConnected(t *testing.T) {
	store := filepath.Join(t.TempDir(), "store")
	card := newCard(t, elliptic.P256())

	run := command(t, card, "", "config", "--store", store)

	want := []string{"IdentityAgent " + filepath.Join(store, "agent.sock"), "IdentityFile " + filepath.Join(store, requestName9A+".pub")}
	if got := directives(run.out.String()); run.status != 0 || strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("status %d, and the directives are %q: %s", run.status, got, run.err.String())
	}
	// What it found is said apart from ssh's configuration.
	if !strings.Contains(run.err.String(), "Found YubiKey 12345678") || strings.Contains(run.out.String(), "Found") {
		t.Errorf("it said %q", run.err.String())
	}

	// One with no key to offer is configured nothing for.
	card.noKey = true
	run = command(t, card, "", "config", "--store", filepath.Join(t.TempDir(), "store"))
	if run.status != 0 || len(directives(run.out.String())) != 0 || !strings.Contains(run.err.String(), "YubiKey 12345678 is not offered") {
		t.Errorf("status %d: %s%s", run.status, run.out.String(), run.err.String())
	}
}

func TestConfigNamesTheSocketItIsGiven(t *testing.T) {
	store := t.TempDir()
	keepKeyAlone(t, store, "yubikey-11111111-9A")

	run := command(t, nil, "", "config", "--store", store, "--socket", "/run/user/1000/a socket")

	if got := directives(run.out.String()); run.status != 0 || len(got) != 2 || got[0] != `IdentityAgent "/run/user/1000/a socket"` {
		t.Errorf("status %d, and the directives are %q", run.status, got)
	}
}

func TestConfigDoesNotOfferACertificateForAnotherKey(t *testing.T) {
	store := t.TempDir()
	keep(t, store, "yubikey-11111111-9A", time.Time{})
	// The YubiKey has made a new key since, which was kept.
	keepKeyAlone(t, store, "yubikey-11111111-9A")

	run := command(t, nil, "", "config", "--store", store)

	want := "IdentityFile " + filepath.Join(store, "yubikey-11111111-9A.pub")
	if got := directives(run.out.String()); run.status != 0 || len(got) != 2 || got[1] != want {
		t.Errorf("status %d, and the directives are %q", run.status, got)
	}
	if !strings.Contains(run.out.String(), "#   Certificate: for another key than this one") {
		t.Errorf("nothing said whose the certificate is: %s", run.out.String())
	}
}

func TestPublicKeyAndRequestKeepTheKeyForTheAgent(t *testing.T) {
	for _, name := range []string{"public-key", "request"} {
		t.Run(name, func(t *testing.T) {
			folder, store := t.TempDir(), filepath.Join(t.TempDir(), "store")
			card := newCard(t, elliptic.P256())
			arguments := []string{name, "--store", store, "--comment", "a comment"}
			if name == "request" {
				arguments = append(arguments, "--output", filepath.Join(folder, "request.zip"))
			}
			if run := command(t, card, "", arguments...); run.status != 0 {
				t.Fatal(run.err.String())
			}
			key, _ := ssh.NewPublicKey(card.yubiKey.Key.Public())
			kept, err := os.ReadFile(filepath.Join(store, requestName9A+".pub"))
			if err != nil || string(kept) != string(publicKeyLine(key, "a comment")) {
				t.Errorf("it kept %q: %v", kept, err)
			}
			if info, err := os.Stat(store); err != nil || info.Mode().Perm() != 0o700 {
				t.Errorf("the store is not its user's alone: %v", err)
			}

			run := command(t, nil, "", "config", "--store", store)
			want := []string{"IdentityAgent " + filepath.Join(store, "agent.sock"), "IdentityFile " + filepath.Join(store, requestName9A+".pub")}
			if got := directives(run.out.String()); run.status != 0 || strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("status %d, and the directives are %q", run.status, got)
			}
		})
	}
	t.Run("public-key prints the key when it can't be kept", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "a file")
		os.WriteFile(file, nil, 0o600)
		run := command(t, newCard(t, elliptic.P256()), "", "public-key", "--store", filepath.Join(file, "store"))
		if run.status != 1 || !strings.HasPrefix(run.out.String(), "ecdsa-sha2-nistp256 ") || !strings.Contains(run.err.String(), "can't be kept for cayk user agent") {
			t.Errorf("status %d: %q %s", run.status, run.out.String(), run.err.String())
		}
	})
}

func TestConfigPrintsWhatImportKept(t *testing.T) {
	folder, store := t.TempDir(), t.TempDir()
	card := newCard(t, elliptic.P256())
	if run := command(t, card, rightPIN, "import", "--store", store, authorityAnswer(t, card, folder)); run.status != 0 {
		t.Fatal(run.err.String())
	}

	run := command(t, nil, "", "config", "--store", store)

	want := "CertificateFile " + filepath.Join(store, requestName9A+"-cert.pub")
	if got := directives(run.out.String()); run.status != 0 || len(got) != 3 || got[2] != want {
		t.Errorf("status %d, and the directives are %q", run.status, got)
	}
}

func TestListPrintsTheFilesOfTheCertificatesThatAreValid(t *testing.T) {
	store := filepath.Join(t.TempDir(), "a store")
	keep(t, store, "yubikey-22222222-9A", time.Now().Add(time.Hour))
	keep(t, store, "yubikey-11111111-9A", time.Time{})
	keep(t, store, "yubikey-33333333-9A", time.Now().Add(-time.Hour))

	run := command(t, nil, "", "list", "--store", store)

	if run.status != 0 {
		t.Fatalf("status %d: %s", run.status, run.err.String())
	}
	// A path to a line, as it is, and nothing else.
	want := filepath.Join(store, "yubikey-11111111-9A-cert.pub") + "\n" + filepath.Join(store, "yubikey-22222222-9A-cert.pub") + "\n"
	if run.out.String() != want {
		t.Errorf("it printed %q", run.out.String())
	}
	if !strings.Contains(run.err.String(), "yubikey-33333333-9A-cert.pub expired on ") {
		t.Errorf("nothing said the expired one was left out: %s", run.err.String())
	}
}

func TestListWithNothingKeptPrintsNothing(t *testing.T) {
	run := command(t, nil, "", "list", "--store", filepath.Join(t.TempDir(), "none"))

	if run.status != 0 || run.out.Len() != 0 || run.err.Len() != 0 {
		t.Errorf("status %d: %q %q", run.status, run.out.String(), run.err.String())
	}
}

func TestListLeavesOutAFileThatIsNotACertificate(t *testing.T) {
	store := t.TempDir()
	keep(t, store, "yubikey-11111111-9A", time.Time{})
	if err := os.WriteFile(filepath.Join(store, "yubikey-22222222-9A-cert.pub"), []byte("not a certificate\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	run := command(t, nil, "", "list", "--store", store)

	if run.status != 1 || !strings.Contains(run.err.String(), "is not a certificate, and is left out") {
		t.Errorf("status %d: %s", run.status, run.err.String())
	}
	if want := filepath.Join(store, "yubikey-11111111-9A-cert.pub") + "\n"; run.out.String() != want {
		t.Errorf("it printed %q", run.out.String())
	}
}
