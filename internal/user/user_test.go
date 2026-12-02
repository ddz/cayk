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
	"os"
	"path/filepath"
	"strings"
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
	// prompts counts how often the PIN was asked for.
	prompts int
	closed  bool
}

func (card *fakeCard) Attest(slot piv.Slot) (*x509.Certificate, error) {
	if slot != piv.SlotAuthentication {
		return nil, errors.New("the wrong slot")
	}
	if card.noKey {
		return nil, errors.New("smart card error 6a80: incorrect parameter in command data field")
	}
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
	card.closed = true
	return nil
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
	run := &run{}
	program := program{
		out: &run.out,
		err: &run.err,
		openCard: func(serial uint32) (card, uint32, error) {
			if serial != 0 && serial != userrequesttest.Serial {
				return nil, 0, errors.New("that YubiKey is not connected")
			}
			return yubiKey, userrequesttest.Serial, nil
		},
		askPIN: func(uint32) (string, error) { return pin, nil },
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
