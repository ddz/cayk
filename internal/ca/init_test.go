package ca

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/certs"
)

// A made-up YubiKey that records what init did to it. Nothing in these
// tests reaches a real one.
type fakeCard struct {
	t     *testing.T
	calls []string
	// failAt is a call that fails.
	failAt string

	managementKey []byte
	stored        []byte
	pin, puk      string
	options       piv.Key
	slot          piv.Slot
	key           *ecdsa.PrivateKey
	inSlot        *x509.Certificate
	closed        bool
}

func (card *fakeCard) call(name string) error {
	card.calls = append(card.calls, name)
	if name == card.failAt {
		return errors.New("the card said no")
	}
	return nil
}

func (card *fakeCard) Reset() error {
	card.managementKey, card.pin, card.puk = piv.DefaultManagementKey, piv.DefaultPIN, piv.DefaultPUK
	return card.call("reset")
}

func (card *fakeCard) SetManagementKey(oldKey, newKey []byte) error {
	if !bytes.Equal(oldKey, card.managementKey) {
		return errors.New("that is not the management key")
	}
	card.managementKey = append([]byte{}, newKey...)
	return card.call("management key")
}

func (card *fakeCard) authenticated(key []byte) error {
	if !bytes.Equal(key, card.managementKey) {
		return errors.New("that is not the management key")
	}
	return nil
}

func (card *fakeCard) SetMetadata(key []byte, metadata *piv.Metadata) error {
	if err := card.authenticated(key); err != nil {
		return err
	}
	card.stored = append([]byte{}, *metadata.ManagementKey...)
	return card.call("metadata")
}

func (card *fakeCard) SetPIN(oldPIN, newPIN string) error {
	if oldPIN != card.pin {
		return errors.New("that is not the PIN")
	}
	card.pin = newPIN
	return card.call("PIN")
}

func (card *fakeCard) SetPUK(oldPUK, newPUK string) error {
	if oldPUK != card.puk {
		return errors.New("that is not the PUK")
	}
	card.puk = newPUK
	return card.call("PUK")
}

func (card *fakeCard) GenerateKey(key []byte, slot piv.Slot, options piv.Key) (crypto.PublicKey, error) {
	if err := card.authenticated(key); err != nil {
		return nil, err
	}
	var err error
	if card.key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader); err != nil {
		card.t.Fatal(err)
	}
	card.slot, card.options = slot, options
	return card.key.Public(), card.call("generate")
}

func (card *fakeCard) certificate(name string, public crypto.PublicKey, signer crypto.Signer) *x509.Certificate {
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, signer)
	if err != nil {
		card.t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		card.t.Fatal(err)
	}
	return certificate
}

func (card *fakeCard) Attest(slot piv.Slot) (*x509.Certificate, error) {
	if card.key == nil || slot != card.slot {
		return nil, errors.New("the slot holds no key")
	}
	return card.certificate("YubiKey PIV Attestation 9c", card.key.Public(), card.key), card.call("attest")
}

func (card *fakeCard) AttestationCertificate() (*x509.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		card.t.Fatal(err)
	}
	return card.certificate("Yubico PIV Attestation", key.Public(), key), card.call("attester")
}

func (card *fakeCard) SetCertificate(key []byte, slot piv.Slot, certificate *x509.Certificate) error {
	if err := card.authenticated(key); err != nil {
		return err
	}
	card.inSlot = certificate
	return card.call("certificate")
}

func (card *fakeCard) Close() error {
	card.closed = true
	return nil
}

// A terminal that types an answer and keeps what it is shown.
type fakeTerminal struct {
	io.Reader
	shown bytes.Buffer
}

func (terminal *fakeTerminal) Write(written []byte) (int, error) {
	return terminal.shown.Write(written)
}
func (terminal *fakeTerminal) Close() error { return nil }

// initialize runs cayk ca init on a made-up YubiKey 87654321 with an
// answer typed at the terminal.
func initialize(t *testing.T, yubiKey *fakeCard, typed string) (*run, *fakeTerminal, string) {
	t.Helper()
	data := t.TempDir()
	t.Setenv("CAYK_CA_STORE", data)
	yubiKey.t = t
	terminal := &fakeTerminal{Reader: strings.NewReader(typed)}
	run := &run{}
	program := run.program(t, authorityKey(t))
	program.openCard = func(uint32) (card, uint32, error) { return yubiKey, 87654321, nil }
	program.terminal = func() (io.ReadWriteCloser, error) { return terminal, nil }
	run.status = program.run([]string{"init"})
	return run, terminal, data
}

func TestInitMakesAYubiKeyAnAuthority(t *testing.T) {
	card := &fakeCard{}

	run, terminal, data := initialize(t, card, "87654321\n")

	if run.status != 0 {
		t.Fatalf("status %d: %s", run.status, run.err.String())
	}
	want := "reset, management key, metadata, PIN, PUK, generate, attest, attester, certificate"
	if got := strings.Join(card.calls, ", "); got != want || !card.closed {
		t.Errorf("the card was asked to: %s (closed: %v)", got, card.closed)
	}
	// A key in slot 9C that wants the PIN and a touch every time.
	if card.slot != piv.SlotSignature || card.options.Algorithm != piv.AlgorithmEC384 ||
		card.options.PINPolicy != piv.PINPolicyAlways || card.options.TouchPolicy != piv.TouchPolicyAlways {
		t.Errorf("the key is in slot %v with %+v", card.slot, card.options)
	}
	// A management key of its own, which the YubiKey keeps behind
	// the PIN.
	if len(card.managementKey) != 24 || bytes.Equal(card.managementKey, piv.DefaultManagementKey) ||
		bytes.Equal(card.managementKey, make([]byte, 24)) || !bytes.Equal(card.stored, card.managementKey) {
		t.Errorf("the management key is %x and the stored one %x", card.managementKey, card.stored)
	}
	// A PIN and PUK of its own, shown at the terminal and nowhere
	// else.
	if !regexp.MustCompile(`^\d{6}$`).MatchString(card.pin) || !regexp.MustCompile(`^\d{8}$`).MatchString(card.puk) ||
		card.pin == piv.DefaultPIN || card.puk == piv.DefaultPUK {
		t.Errorf("the PIN and PUK are not random digits of the right length")
	}
	shown := terminal.shown.String()
	if !strings.Contains(shown, "PIN: "+card.pin+"\n") || !strings.Contains(shown, "PUK: "+card.puk+"\n") {
		t.Error("the terminal was not shown the PIN and PUK")
	}
	for _, kept := range []string{run.out.String(), run.err.String()} {
		if strings.Contains(kept, card.pin) || strings.Contains(kept, card.puk) {
			t.Error("the PIN or PUK is in output that may be kept")
		}
	}
	// The attestation is saved, the key's certificate first, and is
	// in the slot.
	saved := filepath.Join(data, "87654321", "ca-attestation.pem")
	contents, err := os.ReadFile(saved)
	if err != nil {
		t.Fatal(err)
	}
	certificates, err := certs.Parse(contents)
	if err != nil || len(certificates) != 2 || !certificates[0].Equal(card.inSlot) ||
		certificates[1].Subject.CommonName != "Yubico PIV Attestation" {
		t.Errorf("the saved attestation holds %d certificates: %v", len(certificates), err)
	}
	// The public key that sshd is to trust is printed.
	public, _ := ssh.NewPublicKey(card.key.Public())
	line := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(public)), "\n") + " Cayk CA (YubiKey 87654321, slot 9C)"
	for _, want := range []string{line, "Attestation: " + saved, "Authority: ecdsa-sha2-nistp384 "} {
		if !strings.Contains(run.out.String(), want) {
			t.Errorf("the output lacks %q:\n%s", want, run.out.String())
		}
	}
}

func TestInitErasesNothingUnlessTheSerialNumberIsTyped(t *testing.T) {
	for name, typed := range map[string]string{"another number": "12345678\n", "yes": "yes\n", "nothing": ""} {
		card := &fakeCard{}

		run, terminal, data := initialize(t, card, typed)

		if run.status != 1 || len(card.calls) != 0 || !strings.Contains(run.err.String(), "nothing was erased") {
			t.Errorf("%s: status %d, the card was asked to %v: %s", name, run.status, card.calls, run.err.String())
		}
		if !strings.Contains(terminal.shown.String(), "ERASES the PIV application on YubiKey 87654321") {
			t.Errorf("%s: the terminal was shown: %s", name, terminal.shown.String())
		}
		if entries, _ := os.ReadDir(data); len(entries) != 0 {
			t.Errorf("%s: something was saved", name)
		}
	}
}

func TestInitThatFailsPartWaySaysToRunItAgain(t *testing.T) {
	card := &fakeCard{failAt: "generate"}

	run, terminal, data := initialize(t, card, "87654321\n")

	if run.status != 1 || !strings.Contains(run.err.String(), "the key was not generated") ||
		!strings.Contains(run.err.String(), "run init again") {
		t.Errorf("status %d: %s", run.status, run.err.String())
	}
	if strings.Contains(terminal.shown.String(), "PIN: ") {
		t.Error("a PIN was shown for a YubiKey that is not an authority")
	}
	if entries, _ := os.ReadDir(filepath.Join(data, "87654321")); len(entries) != 0 {
		t.Error("an attestation was saved")
	}
}

// The new default store is root's, so a store that can't be written is
// found out before the YubiKey is erased.
func TestInitErasesNothingWhenItCannotKeepTheAttestation(t *testing.T) {
	yubiKey := &fakeCard{t: t}
	blocked := filepath.Join(t.TempDir(), "a file")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CAYK_CA_STORE", blocked)
	terminal := &fakeTerminal{Reader: strings.NewReader("87654321\n")}
	run := &run{}
	program := run.program(t, authorityKey(t))
	program.openCard = func(uint32) (card, uint32, error) { return yubiKey, 87654321, nil }
	program.terminal = func() (io.ReadWriteCloser, error) { return terminal, nil }

	run.status = program.run([]string{"init"})

	if run.status != 1 || len(yubiKey.calls) != 0 || !strings.Contains(run.err.String(), "--store or $CAYK_CA_STORE") || !strings.Contains(run.err.String(), "Nothing was erased") {
		t.Errorf("status %d, the card was asked to %v: %s", run.status, yubiKey.calls, run.err.String())
	}
}

func TestInitNeedsATerminal(t *testing.T) {
	yubiKey := &fakeCard{t: t}
	t.Setenv("CAYK_CA_STORE", t.TempDir())
	run := &run{}
	program := run.program(t, authorityKey(t))
	program.openCard = func(uint32) (card, uint32, error) { return yubiKey, 87654321, nil }
	program.terminal = func() (io.ReadWriteCloser, error) { return nil, errors.New("there is none") }

	run.status = program.run([]string{"init"})

	if run.status != 1 || len(yubiKey.calls) != 0 || !strings.Contains(run.err.String(), "needs a terminal") {
		t.Errorf("status %d, the card was asked to %v: %s", run.status, yubiKey.calls, run.err.String())
	}
}
