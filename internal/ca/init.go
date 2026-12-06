package ca

import (
	"bufio"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	"crypto/rand"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/cli"
)

// A card is what cayk ca init does to a YubiKey's PIV application,
// which *piv.YubiKey is.
type card interface {
	Reset() error
	SetManagementKey(oldKey, newKey []byte) error
	SetMetadata(key []byte, metadata *piv.Metadata) error
	SetPIN(oldPIN, newPIN string) error
	SetPUK(oldPUK, newPUK string) error
	GenerateKey(key []byte, slot piv.Slot, options piv.Key) (crypto.PublicKey, error)
	Attest(slot piv.Slot) (*x509.Certificate, error)
	AttestationCertificate() (*x509.Certificate, error)
	SetCertificate(key []byte, slot piv.Slot, certificate *x509.Certificate) error
	Close() error
}

// The authority's key: P-384, asking for the PIN and a touch for every
// signature. That is the strongest curve a YubiKey's PIV application
// has an ECDSA key on, and every YubiKey that can be an authority has
// it: it came with the YubiKey 4, as attestation did, which init
// takes. So there is nothing to ask the YubiKey, where the TPM is
// asked which curves it has.
var authorityKeyOptions = piv.Key{
	Algorithm:   piv.AlgorithmEC384,
	PINPolicy:   piv.PINPolicyAlways,
	TouchPolicy: piv.TouchPolicyAlways,
}

// A management key is 24 bytes whether it is the AES-192 of firmware
// 5.4 and later or the Triple DES of the firmware before it.
const managementKeyLength = 24

const (
	pinDigits = 6
	pukDigits = 8
)

// digits is that many random decimal digits, each as likely as another.
func digits(random io.Reader, count int) (string, error) {
	text := make([]byte, count)
	for index := range text {
		digit, err := rand.Int(random, big.NewInt(10))
		if err != nil {
			return "", err
		}
		text[index] = '0' + byte(digit.Int64())
	}
	return string(text), nil
}

func (program program) init(arguments []string) error {
	flags := program.flags("init", "[options]")
	device := flags.Uint("device", 0, "the serial `number` of the YubiKey to make the authority's, when several are connected")
	store := storeFlag(flags)
	inTPM := tpmFlag(flags)
	if err := cli.Parse(flags, arguments, 0, "no arguments"); err != nil {
		return err
	}
	if *inTPM {
		return program.initTPM(*store)
	}
	card, serial, err := program.openCard(uint32(*device))
	if err != nil {
		return err
	}
	defer card.Close()
	folder := filepath.Join(*store, fmt.Sprint(serial))

	// Everything that is asked and every secret that is shown goes
	// by the terminal, not by output that may be kept.
	terminal, err := program.terminal()
	if err != nil {
		return errors.New("init needs a terminal, to ask before it erases and to show the new PIN")
	}
	defer terminal.Close()
	fmt.Fprintf(terminal, `This makes YubiKey %[1]d a certificate authority.

It ERASES the PIV application on YubiKey %[1]d: every PIV key and
certificate on it, and its PIN, PUK and management key. That can't be
undone. The YubiKey's other applications are not touched.

Type the YubiKey's serial number to go on: `, serial)
	answer, err := bufio.NewReader(terminal).ReadString('\n')
	if err != nil && answer == "" {
		return errors.New("nothing was typed, so nothing was erased")
	}
	if strings.TrimSpace(answer) != fmt.Sprint(serial) {
		return fmt.Errorf("that is not %d, so nothing was erased", serial)
	}

	if err := prepare(folder); err != nil {
		return fmt.Errorf("%v\nNothing was erased", err)
	}

	managementKey := make([]byte, managementKeyLength)
	if _, err := io.ReadFull(program.random, managementKey); err != nil {
		return err
	}
	pin, err := digits(program.random, pinDigits)
	if err != nil {
		return err
	}
	puk, err := digits(program.random, pukDigits)
	if err != nil {
		return err
	}

	// From here the YubiKey is changed. A step that fails leaves it
	// part made, and running init again starts over.
	step := func(what string, err error) error {
		if err == nil {
			return nil
		}
		return fmt.Errorf("%s: %v\nYubiKey %d was erased and is not yet an authority: run init again", what, err, serial)
	}
	if err := step("the PIV application was not reset", card.Reset()); err != nil {
		return err
	}
	if err := step("the management key was not set", card.SetManagementKey(piv.DefaultManagementKey, managementKey)); err != nil {
		return err
	}
	// As ykman's --protect does: the key is in the object that is
	// read only once the PIN is given, so whoever has the PIN can
	// manage the YubiKey, and nobody need keep the key.
	if err := step("the management key was not stored", card.SetMetadata(managementKey, &piv.Metadata{ManagementKey: &managementKey})); err != nil {
		return err
	}
	if err := step("the PIN was not set", card.SetPIN(piv.DefaultPIN, pin)); err != nil {
		return err
	}
	if err := step("the PUK was not set", card.SetPUK(piv.DefaultPUK, puk)); err != nil {
		return err
	}
	public, err := card.GenerateKey(managementKey, authoritySlot, authorityKeyOptions)
	if err := step("the key was not generated", err); err != nil {
		return err
	}
	attestation, err := card.Attest(authoritySlot)
	if err := step("the key was not attested", err); err != nil {
		return err
	}
	attester, err := card.AttestationCertificate()
	if err := step("the certificate that signs attestations was not read", err); err != nil {
		return err
	}
	// The attestation also goes in the slot, where a YubiKey 4,
	// which can't be asked for a slot's public key, has it read
	// from.
	if err := step("the attestation was not stored in the slot", card.SetCertificate(managementKey, authoritySlot, attestation)); err != nil {
		return err
	}

	// The attestation as a certificate request has it: the key's,
	// then the one that signed it.
	var contents []byte
	for _, certificate := range []*x509.Certificate{attestation, attester} {
		contents = append(contents, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})...)
	}
	saved := filepath.Join(folder, attestationName)
	saveError := os.WriteFile(saved, contents, 0o644)

	key, err := ssh.NewPublicKey(public)
	if err != nil {
		return err
	}
	name := fmt.Sprintf("YubiKey %d, slot %s", serial, authoritySlotName)
	fmt.Fprintf(terminal, `
YubiKey %d is a certificate authority. Write these down now: they are
not shown again, and are kept nowhere but on the YubiKey.

  PIN: %s
  PUK: %s

The PIN is asked for, with a touch, for every certificate. The PUK
sets a new PIN after three wrong ones. The management key is random
and stored on the YubiKey, where the PIN unlocks it.

`, serial, pin, puk)
	fmt.Fprintf(program.out, "Authority: %s %s (%s)\n", key.Type(), ssh.FingerprintSHA256(key), name)
	if saveError != nil {
		return fmt.Errorf("the YubiKey is an authority, but its attestation was not saved to %s: %v", saved, saveError)
	}
	fmt.Fprintf(program.out, "Attestation: %s\n", saved)
	line := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(key)), "\n")
	fmt.Fprintf(program.out, "%s Cayk CA (%s)\n", line, name)
	return nil
}
