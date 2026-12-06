package user

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"errors"
	"fmt"
	"math"
	"os"
	"strings"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/cli"
	"github.com/ddz/cayk/internal/pivkey"
	"github.com/ddz/cayk/internal/userrequest"
)

func (program program) importCertificate(arguments []string) error {
	flags := program.flags("import", "[options] yubikey-<serial>-9A-cert.zip")
	device := flags.Uint("device", 0, "the serial `number` of the YubiKey (default: the one the wrapped certificate names)")
	store := storeFlag(flags)
	authorityFile := flags.String("authority", "", "the authority's public key `file`, when the certificate must be signed by that key")
	inTPM := tpmFlag(flags)
	if err := cli.Parse(flags, arguments, 1, "a wrapped certificate"); err != nil {
		return err
	}
	location := flags.Arg(0)
	if *inTPM {
		if err := noYubiKey(*device); err != nil {
			return err
		}
	}

	var authority ssh.PublicKey
	if *authorityFile != "" {
		var err error
		if authority, err = readPublicKey(*authorityFile); err != nil {
			return fmt.Errorf("the authority's public key can't be read: %v", err)
		}
	}
	if *inTPM {
		return program.importTPM(store, authority, location)
	}
	wrapped, err := userrequest.ReadWrappedCertificate(location)
	if err != nil {
		return err
	}
	// The attestation that came back with the certificate says which
	// YubiKey it was wrapped for. Nothing here rests on its word: a
	// YubiKey with another key opens nothing.
	named, err := userrequest.ReadAttestation(wrapped.Attestation)
	if err != nil {
		return fmt.Errorf("%s: %v", location, err)
	}
	if *device == 0 {
		if named.YubiKeySerial > math.MaxUint32 {
			return fmt.Errorf("%s names a YubiKey with a serial number no YubiKey has", location)
		}
		*device = uint(named.YubiKeySerial)
	}

	card, serial, err := program.open(uint32(*device))
	if err != nil {
		return err
	}
	defer card.Close()
	// What is in the slot now, and what a use of it asks for.
	_, attested, err := attest(card, serial)
	if err != nil {
		return err
	}
	key, err := ssh.NewPublicKey(attested.Key)
	if err != nil {
		return fmt.Errorf("the key in slot %s of YubiKey %d is of a type SSH has no encoding for: %v", keySlotName, serial, err)
	}
	if requested, err := ssh.NewPublicKey(named.Key); err != nil || !bytes.Equal(requested.Marshal(), key.Marshal()) {
		return fmt.Errorf("%s was wrapped for another key than the one now in slot %s of YubiKey %d, which can't open it", location, keySlotName, serial)
	}

	private, err := privateKey(card, serial, attested, program.askPIN)
	if err != nil {
		return err
	}
	exchanger, exchanges := private.(interface {
		ECDH(*ecdh.PublicKey) ([]byte, error)
	})
	if !exchanges {
		return fmt.Errorf("the key in slot %s of YubiKey %d does no key agreement, which opening a certificate takes", keySlotName, serial)
	}
	if attested.PINPolicy != 1 || attested.TouchPolicy != 1 {
		fmt.Fprintln(program.err, "Enter the YubiKey's PIN if it is asked for, and touch the YubiKey if it blinks.")
	}
	// The YubiKey's own error says more than HPKE's, which is only
	// that the certificate did not open.
	var refusal error
	contents, err := userrequest.Open(wrapped, attested.Key, func(peer *ecdh.PublicKey) ([]byte, error) {
		shared, err := exchanger.ECDH(peer)
		if err != nil {
			refusal = err
		}
		return shared, err
	})
	if refusal != nil {
		return fmt.Errorf("YubiKey %d did not use its key: %v", serial, pivkey.DescribeError(refusal))
	}
	if err != nil {
		return fmt.Errorf("%s: the certificate does not open with the key in slot %s of YubiKey %d: it was changed, or wrapped for another request", location, keySlotName, serial)
	}

	certificate, comment, err := userCertificate(contents, key, authority, "in slot "+keySlotName)
	if err != nil {
		return fmt.Errorf("%s: the certificate is refused: %v", location, err)
	}
	name := requestName(serial)
	publicKey := ssh.MarshalAuthorizedKey(key)
	if comment != "" {
		publicKey = publicKeyLine(key, comment)
	}
	if err := store.save(name, publicKey, contents); err != nil {
		return fmt.Errorf("the certificate can't be saved: %v", err)
	}

	fmt.Fprintln(program.out, "Certificate")
	fmt.Fprintf(program.out, "  Public key: %s %s\n", key.Type(), ssh.FingerprintSHA256(key))
	fmt.Fprintf(program.out, "  Authority: %s %s\n", certificate.SignatureKey.Type(), ssh.FingerprintSHA256(certificate.SignatureKey))
	fmt.Fprintf(program.out, "  Identity: %s, serial %d\n", certificate.KeyId, certificate.Serial)
	fmt.Fprintf(program.out, "  Principals: %s\n", strings.Join(certificate.ValidPrincipals, ", "))
	fmt.Fprintf(program.out, "Saved. The certificate is %s\n", store.certificateFile(name))
	fmt.Fprintln(program.out, "ssh offers it with the YubiKey's key once its configuration names it, as cayk user config prints for every certificate kept:")
	fmt.Fprintf(program.out, "  %s\n", certificateFileLine(store.certificateFile(name)))
	return nil
}

func readPublicKey(path string) (ssh.PublicKey, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey(contents)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	return key, nil
}

// userCertificate reads what was wrapped and checks that it is what ssh
// should offer: a user's certificate for the key, signed, valid now,
// and by the authority when one was named. It returns the comment the
// certificate's file ends with, too. where says where the key is, for
// what is said of a certificate for another.
func userCertificate(contents []byte, key, authority ssh.PublicKey, where string) (*ssh.Certificate, string, error) {
	parsed, comment, _, rest, err := ssh.ParseAuthorizedKey(contents)
	if err != nil {
		return nil, "", fmt.Errorf("it can't be read: %v", err)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, "", errors.New("it is more than one certificate")
	}
	certificate, isCertificate := parsed.(*ssh.Certificate)
	if !isCertificate {
		return nil, "", errors.New("it is a public key, not a certificate")
	}
	if certificate.CertType != ssh.UserCert {
		return nil, "", errors.New("it is a host's certificate, not a user's")
	}
	if !bytes.Equal(certificate.Key.Marshal(), key.Marshal()) {
		return nil, "", fmt.Errorf("it is for another key than the one %s", where)
	}
	if authority != nil && !bytes.Equal(certificate.SignatureKey.Marshal(), authority.Marshal()) {
		return nil, "", fmt.Errorf("it was signed by %s, not by the authority", ssh.FingerprintSHA256(certificate.SignatureKey))
	}
	if len(certificate.ValidPrincipals) == 0 {
		return nil, "", errors.New("it names no principals")
	}
	// CheckCert verifies the signature, and that the certificate is
	// valid now.
	if err := new(ssh.CertChecker).CheckCert(certificate.ValidPrincipals[0], certificate); err != nil {
		return nil, "", err
	}
	return certificate, comment, nil
}

// privateKey is the key in slot 9A as the YubiKey uses it, which asks
// for the PIN with ask when the slot's policy has a use of the key ask
// for one.
func privateKey(card card, serial uint32, attested *userrequest.Attested, ask func(uint32) (string, error)) (crypto.PrivateKey, error) {
	pinPolicy := piv.PINPolicyAlways
	switch attested.PINPolicy {
	case 1:
		pinPolicy = piv.PINPolicyNever
	case 2:
		pinPolicy = piv.PINPolicyOnce
	}
	private, err := card.PrivateKey(keySlot, attested.Key, piv.KeyAuth{
		PINPrompt: func() (string, error) { return ask(serial) },
		PINPolicy: pinPolicy,
	})
	if err != nil {
		return nil, fmt.Errorf("the key in slot %s of YubiKey %d can't be used: %v", keySlotName, serial, err)
	}
	return private, nil
}
