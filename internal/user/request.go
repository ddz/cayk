package user

import (
	"bytes"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/cli"
	"github.com/ddz/cayk/internal/userrequest"
)

// attestedKey has the YubiKey attest its key, and returns the
// attestation with the key as SSH has it.
func attestedKey(card card, serial uint32) ([]byte, ssh.PublicKey, error) {
	attestation, attested, err := attest(card, serial)
	if err != nil {
		return nil, nil, err
	}
	// The authority wraps the certificate for this key, which takes
	// one that does ECDH.
	if err := userrequest.CanWrap(attested.Key); err != nil {
		return nil, nil, fmt.Errorf("the key in slot %s of YubiKey %d can't be asked a certificate for: %v", keySlotName, serial, err)
	}
	key, err := ssh.NewPublicKey(attested.Key)
	if err != nil {
		return nil, nil, fmt.Errorf("the key in slot %s of YubiKey %d is of a type SSH has no encoding for: %v", keySlotName, serial, err)
	}
	return attestation, key, nil
}

// publicKeyLine is one line, as ssh-keygen writes it, with a comment.
func publicKeyLine(key ssh.PublicKey, comment string) []byte {
	return append(bytes.TrimSuffix(ssh.MarshalAuthorizedKey(key), []byte("\n")), []byte(" "+comment+"\n")...)
}

// comment is what follows the key in its public key file: what
// --comment gave, or what the Cayk app writes there.
func (program program) comment(given string, serial uint32) (string, error) {
	if given == "" {
		return fmt.Sprintf("Authentication %s (YubiKey %d)", keySlotName, serial), nil
	}
	if strings.ContainsAny(given, "\r\n") {
		return "", cli.Usagef("--comment is one line")
	}
	return given, nil
}

const commentHelp = "the `comment` after the public key, which the certificate's file ends with too (default: Authentication 9A (YubiKey <serial>), or <user>@<host> with --tpm)"

func (program program) publicKey(arguments []string) error {
	flags := program.flags("public-key", "[options]")
	device := deviceFlag(flags)
	store := storeFlag(flags)
	given := flags.String("comment", "", commentHelp)
	inTPM := tpmFlag(flags)
	if err := cli.Parse(flags, arguments, 0, "no arguments"); err != nil {
		return err
	}
	if *inTPM {
		if err := noYubiKey(*device); err != nil {
			return err
		}
		return program.publicKeyTPM(store, *given)
	}
	card, serial, err := program.open(uint32(*device))
	if err != nil {
		return err
	}
	defer card.Close()
	comment, err := program.comment(*given, serial)
	if err != nil {
		return err
	}
	_, key, err := attestedKey(card, serial)
	if err != nil {
		return err
	}
	line := publicKeyLine(key, comment)
	program.out.Write(line)
	// The key is printed whether or not it can be kept.
	return program.keepKey(store, serial, line)
}

// keepKey keeps the public key of a YubiKey's key in the store, where
// cayk user agent offers it from, with a certificate or without.
func (program program) keepKey(store *store, serial uint32, line []byte) error {
	if err := store.saveKey(requestName(serial), line); err != nil {
		return fmt.Errorf("the public key can't be kept for cayk user agent to offer: %v", err)
	}
	return nil
}

func (program program) request(arguments []string) error {
	flags := program.flags("request", "[options]")
	device := deviceFlag(flags)
	store := storeFlag(flags)
	given := flags.String("comment", "", commentHelp)
	output := flags.String("output", "", "the `file` to save the request as (default: yubikey-<serial>-9A.zip, or tpm-<user>-<host>.zip)")
	inTPM := tpmFlag(flags)
	name := flags.String("name", "", "with --tpm, the request's `name`, after tpm- (default: <user>-<host>)")
	certificateFile := flags.String("ek-cert", "", "with --tpm, the endorsement key's certificate, a PEM or DER `file` from the TPM's maker, when the TPM does not hold it")
	if err := cli.Parse(flags, arguments, 0, "no arguments"); err != nil {
		return err
	}
	if *inTPM {
		if err := noYubiKey(*device); err != nil {
			return err
		}
		return program.requestTPM(store, *given, *name, *output, *certificateFile)
	}
	if *name != "" || *certificateFile != "" {
		return cli.Usagef("--name and --ek-cert are for a key in the TPM, which --tpm says it is")
	}
	card, serial, err := program.open(uint32(*device))
	if err != nil {
		return err
	}
	defer card.Close()
	comment, err := program.comment(*given, serial)
	if err != nil {
		return err
	}
	attestation, key, err := attestedKey(card, serial)
	if err != nil {
		return err
	}
	// What the attestation says is the authority's to check. It is
	// read here to say what was asked for.
	attested, err := userrequest.ReadAttestation(attestation)
	if err != nil {
		return err
	}

	request := &userrequest.Files{
		Name:        requestName(serial),
		PublicKey:   publicKeyLine(key, comment),
		Attestation: attestation,
	}
	if *output == "" {
		*output = request.Name + ".zip"
	}
	if err := request.Write(*output); err != nil {
		return fmt.Errorf("the request can't be saved: %v", err)
	}

	fmt.Fprintf(program.out, "Request for the key in slot %s of YubiKey %d\n", keySlotName, serial)
	fmt.Fprintf(program.out, "  Public key: %s %s\n", key.Type(), ssh.FingerprintSHA256(key))
	fmt.Fprintf(program.out, "  Comment: %s\n", comment)
	fmt.Fprintf(program.out, "  PIN policy: %s\n", policyName(pinPolicies, attested.PINPolicy))
	fmt.Fprintf(program.out, "  Touch policy: %s\n", policyName(touchPolicies, attested.TouchPolicy))
	fmt.Fprintf(program.out, "Saved. The request is %s\n", *output)
	if err := program.keepKey(store, serial, request.PublicKey); err != nil {
		return err
	}
	fmt.Fprintf(program.out, "The public key is kept as %s, and cayk user agent offers it, with no certificate until one is imported.\n", store.publicKeyFile(request.Name))
	return nil
}

// Yubico's numbers for a slot's policies.
var (
	pinPolicies   = map[byte]string{1: "never", 2: "once", 3: "always", 4: "match once", 5: "match always"}
	touchPolicies = map[byte]string{1: "never", 2: "always", 3: "cached"}
)

func policyName(names map[byte]string, value byte) string {
	if name, known := names[value]; known {
		return name
	}
	return fmt.Sprintf("unknown (%d)", value)
}
