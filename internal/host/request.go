package host

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"regexp"

	"github.com/google/go-tpm/tpm2"
	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/certs"
	"github.com/ddz/cayk/internal/cli"
	"github.com/ddz/cayk/internal/hostrequest"
	"github.com/ddz/cayk/internal/tpmkey"
)

// A host's name is part of the request's file names, so it is one that
// is safe there.
var hostName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

func (program program) request(arguments []string) error {
	flags := program.flags("request", "[options]")
	store := storeFlag(flags)
	name := flags.String("name", "", "the host's `name` in the request (default: the host name)")
	output := flags.String("output", "", "the `file` to save the request as (default: host-<name>.zip)")
	certificateFile := flags.String("ek-cert", "", "the endorsement key's certificate, a PEM or DER `file` from the TPM's maker, when the TPM does not hold it")
	if err := cli.Parse(flags, arguments, 0, "no arguments"); err != nil {
		return err
	}
	stored, err := store.key()
	if err != nil {
		return err
	}
	if *name == "" {
		if *name, err = program.hostname(); err != nil {
			return fmt.Errorf("the host's name can't be told, so --name must give it: %v", err)
		}
	}
	if !hostName.MatchString(*name) {
		return cli.Usagef("%q can't be a host's name in a request, which is letters, digits, dots, dashes and underscores", *name)
	}
	requestName := "host-" + *name
	if *output == "" {
		*output = requestName + ".zip"
	}

	// A certificate that was given says which endorsement key it is
	// for. Without one, it is the key the TPM holds a certificate
	// for.
	var kind *endorsementKind
	var certificates []*x509.Certificate
	if *certificateFile != "" {
		if certificates, err = readCertificates(*certificateFile); err != nil {
			return fmt.Errorf("%s: %v", *certificateFile, err)
		}
		public, err := hostrequest.EndorsementKey(certificates[0])
		if err != nil {
			return fmt.Errorf("%s: %v", *certificateFile, err)
		}
		kind = eccEndorsement
		if public.Type == rsaEndorsement.template.Type {
			kind = rsaEndorsement
		}
	}

	tpm, err := program.tpm()
	if err != nil {
		return err
	}
	defer tpm.Close()
	if kind == nil {
		var held *x509.Certificate
		if kind, held, err = heldEndorsement(tpm); err != nil {
			return err
		}
		certificates = []*x509.Certificate{held}
	}
	// A TPM has room for few keys at once, so the endorsement key,
	// which a request only names, is let go before the others are
	// loaded.
	endorsement, err := endorsementKey(tpm, kind)
	if err != nil {
		return err
	}
	endorsement.Flush(tpm)
	// The authority wraps the host's certificate for the key in
	// this one, so that must be the key this TPM makes again when
	// the wrapped certificate comes.
	if !hostrequest.SameKey(certificates[0], endorsement.Public) {
		return fmt.Errorf("the endorsement key's certificate is for another key than the %s endorsement key this TPM makes from the standard template", kind.description)
	}
	fingerprint, err := hostrequest.PublicFingerprint(endorsement.Public)
	if err != nil {
		return err
	}

	hostKey, err := tpmkey.Load(tpm, stored)
	if err != nil {
		return err
	}
	defer hostKey.Flush(tpm)
	attestation, err := attestationKey(tpm)
	if err != nil {
		return err
	}
	defer attestation.Flush(tpm)

	sshKey, err := hostrequest.SSHPublicKey(hostKey.Public)
	if err != nil {
		return fmt.Errorf("the host key is of a kind SSH can't use: %v", err)
	}
	// One line, as ssh-keygen writes it, with the host's name as
	// its comment.
	publicKey := append(bytes.TrimSuffix(ssh.MarshalAuthorizedKey(sshKey), []byte("\n")), []byte(" "+*name+"\n")...)
	certification, err := certify(tpm, hostKey, attestation, hostrequest.QualifyingData(publicKey))
	if err != nil {
		return err
	}

	var chain bytes.Buffer
	for _, certificate := range certificates {
		pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})
	}
	request := &hostrequest.Request{
		Name:          requestName,
		PublicKey:     publicKey,
		Endorsement:   chain.Bytes(),
		Key:           tpm2.Marshal(tpm2.New2B(*stored.Public)),
		Attestation:   tpm2.Marshal(tpm2.New2B(*attestation.Public)),
		Certification: certification,
	}
	if err := request.Write(*output); err != nil {
		return fmt.Errorf("the request can't be saved: %v", err)
	}

	fmt.Fprintf(program.out, "Request for %s\n", *name)
	fmt.Fprintf(program.out, "  Host key: %s %s\n", sshKey.Type(), ssh.FingerprintSHA256(sshKey))
	fmt.Fprintf(program.out, "  Endorsement key: %s %s\n", kind.description, fingerprint)
	fmt.Fprintf(program.out, "  Endorsement certificate: serial %s, from %s\n", certificates[0].SerialNumber.Text(16), certificates[0].Issuer)
	fmt.Fprintf(program.out, "Saved. The request is %s\n", *output)
	return nil
}

// readCertificates reads a file of certificates in PEM, or of one in
// DER.
func readCertificates(path string) ([]*x509.Certificate, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if certificate, err := x509.ParseCertificate(contents); err == nil {
		return []*x509.Certificate{certificate}, nil
	}
	return certs.Parse(contents)
}
