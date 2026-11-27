package host

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"regexp"

	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/hostrequest"
)

// A host's name is part of the request's file names, so it is one that
// is safe there.
var hostName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

func (program program) request(arguments []string) error {
	flags := program.flags("request", "--token label --key-label label [options]")
	var source keySource
	flags.StringVar(&source.token, "token", "", "the `label` of the tpm2-pkcs11 token that holds the host key")
	flags.StringVar(&source.label, "key-label", "", "the `label` of the host key in that token")
	flags.StringVar(&source.pinFile, "pin-file", "", "the `file` that holds the token's user PIN, which a token with an empty PIN does not need")
	flags.StringVar(&source.store, "store", "", "the `folder` of the tpm2-pkcs11 store, when it is not where tpm2_ptool looks")
	flags.UintVar(&source.parent, "parent", 0, "the persistent `handle` of the token's primary key, as in 0x81000001, when the export does not tell it")
	name := flags.String("name", "", "the host's `name` in the request (default: the host name)")
	output := flags.String("output", "", "the `file` to save the request as (default: host-<name>.zip)")
	device := flags.String("tpm", defaultTPM, "the TPM's `device`")
	chosen := flags.String("ek", "auto", "the endorsement `key` to use: ecc, rsa, or auto for the one the TPM holds a certificate for")
	certificateFile := flags.String("ek-cert", "", "the endorsement key's certificate, a PEM or DER `file` from the TPM's maker, when the TPM does not hold it")
	if err := parse(flags, arguments, 0, "no arguments"); err != nil {
		return err
	}
	if source.token == "" || source.label == "" {
		flags.Usage()
		return usageError{errors.New("request needs --token and --key-label, which say where the host key is")}
	}
	if *name == "" {
		var err error
		if *name, err = program.hostname(); err != nil {
			return fmt.Errorf("the host's name can't be told, so --name must give it: %v", err)
		}
	}
	if !hostName.MatchString(*name) {
		return usageError{fmt.Errorf("%q can't be a host's name in a request, which is letters, digits, dots, dashes and underscores", *name)}
	}
	requestName := "host-" + *name
	if *output == "" {
		*output = requestName + ".zip"
	}

	// A certificate that was given says which endorsement key it is
	// for.
	var given []*x509.Certificate
	if *certificateFile != "" {
		var err error
		if given, err = readCertificates(*certificateFile); err != nil {
			return fmt.Errorf("%s: %v", *certificateFile, err)
		}
		public, err := hostrequest.EndorsementKey(given[0])
		if err != nil {
			return fmt.Errorf("%s: %v", *certificateFile, err)
		}
		kind := eccEndorsement
		if public.Type == rsaEndorsement.template.Type {
			kind = rsaEndorsement
		}
		if *chosen != "auto" && *chosen != kind.name {
			return usageError{fmt.Errorf("%s is for an %s endorsement key, not the one --ek names", *certificateFile, kind.description)}
		}
		*chosen = kind.name
	}

	exported, err := exportKey(source)
	if err != nil {
		return err
	}
	tpm, err := program.tpm(*device)
	if err != nil {
		return err
	}
	defer tpm.Close()

	kind, err := chooseEndorsement(tpm, *chosen)
	if err != nil {
		return err
	}
	certificates := given
	if certificates == nil {
		if certificates, err = endorsementCertificates(tpm, kind); err != nil {
			return err
		}
	}
	// A TPM has room for few keys at once, so the endorsement key,
	// which a request only names, is let go before the others are
	// loaded.
	endorsement, err := endorsementKey(tpm, kind)
	if err != nil {
		return err
	}
	endorsement.flush(tpm)
	// The authority makes its reply for the key in the certificate,
	// so that must be the key this TPM makes again when the reply
	// comes.
	if !hostrequest.SameKey(certificates[0], endorsement.public) {
		return fmt.Errorf("the endorsement key's certificate is for another key than the %s endorsement key this TPM makes from the standard template", kind.description)
	}
	fingerprint, err := hostrequest.PublicFingerprint(endorsement.public)
	if err != nil {
		return err
	}

	attestation, err := attestationKey(tpm)
	if err != nil {
		return err
	}
	defer attestation.flush(tpm)
	hostKey, err := loadHostKey(tpm, exported)
	if err != nil {
		return err
	}
	defer hostKey.flush(tpm)

	sshKey, err := hostrequest.SSHPublicKey(hostKey.public)
	if err != nil {
		return fmt.Errorf("the host key is of a kind SSH can't use: %v", err)
	}
	// One line, as ssh-keygen writes it, with the host's name as
	// its comment.
	publicKey := append(bytes.TrimSuffix(ssh.MarshalAuthorizedKey(sshKey), []byte("\n")), []byte(" "+*name+"\n")...)
	certification, err := certify(tpm, hostKey, exported.auth, attestation, hostrequest.QualifyingData(publicKey))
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
		Key:           exported.public,
		Attestation:   marshalPublic(attestation),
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
	return hostrequest.ParseCertificates(contents)
}
