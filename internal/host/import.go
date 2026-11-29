package host

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/google/go-tpm/tpm2/transport"
	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/cli"
	"github.com/ddz/cayk/internal/hostrequest"
)

func (program program) importCertificate(arguments []string) error {
	flags := program.flags("import", "[options] host-<name>-cert.zip")
	store := storeFlag(flags)
	authorityFile := flags.String("authority", "", "the authority's public key `file`, when the certificate must be signed by that key")
	if err := cli.Parse(flags, arguments, 1, "a wrapped certificate"); err != nil {
		return err
	}
	location := flags.Arg(0)

	stored, err := store.key()
	if err != nil {
		return err
	}
	hostKey, err := stored.SSHKey()
	if err != nil {
		return err
	}
	var authority ssh.PublicKey
	if *authorityFile != "" {
		if authority, err = readPublicKey(*authorityFile); err != nil {
			return fmt.Errorf("the authority's public key can't be read: %v", err)
		}
	}
	wrapped, err := hostrequest.ReadWrappedCertificate(location)
	if err != nil {
		return err
	}
	tpm, err := program.tpm()
	if err != nil {
		return err
	}
	defer tpm.Close()
	contents, err := open(tpm, wrapped)
	if err != nil {
		return fmt.Errorf("%s: %v", location, err)
	}

	certificate, err := hostCertificate(contents, hostKey, authority)
	if err != nil {
		return fmt.Errorf("%s: the certificate is refused: %v", location, err)
	}
	// What is kept is what came: the wrapped certificate's two
	// files, which this TPM opens again whenever it is asked to.
	if err := store.saveCertificate(wrapped); err != nil {
		return fmt.Errorf("the wrapped certificate can't be saved: %v", err)
	}

	fmt.Fprintln(program.out, "Certificate")
	fmt.Fprintf(program.out, "  Host key: %s %s\n", hostKey.Type(), ssh.FingerprintSHA256(hostKey))
	fmt.Fprintf(program.out, "  Authority: %s %s\n", certificate.SignatureKey.Type(), ssh.FingerprintSHA256(certificate.SignatureKey))
	fmt.Fprintf(program.out, "  Identity: %s, serial %d\n", certificate.KeyId, certificate.Serial)
	if len(certificate.ValidPrincipals) == 0 {
		fmt.Fprintln(program.out, "  Principals: any host name")
	} else {
		fmt.Fprintf(program.out, "  Principals: %s\n", strings.Join(certificate.ValidPrincipals, ", "))
	}
	fmt.Fprintf(program.out, "Saved, still wrapped, as %s and %s\n", store.credentialFile(), store.certificateFile())
	fmt.Fprintln(program.out, "cayk host agent opens it for sshd when it next starts.")
	return nil
}

// open has the TPM open a wrapped certificate, and returns the
// certificate as the authority wrote its file. The TPM does that only
// if the certificate was wrapped for its endorsement key and for the
// attestation key it makes beside it.
func open(tpm transport.TPM, wrapped *hostrequest.WrappedCertificate) ([]byte, error) {
	idObject, secret, err := hostrequest.SplitCredential(wrapped.Credential)
	if err != nil {
		return nil, err
	}
	// The credential says which endorsement key it was made for.
	kind := eccEndorsement
	if len(secret) == rsaSecretSize {
		kind = rsaEndorsement
	}
	endorsement, err := endorsementKey(tpm, kind)
	if err != nil {
		return nil, err
	}
	defer endorsement.Flush(tpm)
	attestation, err := attestationKey(tpm)
	if err != nil {
		return nil, err
	}
	defer attestation.Flush(tpm)
	key, err := activate(tpm, endorsement, attestation, idObject, secret)
	if err != nil {
		return nil, fmt.Errorf("the certificate was not wrapped for this TPM, which did not open it: %v", err)
	}
	return hostrequest.OpenCertificate(key, wrapped.Certificate)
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

// hostCertificate reads what was wrapped and checks that it is what
// sshd should offer: a host certificate for the host key, signed, and
// by the authority when one was named.
func hostCertificate(contents []byte, hostKey, authority ssh.PublicKey) (*ssh.Certificate, error) {
	parsed, _, _, rest, err := ssh.ParseAuthorizedKey(contents)
	if err != nil {
		return nil, fmt.Errorf("it can't be read: %v", err)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("it is more than one certificate")
	}
	certificate, isCertificate := parsed.(*ssh.Certificate)
	if !isCertificate {
		return nil, errors.New("it is a public key, not a certificate")
	}
	if certificate.CertType != ssh.HostCert {
		return nil, errors.New("it is a user's certificate, not a host's")
	}
	if !bytes.Equal(certificate.Key.Marshal(), hostKey.Marshal()) {
		return nil, errors.New("it is for another key than the host key")
	}
	if authority != nil && !bytes.Equal(certificate.SignatureKey.Marshal(), authority.Marshal()) {
		return nil, fmt.Errorf("it was signed by %s, not by the authority", ssh.FingerprintSHA256(certificate.SignatureKey))
	}
	// CheckCert verifies the signature, and that the certificate is
	// valid now.
	principal := ""
	if len(certificate.ValidPrincipals) != 0 {
		principal = certificate.ValidPrincipals[0]
	}
	if err := new(ssh.CertChecker).CheckCert(principal, certificate); err != nil {
		return nil, err
	}
	return certificate, nil
}
