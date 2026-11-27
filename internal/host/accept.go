package host

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/hostrequest"
)

// Where the host key's public key is for sshd, whose HostKey names it.
// The certificate goes beside it, where HostCertificate names it.
const defaultPublicKey = "/etc/ssh/ssh_host_tpm_key.pub"

func (program program) accept(arguments []string) error {
	flags := program.flags("accept", "[options] host-<name>-reply.zip")
	publicKeyFile := flags.String("public-key", defaultPublicKey, "the host key's public key `file`, which the certificate must be for")
	certificateFile := flags.String("certificate", "", "the `file` to save the certificate as (default: the public key file's name, ending -cert.pub)")
	authorityFile := flags.String("authority", "", "the authority's public key `file`, when the certificate must be signed by that key")
	device := flags.String("tpm", defaultTPM, "the TPM's `device`")
	chosen := flags.String("ek", "auto", "the endorsement `key` the request used: ecc, rsa, or auto for the one the TPM holds a certificate for")
	if err := parse(flags, arguments, 1, "a reply"); err != nil {
		return err
	}
	location := flags.Arg(0)
	if *certificateFile == "" {
		*certificateFile = strings.TrimSuffix(*publicKeyFile, ".pub") + "-cert.pub"
	}

	hostKey, err := readPublicKey(*publicKeyFile)
	if err != nil {
		return fmt.Errorf("the host key's public key can't be read, which ssh-keygen -D writes from the token: %v", err)
	}
	var authority ssh.PublicKey
	if *authorityFile != "" {
		if authority, err = readPublicKey(*authorityFile); err != nil {
			return fmt.Errorf("the authority's public key can't be read: %v", err)
		}
	}
	reply, err := hostrequest.ReadReply(location)
	if err != nil {
		return err
	}
	idObject, secret, err := hostrequest.SplitCredential(reply.Credential)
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
	endorsement, err := endorsementKey(tpm, kind)
	if err != nil {
		return err
	}
	defer endorsement.flush(tpm)
	attestation, err := attestationKey(tpm)
	if err != nil {
		return err
	}
	defer attestation.flush(tpm)
	key, err := activate(tpm, endorsement, attestation, idObject, secret)
	if err != nil {
		return fmt.Errorf("%s was not made for this TPM, which did not open it: %v", location, err)
	}
	contents, err := hostrequest.OpenCertificate(key, reply.Certificate)
	if err != nil {
		return err
	}

	certificate, err := hostCertificate(contents, hostKey, authority)
	if err != nil {
		return fmt.Errorf("the certificate in %s is refused: %v", location, err)
	}
	if err := replaceFile(*certificateFile, contents); err != nil {
		return fmt.Errorf("the certificate can't be saved: %v", err)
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
	fmt.Fprintf(program.out, "Saved. The certificate is %s\n", *certificateFile)
	fmt.Fprintln(program.out, "sshd offers it once it is reloaded, if its HostCertificate names that file.")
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

// hostCertificate reads what a reply held and checks that it is what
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

// replaceFile writes a file so that a reader, as sshd is, sees the old
// contents or the new.
func replaceFile(path string, contents []byte) error {
	temporary, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	if _, err := temporary.Write(contents); err == nil {
		err = temporary.Chmod(0o644)
	}
	if closing := temporary.Close(); err == nil {
		err = closing
	}
	if err != nil {
		return err
	}
	return os.Rename(temporary.Name(), path)
}
