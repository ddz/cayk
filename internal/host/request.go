package host

import (
	"crypto/x509"
	"fmt"
	"regexp"

	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/cli"
	"github.com/ddz/cayk/internal/hostrequest"
	"github.com/ddz/cayk/internal/tpmattest"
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
	requestName := hostrequest.HostPrefix + *name
	if *output == "" {
		*output = requestName + ".zip"
	}

	// A certificate that was given says which endorsement key it is
	// for. Without one, it is the key the TPM holds a certificate
	// for.
	var certificates []*x509.Certificate
	if *certificateFile != "" {
		if certificates, err = tpmattest.ReadCertificates(*certificateFile); err != nil {
			return fmt.Errorf("%s: %v", *certificateFile, err)
		}
	}

	tpm, err := program.tpm()
	if err != nil {
		return err
	}
	defer tpm.Close()
	// The host's name is the public key's comment.
	made, err := tpmattest.Request(tpm, stored, requestName, *name, certificates)
	if err != nil {
		if *certificateFile != "" {
			return fmt.Errorf("%s: %v", *certificateFile, err)
		}
		return err
	}
	request, sshKey, kind, fingerprint := made.Request, made.Key, made.Kind, made.Fingerprint
	certificates = []*x509.Certificate{made.Certificate}
	if err := request.Write(*output); err != nil {
		return fmt.Errorf("the request can't be saved: %v", err)
	}

	fmt.Fprintf(program.out, "Request for %s\n", *name)
	fmt.Fprintf(program.out, "  Host key: %s %s\n", sshKey.Type(), ssh.FingerprintSHA256(sshKey))
	fmt.Fprintf(program.out, "  Endorsement key: %s %s\n", kind.Description, fingerprint)
	fmt.Fprintf(program.out, "  Endorsement certificate: serial %s, from %s\n", certificates[0].SerialNumber.Text(16), certificates[0].Issuer)
	fmt.Fprintf(program.out, "Saved. The request is %s\n", *output)
	return nil
}
