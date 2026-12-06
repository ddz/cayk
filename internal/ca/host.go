package ca

import (
	"archive/zip"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/certs"
	"github.com/ddz/cayk/internal/hostrequest"
)

// A host request is the one cayk host makes for a host key in a TPM,
// which docs/host-certificate-request.md describes. cayk user --tpm
// makes the same for a user's key in a TPM, named as a user's, and
// that one is answered with a user's certificate, wrapped the same. It is signed as a
// user's request is, but its certificate is a host's and is given out
// only wrapped,
// so that the request's TPM alone opens it: nothing in the request
// shows that its keys are in that TPM, and that it opens the wrapped
// certificate is what does.

// isHostRequest tells a TPM's request from a YubiKey's by the
// endorsement key's certificate that only a TPM's holds.
func isHostRequest(location string) bool {
	archive, err := zip.OpenReader(location)
	if err != nil {
		return false
	}
	defer archive.Close()
	for _, entry := range archive.File {
		if strings.HasSuffix(entry.Name, hostrequest.EndorsementSuffix) {
			return true
		}
	}
	return false
}

// hostOptions say which TPMs a host request may come from. No TPM
// maker's authority is pinned, since there are many makers, so --tpm-ca
// names the ones that are trusted: a certificate that signed itself is
// a root, and any other may stand between a root and a TPM.
func (trust *trust) hostOptions(now time.Time) (hostrequest.Options, error) {
	options := hostrequest.Options{Now: now}
	if len(trust.tpmCAs) == 0 {
		return options, errors.New("no TPM maker is trusted, so --tpm-ca must name a PEM file of the authorities that are")
	}
	for _, path := range trust.tpmCAs {
		contents, err := os.ReadFile(path)
		if err != nil {
			return options, err
		}
		certificates, err := certs.Parse(contents)
		if err != nil {
			return options, fmt.Errorf("%s: %v", path, err)
		}
		for _, certificate := range certificates {
			if certificate.CheckSignatureFrom(certificate) == nil {
				options.Roots = append(options.Roots, certificate)
			} else {
				options.Intermediates = append(options.Intermediates, certificate)
			}
		}
	}
	if len(options.Roots) == 0 {
		return options, errors.New("the files --tpm-ca names hold no root, which is a certificate that signed itself")
	}
	return options, nil
}

// verifiedHost reads and verifies the host request at location,
// printing what it attests.
func (program program) verifiedHost(location string, trust *trust) (*hostrequest.Request, *hostrequest.Facts, error) {
	options, err := trust.hostOptions(program.now())
	if err != nil {
		return nil, nil, err
	}
	request, err := hostrequest.Read(location)
	if err != nil {
		return nil, nil, err
	}
	facts, err := hostrequest.Verify(request, options)
	if err != nil {
		return nil, nil, fmt.Errorf("%s is refused: %v", location, err)
	}
	// A user's request from a TPM has no App Attest file, as one
	// from a YubiKey by cayk user has none.
	if facts.User && trust.requireAppAttest {
		return nil, nil, fmt.Errorf("%s is refused: it has no App Attest file, which is required: the Cayk app did not make it", location)
	}
	printHostFacts(program.out, facts)
	return request, facts, nil
}

func printHostFacts(out io.Writer, facts *hostrequest.Facts) {
	fmt.Fprintln(out, "TPM attestation")
	fmt.Fprintf(out, "  Public key: %s %s\n", facts.PublicKey.Type(), ssh.FingerprintSHA256(facts.PublicKey))
	switch {
	case facts.User:
		// A user's request is said to be one whatever its comment,
		// since the certificate it is answered with is a user's.
		fmt.Fprintf(out, "  User, by their own word: %s\n", facts.Comment)
	case facts.Comment != "":
		fmt.Fprintf(out, "  Host, by its own word: %s\n", facts.Comment)
	}
	fmt.Fprintf(out, "  Endorsement key: %s\n", facts.EndorsementFingerprint)
	fmt.Fprintf(out, "  Endorsement certificate: serial %s, from %s\n", facts.Endorsement.SerialNumber.Text(16), facts.Endorsement.Issuer)
	fmt.Fprintf(out, "  TPM firmware: %#x\n", facts.FirmwareVersion)
	fmt.Fprintf(out, "  TPM clock: %d ms, after %d resets and %d restarts\n", facts.Clock, facts.ResetCount, facts.RestartCount)
	fmt.Fprintln(out, "  Note: only the wrapped certificate shows that these keys are in that TPM, which alone opens it")
}

// writeWrapped wraps a host's certificate for the request's TPM and
// saves the wrapped certificate beside the request. The certificate
// itself is saved nowhere.
func writeWrapped(request *pending, certificate []byte) (string, error) {
	wrapped, err := hostrequest.Wrap(request.host, request.hostFacts, certificate, rand.Reader)
	if err != nil {
		return "", err
	}
	output := filepath.Join(filepath.Dir(request.location), request.name+hostrequest.WrappedCertificateSuffix)
	return output, wrapped.Write(output)
}
