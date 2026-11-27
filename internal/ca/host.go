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

	"github.com/ddz/cayk/internal/hostrequest"
)

// A host request is the one cayk host makes for a host key in a TPM,
// which docs/host-certificate-request.md describes. It is signed as a
// YubiKey's request is, but its certificate is given out only wrapped,
// in a reply that the request's TPM alone opens: nothing in the request
// shows that its keys are in that TPM, and the reply is what does.

// isHostRequest tells a host's request from a YubiKey's by the
// endorsement key's certificate that only a host's holds.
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
		certificates, err := hostrequest.ParseCertificates(contents)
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
	printHostFacts(program.out, facts)
	return request, facts, nil
}

func printHostFacts(out io.Writer, facts *hostrequest.Facts) {
	fmt.Fprintln(out, "TPM attestation")
	fmt.Fprintf(out, "  Public key: %s %s\n", facts.PublicKey.Type(), ssh.FingerprintSHA256(facts.PublicKey))
	if facts.Comment != "" {
		fmt.Fprintf(out, "  Host, by its own word: %s\n", facts.Comment)
	}
	fmt.Fprintf(out, "  Endorsement key: %s\n", facts.EndorsementFingerprint)
	fmt.Fprintf(out, "  Endorsement certificate: serial %s, from %s\n", facts.Endorsement.SerialNumber.Text(16), facts.Endorsement.Issuer)
	fmt.Fprintf(out, "  TPM firmware: %#x\n", facts.FirmwareVersion)
	fmt.Fprintf(out, "  TPM clock: %d ms, after %d resets and %d restarts\n", facts.Clock, facts.ResetCount, facts.RestartCount)
	fmt.Fprintln(out, "  Note: only the reply shows that these keys are in that TPM, which alone opens it")
}

// writeReply wraps a host's certificate for the request's TPM and saves
// the reply beside the request. The certificate itself is saved
// nowhere.
func writeReply(request *pending, certificate []byte) (string, error) {
	reply, err := hostrequest.Wrap(request.host, request.hostFacts, certificate, rand.Reader)
	if err != nil {
		return "", err
	}
	output := filepath.Join(filepath.Dir(request.location), request.name+hostrequest.ReplySuffix)
	return output, reply.Write(output)
}

// The option that has ssh-keygen make a host's certificate.
const hostOption = "-h"

// checkKinds refuses a run whose certificates would be of the wrong
// kind for a request: a host request is only ever signed as a host's,
// and what ssh-keygen is told holds for every request of a run.
func checkKinds(passed []string, hosts, others int) error {
	asHost := false
	for _, argument := range passed {
		if argument == hostOption {
			asHost = true
		}
	}
	switch {
	case hosts != 0 && others != 0:
		return usageError{errors.New("a host's request and a YubiKey's are signed in runs of their own, since -h holds for a whole run")}
	case hosts != 0 && !asHost:
		return usageError{errors.New("a host's request is signed with -h, which makes the certificate a host's")}
	}
	return nil
}
