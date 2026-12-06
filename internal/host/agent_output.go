package host

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/cli"
)

// Everything cayk host agent prints, and every error it makes itself,
// is here, a function to a message, so that it can be read and changed
// in one place, with the two comments it writes in sshd's
// configuration. What other commands share with the agent is not here:
// the errors of the store, of the TPM, and of a certificate that is
// refused for what it is, and the help for its options.
//
// The agent is started by a service, and what it prints is read in a
// journal: a fact to a line, as cayk user agent prints them, and
// nothing while it runs.

// What it starts with, on standard output, in this order.

// printStore is the folder the host key and its certificate are in.
func (program program) printStore(folder string) {
	fmt.Fprintf(program.out, "Store: %s\n", folder)
}

// printKey is the host key.
func (program program) printKey(key ssh.PublicKey) {
	fmt.Fprintf(program.out, "Key: %s %s\n", key.Type(), ssh.FingerprintSHA256(key))
}

// printCertificate is the certificate sshd is given to offer. One with
// no end has "never" for its expiration.
func (program program) printCertificate(certificate *ssh.Certificate) {
	expiration := ""
	if certificate.ValidBefore != ssh.CertTimeInfinity {
		e := time.Unix(int64(certificate.ValidBefore), 0)
		expiration = e.UTC().Format(time.RFC3339)
	} else {
		expiration = "never"
	}

	// The identity is the authority's text, and is kept to a line.
	identity := strings.Join(strings.Fields(certificate.KeyId), " ")

	fmt.Fprintf(program.out,
		"Certificate: %s, serial %d, expiration %s\n",
		identity, certificate.Serial, expiration)
}

// printSocket is where the agent answers.
func (program program) printSocket(path string) {
	fmt.Fprintf(program.out, "Socket: %s\n", path)
}

// printSSHDConfiguration is the file sshd's configuration includes.
func (program program) printSSHDConfiguration(path string) {
	fmt.Fprintf(program.out, "Configuration: %s\n", path)
}

// What is wrong when it starts, on standard error.

// printCertificateNotOffered is a certificate that was imported and that
// sshd is not given, as one that has expired. The agent starts all the
// same, with the key alone.
func (program program) printCertificateNotOffered(err error) {
	fmt.Fprintf(program.err,
		"cayk host: certificate not offered: %v\n",
		err)
}

// printNamedCertificateNotOffered is the same for a certificate that
// --certificate names, with its file.
func (program program) printNamedCertificateNotOffered(archive string, err error) {
	fmt.Fprintf(program.err,
		"cayk host: certificate in %s not offered: %v\n",
		archive, err)
}

// What it writes in sshd's configuration, as a comment, in place of a
// certificate.

// noteNoCertificate is a host key no certificate was imported for.
func noteNoCertificate() string {
	return "No certificate has been imported for the host key."
}

// noteCertificateNotOffered is a certificate that sshd is not given.
func noteCertificateNotOffered(err error) string {
	return "The certificate that was imported is not offered: " +
		strings.ReplaceAll(err.Error(), "\n", " ")
}

// noteNamedCertificateNotOffered is a certificate that --certificate
// names and that sshd is not given.
func noteNamedCertificateNotOffered(archive string, err error) string {
	return "The certificate in " + archive + " is not offered: " +
		strings.ReplaceAll(err.Error(), "\n", " ")
}

// The errors the agent makes. Whoever asks the agent for anything but
// a signature with the host key is told the first. The rest end the
// agent as it starts.

// errOnlySigns is anything asked of the agent but what it offers.
var errOnlySigns = errors.New("this agent only signs with the host key")

// errDirectory is a --directory whose path can't be written in sshd's
// configuration.
func errDirectory(path string) error {
	return cli.Usagef("--directory names a path sshd's configuration can't hold: %q", path)
}

// errCantAnswer is the agent's socket that can't be made.
func errCantAnswer(path string, err error) error {
	return fmt.Errorf("the agent can't answer on %s: %v", path, err)
}

// errCantNotify is systemd, which started the agent, not told that it
// answers.
func errCantNotify(err error) error {
	return fmt.Errorf("systemd can't be told that the agent is answering: %v", err)
}

// errCertificateRefused is a certificate, imported or named, that is
// not one to offer now. printCertificateNotOffered prints it.
func errCertificateRefused(err error) error {
	return fmt.Errorf("the certificate is refused: %v", err)
}
