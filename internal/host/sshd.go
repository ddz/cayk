package host

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

// When the agent starts, before sshd does, it puts what sshd reads of
// the host key beside its socket, and writes the directives that name
// those files and the socket, for sshd's configuration to include. A
// HostKey directive is in place of the host keys sshd looks for in
// /etc/ssh when it is given none.

const (
	publicKeyName       = "ssh_host_tpm_key.pub"
	hostCertificateName = "ssh_host_tpm_key-cert.pub"
	directivesName      = "sshd.conf"
)

// configureSSHD saves the public key, the certificate if there is one
// to offer, and the directives in the agent's folder. without says why
// there is no certificate, when there is none.
func configureSSHD(runtime string, hostKey ssh.PublicKey, certificate []byte, without string) error {
	publicKeyFile := filepath.Join(runtime, publicKeyName)
	certificateFile := filepath.Join(runtime, hostCertificateName)
	// sshd first reads the file HostKey names as a private key, and
	// warns at length of one that others can read, before it reads
	// it as the public key it is. So only its owner reads this one.
	if err := replaceFile(publicKeyFile, ssh.MarshalAuthorizedKey(hostKey), 0o600); err != nil {
		return fmt.Errorf("the public key can't be saved: %v", err)
	}
	if without == "" {
		if err := replaceFile(certificateFile, certificate, 0o644); err != nil {
			return fmt.Errorf("the certificate can't be saved: %v", err)
		}
	} else if err := os.Remove(certificateFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
		// One that an earlier start put there is not left for sshd
		// to find.
		return err
	}

	var directives bytes.Buffer
	directives.WriteString("# Written by cayk host agent when it started. The host key is in the\n")
	directives.WriteString("# TPM, and sshd signs with it through the agent.\n")
	fmt.Fprintf(&directives, "HostKey %s\n", quoted(publicKeyFile))
	fmt.Fprintf(&directives, "HostKeyAgent %s\n", quoted(filepath.Join(runtime, socketName)))
	if without == "" {
		fmt.Fprintf(&directives, "HostCertificate %s\n", quoted(certificateFile))
	} else {
		fmt.Fprintf(&directives, "# %s\n", without)
	}
	if err := replaceFile(filepath.Join(runtime, directivesName), directives.Bytes(), 0o644); err != nil {
		return fmt.Errorf("the directives can't be saved: %v", err)
	}
	return nil
}

// quoted gives a path as sshd's configuration takes it, which is in
// quotes when it has a space in it.
func quoted(path string) string {
	if strings.ContainsAny(path, " \t#") {
		return `"` + path + `"`
	}
	return path
}
