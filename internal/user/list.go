package user

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/cli"
)

// What a certificate's file ends with in the store, as ssh-keygen names
// a public key's certificate.
const certificateSuffix = "-cert.pub"

// certificateFileLine is the line of ssh's configuration that has it
// offer the certificate at path. A path with a space in it is one
// argument only in quotes.
func certificateFileLine(path string) string {
	if strings.ContainsAny(path, " \t") {
		path = `"` + path + `"`
	}
	return "CertificateFile " + path
}

// list prints the certificates in the store as a file of ssh's
// configuration: a CertificateFile line for each, and what the
// certificate says in comments before it. So its output can be saved as
// a file that ssh's configuration includes.
func (program program) list(arguments []string) error {
	flags := program.flags("list", "[options]")
	store := storeFlag(flags)
	if err := cli.Parse(flags, arguments, 0, "no arguments"); err != nil {
		return err
	}
	entries, err := os.ReadDir(store.folder)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("the store can't be read: %v", err)
	}
	var names []string
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), certificateSuffix) {
			names = append(names, strings.TrimSuffix(entry.Name(), certificateSuffix))
		}
	}
	sort.Strings(names)

	fmt.Fprintf(program.out, "# The certificates cayk user import keeps in %s,\n", store.folder)
	fmt.Fprintln(program.out, "# as cayk user list wrote them, for ssh's configuration to include.")
	if len(names) == 0 {
		fmt.Fprintln(program.out, "# There are none.")
		return nil
	}
	now := program.now()
	var unreadable []string
	for _, name := range names {
		path := store.certificateFile(name)
		fmt.Fprintf(program.out, "\n# %s\n", name)
		certificate, err := readCertificate(path)
		if err != nil {
			// What can't be read is not offered, and the rest still
			// is.
			fmt.Fprintf(program.out, "#   Not offered: it is not a certificate, which cayk user import would save anew\n")
			fmt.Fprintf(program.out, "# %s\n", certificateFileLine(path))
			unreadable = append(unreadable, fmt.Sprintf("%s: %v", path, err))
			continue
		}
		fmt.Fprintf(program.out, "#   Public key: %s %s\n", certificate.Key.Type(), ssh.FingerprintSHA256(certificate.Key))
		fmt.Fprintf(program.out, "#   Authority: %s %s\n", certificate.SignatureKey.Type(), ssh.FingerprintSHA256(certificate.SignatureKey))
		fmt.Fprintf(program.out, "#   Identity: %s, serial %d\n", oneLine(certificate.KeyId), certificate.Serial)
		fmt.Fprintf(program.out, "#   Principals: %s\n", oneLine(strings.Join(certificate.ValidPrincipals, ", ")))
		line := certificateFileLine(path)
		switch {
		case certificate.ValidBefore == ssh.CertTimeInfinity:
			fmt.Fprintln(program.out, "#   Valid: without end")
		case uint64(now.Unix()) >= certificate.ValidBefore:
			// A host refuses an expired certificate, so ssh is not
			// told of it.
			fmt.Fprintf(program.out, "#   Expired on %s, so it is not offered: a new request renews it\n", validUntil(certificate))
			line = "# " + line
		default:
			fmt.Fprintf(program.out, "#   Valid until %s\n", validUntil(certificate))
		}
		fmt.Fprintln(program.out, line)
	}
	if len(unreadable) != 0 {
		return fmt.Errorf("a file in the store is not a certificate, and is left out: %s", strings.Join(unreadable, "; "))
	}
	return nil
}

// validUntil is when a certificate ends, in the time of whoever reads
// it.
func validUntil(certificate *ssh.Certificate) string {
	return time.Unix(int64(certificate.ValidBefore), 0).Local().Format("2006-01-02 at 15:04")
}

// oneLine is text from a certificate, which its authority chose, as it
// is safe to write in a comment: on one line.
func oneLine(text string) string {
	return strings.Map(func(character rune) rune {
		if character < ' ' || character == 0x7f {
			return '?'
		}
		return character
	}, text)
}

// readCertificate reads a certificate's file as import saved it. It
// checks no signature: import did, and ssh's host will.
func readCertificate(path string) (*ssh.Certificate, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	parsed, _, _, _, err := ssh.ParseAuthorizedKey(contents)
	if err != nil {
		return nil, err
	}
	certificate, isCertificate := parsed.(*ssh.Certificate)
	if !isCertificate {
		return nil, errors.New("it is a public key, not a certificate")
	}
	return certificate, nil
}
