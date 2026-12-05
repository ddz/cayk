package user

import (
	"bytes"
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

// What a public key's file ends with, which a certificate's does too.
const publicKeySuffix = ".pub"

// certificateFileLine is the line of ssh's configuration that has it
// offer the certificate at path. A path with a space in it is one
// argument only in quotes.
func certificateFileLine(path string) string {
	return configLine("CertificateFile", path)
}

// A kept certificate is one in the store, as it was read.
type kept struct {
	// name is the request's, as in "yubikey-12345678-9A", and path
	// where the certificate's file is.
	name, path string
	// certificate is nil when the file is not one, and err says
	// why.
	certificate *ssh.Certificate
	err         error
	// comment is what the certificate's file ends with.
	comment string
}

// expired says whether the certificate has ended. A host refuses one
// that has, so ssh is not told of it.
func (kept kept) expired(now time.Time) bool {
	return kept.certificate.ValidBefore != ssh.CertTimeInfinity && uint64(now.Unix()) >= kept.certificate.ValidBefore
}

// certificates reads the certificates in the store, in the order of
// their names. A store that is not there holds none.
func (store *store) certificates() ([]kept, error) {
	entries, err := os.ReadDir(store.folder)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("the store can't be read: %v", err)
	}
	var names []string
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), certificateSuffix) {
			names = append(names, strings.TrimSuffix(entry.Name(), certificateSuffix))
		}
	}
	sort.Strings(names)
	var found []kept
	for _, name := range names {
		kept := kept{name: name, path: store.certificateFile(name)}
		kept.certificate, kept.comment, kept.err = readCertificate(kept.path)
		found = append(found, kept)
	}
	return found, nil
}

// notCertificates is the error for the files among found that are not
// certificates, which are left out of what is printed, or nil.
func notCertificates(found []kept) error {
	var unreadable []string
	for _, kept := range found {
		if kept.err != nil {
			unreadable = append(unreadable, fmt.Sprintf("%s: %v", kept.path, kept.err))
		}
	}
	if len(unreadable) == 0 {
		return nil
	}
	return fmt.Errorf("a file in the store is not a certificate, and is left out: %s", strings.Join(unreadable, "; "))
}

// A kept key is a YubiKey's key in the store, with the certificate for
// it when there is one.
type keptKey struct {
	// name is the request's, as in "yubikey-12345678-9A".
	name string
	// path is where the public key's file is, or "" when there is
	// none, as in a store that only a certificate was put in.
	path string
	// key is the public key: the file's, or the certificate's when
	// there is no file. It is nil when neither can be read.
	key     ssh.PublicKey
	comment string
	// certificate is the certificate for the key, or nil.
	certificate *kept
	// other is a certificate for another key than the one kept, as
	// when a YubiKey has made a new key since. It is not offered.
	other *kept
	// errs are what can't be read of the key's files.
	errs []string
}

// keys reads the keys in the store and their certificates, in the order
// of their names. A store that is not there holds none.
func (store *store) keys() ([]keptKey, error) {
	entries, err := os.ReadDir(store.folder)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("the store can't be read: %v", err)
	}
	hasKey, hasCertificate := map[string]bool{}, map[string]bool{}
	var names []string
	for _, entry := range entries {
		var name string
		switch file := entry.Name(); {
		case entry.IsDir():
			continue
		case strings.HasSuffix(file, certificateSuffix):
			name = strings.TrimSuffix(file, certificateSuffix)
			hasCertificate[name] = true
		case strings.HasSuffix(file, publicKeySuffix):
			name = strings.TrimSuffix(file, publicKeySuffix)
			hasKey[name] = true
		default:
			continue
		}
		if hasKey[name] != hasCertificate[name] {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	var found []keptKey
	for _, name := range names {
		key := keptKey{name: name}
		if hasKey[name] {
			key.path = store.publicKeyFile(name)
			var err error
			if key.key, key.comment, err = readKeptKey(key.path); err != nil {
				key.errs = append(key.errs, fmt.Sprintf("%s: %v", key.path, err))
			}
		}
		if hasCertificate[name] {
			certificate := &kept{name: name, path: store.certificateFile(name)}
			certificate.certificate, certificate.comment, certificate.err = readCertificate(certificate.path)
			switch {
			case certificate.err != nil:
				key.errs = append(key.errs, fmt.Sprintf("%s: %v", certificate.path, certificate.err))
			case key.key == nil:
				key.key, key.certificate = certificate.certificate.Key, certificate
			case bytes.Equal(key.key.Marshal(), certificate.certificate.Key.Marshal()):
				key.certificate = certificate
			default:
				key.other = certificate
			}
			if key.comment == "" {
				key.comment = certificate.comment
			}
		}
		found = append(found, key)
	}
	return found, nil
}

// readKeptKey reads a public key's file, as ssh-keygen writes one.
func readKeptKey(path string) (ssh.PublicKey, string, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	key, comment, _, _, err := ssh.ParseAuthorizedKey(contents)
	if err != nil {
		return nil, "", err
	}
	if _, isCertificate := key.(*ssh.Certificate); isCertificate {
		return nil, "", errors.New("it is a certificate, not a public key")
	}
	return key, comment, nil
}

// config prints what is in the store as a file of ssh's configuration:
// the agent that signs with the keys, and for each key an IdentityFile
// line, and a CertificateFile line once it has a certificate, with what
// each says in comments before it. So its output can be saved as a file
// that ssh's configuration includes.
func (program program) config(arguments []string) error {
	flags := program.flags("config", "[options]")
	store := storeFlag(flags)
	socket := socketFlag(flags)
	if err := cli.Parse(flags, arguments, 0, "no arguments"); err != nil {
		return err
	}
	path, err := socketPath(*socket, store)
	if err != nil {
		return err
	}
	// A YubiKey that is connected and has a key is configured for,
	// with nothing run for it beforehand. One that can't be opened,
	// as the agent's own can't while it signs, is passed over.
	program.find(store, map[uint32]bool{})
	found, err := store.keys()
	if err != nil {
		return err
	}

	fmt.Fprintf(program.out, "# The keys and certificates cayk user keeps in %s,\n", store.folder)
	fmt.Fprintln(program.out, "# as cayk user config wrote them, for ssh's configuration to include.")
	if len(found) == 0 {
		fmt.Fprintln(program.out, "# There are none.")
		return nil
	}
	fmt.Fprintln(program.out, "\n# cayk user agent, which signs with the keys on their YubiKeys")
	fmt.Fprintln(program.out, configLine("IdentityAgent", path))
	now := program.now()
	var unreadable []string
	for _, key := range found {
		unreadable = append(unreadable, key.errs...)
		fmt.Fprintf(program.out, "\n# %s\n", key.name)
		if key.key == nil {
			// What can't be read is not offered, and the rest still
			// is.
			fmt.Fprintln(program.out, "#   Not offered: its files can't be read, which cayk user public-key and import would save anew")
			continue
		}
		fmt.Fprintf(program.out, "#   Public key: %s %s\n", key.key.Type(), ssh.FingerprintSHA256(key.key))
		if key.path != "" {
			fmt.Fprintln(program.out, configLine("IdentityFile", key.path))
		}
		switch {
		case key.certificate != nil:
			program.configCertificate(key.certificate, now)
		case key.other != nil:
			fmt.Fprintln(program.out, "#   Certificate: for another key than this one, so it is not offered: a new request asks for one")
			fmt.Fprintf(program.out, "# %s\n", certificateFileLine(key.other.path))
		case len(key.errs) != 0:
			fmt.Fprintln(program.out, "#   Certificate: its file is not one, so it is not offered, which cayk user import would save anew")
		default:
			fmt.Fprintln(program.out, "#   Certificate: none yet, so the key is offered alone: cayk user request asks for one")
		}
	}
	if len(unreadable) != 0 {
		return fmt.Errorf("a file in the store can't be read as what it is named for, and is left out: %s", strings.Join(unreadable, "; "))
	}
	return nil
}

// configCertificate prints what a key's certificate says, in comments,
// and then its line, which is a comment too once it has expired.
func (program program) configCertificate(kept *kept, now time.Time) {
	certificate, line := kept.certificate, certificateFileLine(kept.path)
	fmt.Fprintf(program.out, "#   Authority: %s %s\n", certificate.SignatureKey.Type(), ssh.FingerprintSHA256(certificate.SignatureKey))
	fmt.Fprintf(program.out, "#   Identity: %s, serial %d\n", oneLine(certificate.KeyId), certificate.Serial)
	fmt.Fprintf(program.out, "#   Principals: %s\n", oneLine(strings.Join(certificate.ValidPrincipals, ", ")))
	switch {
	case certificate.ValidBefore == ssh.CertTimeInfinity:
		fmt.Fprintln(program.out, "#   Valid: without end")
	case kept.expired(now):
		fmt.Fprintf(program.out, "#   Expired on %s, so the key is offered alone: a new request renews it\n", validUntil(certificate))
		line = "# " + line
	default:
		fmt.Fprintf(program.out, "#   Valid until %s\n", validUntil(certificate))
	}
	fmt.Fprintln(program.out, line)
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
func readCertificate(path string) (*ssh.Certificate, string, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	parsed, comment, _, _, err := ssh.ParseAuthorizedKey(contents)
	if err != nil {
		return nil, "", err
	}
	certificate, isCertificate := parsed.(*ssh.Certificate)
	if !isCertificate {
		return nil, "", errors.New("it is a public key, not a certificate")
	}
	return certificate, comment, nil
}
