package host

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/ddz/cayk/internal/hostrequest"
	"github.com/ddz/cayk/internal/tpmkey"
)

// cayk host keeps three files, in one folder: the host key, as the TPM
// gave it out, and the two files of the certificate the authority
// signed for it, as the authority wrapped it. None is of use away from
// the TPM. What sshd reads, the public key and the certificate, the
// agent writes from these when it starts.
//
// Either can be kept elsewhere, as it is for a host whose
// configuration holds them: the host key in a file --key names, and
// the wrapped certificate as the archive the authority made, which
// the agent's --certificate names. generate writes the key wherever
// it is kept, and nothing writes the archive.

// Where cayk host keeps its files unless told otherwise. It is beside
// the store of cayk ca, so that one host can be both.
const defaultStore = "/var/lib/cayk/host"

const (
	keyName = "host-key.pem"
	// The wrapped certificate's two files, named as they are in the
	// archive they came in, without the host's name.
	credentialName  = "host" + hostrequest.CredentialSuffix
	certificateName = "host" + hostrequest.CertificateSuffix
)

// A store is the folder cayk host keeps its files in, and the files
// that are named in place of what it holds.
type store struct {
	folder string
	// namedKey is the host key's file, when it is not the store's.
	namedKey string
	// archive is a wrapped certificate as the authority made it,
	// when that is offered and not the store's.
	archive string
}

// storeVariable names another folder for the store, which --store does
// too, and keyVariable another file for the host key, which --key
// does.
const (
	storeVariable = "CAYK_HOST_STORE"
	keyVariable   = "CAYK_HOST_KEY"
)

// storeFlag gives a command the options that say where the store and
// the host key are.
func storeFlag(flags *flag.FlagSet) *store {
	folder := defaultStore
	if named := os.Getenv(storeVariable); named != "" {
		folder = named
	}
	store := &store{}
	flags.StringVar(&store.folder, "store", folder, "the `folder` cayk host keeps the host key and its certificate in, which $"+storeVariable+" names too")
	flags.StringVar(&store.namedKey, "key", os.Getenv(keyVariable), "the host key's `file`, when it is not the store's "+keyName+", which $"+keyVariable+" names too")
	return store
}

func (store *store) keyFile() string {
	if store.namedKey != "" {
		return store.namedKey
	}
	return filepath.Join(store.folder, keyName)
}
func (store *store) credentialFile() string  { return filepath.Join(store.folder, credentialName) }
func (store *store) certificateFile() string { return filepath.Join(store.folder, certificateName) }

// hasKey says whether the store holds a host key.
func (store *store) hasKey() (bool, error) {
	_, err := os.Stat(store.keyFile())
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// key reads the host key, and says what to do when there is none.
func (store *store) key() (*tpmkey.Stored, error) {
	contents, err := os.ReadFile(store.keyFile())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("there is no host key at %s, which cayk host generate makes", store.keyFile())
	}
	if err != nil {
		return nil, fmt.Errorf("the host key can't be read: %v", err)
	}
	key, err := tpmkey.Decode(contents)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", store.keyFile(), err)
	}
	return key, nil
}

// saveKey keeps a host key, where only its owner reads it. Its folder
// is made if it is not there.
func (store *store) saveKey(key *tpmkey.Stored) error {
	encoded, err := key.Encode()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(store.keyFile()), 0o755); err != nil {
		return err
	}
	return replaceFile(store.keyFile(), encoded, 0o600)
}

// errNoCertificate is that no certificate has been imported.
var errNoCertificate = errors.New("no certificate")

// certificate reads the wrapped certificate that was imported, or the
// one that was named in its place.
func (store *store) certificate() (*hostrequest.WrappedCertificate, error) {
	if store.archive != "" {
		return hostrequest.ReadWrappedCertificate(store.archive)
	}
	credential, err := os.ReadFile(store.credentialFile())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("there is %w in %s, which cayk host import saves as the authority wrapped it", errNoCertificate, store.folder)
	}
	if err != nil {
		return nil, fmt.Errorf("the wrapped certificate can't be read: %v", err)
	}
	certificate, err := os.ReadFile(store.certificateFile())
	if err != nil {
		return nil, fmt.Errorf("the wrapped certificate can't be read: %v", err)
	}
	return &hostrequest.WrappedCertificate{Credential: credential, Certificate: certificate}, nil
}

// saveCertificate keeps a wrapped certificate's two files, in place of
// any that were there. Each is replaced in one step, but not both in
// one: a run that is cut short between them leaves a pair that does not
// open, which importing again puts right.
func (store *store) saveCertificate(wrapped *hostrequest.WrappedCertificate) error {
	// The folder is not there yet when the host key is kept
	// elsewhere.
	if err := os.MkdirAll(store.folder, 0o755); err != nil {
		return err
	}
	if err := replaceFile(store.credentialFile(), wrapped.Credential, 0o644); err != nil {
		return err
	}
	return replaceFile(store.certificateFile(), wrapped.Certificate, 0o644)
}

// removeCertificate removes the wrapped certificate, if there is one.
func (store *store) removeCertificate() error {
	for _, file := range []string{store.credentialFile(), store.certificateFile()} {
		if err := os.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// replaceFile writes a file so that a reader, as sshd is, sees the old
// contents or the new.
func replaceFile(path string, contents []byte, mode fs.FileMode) error {
	temporary, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	if _, err = temporary.Write(contents); err == nil {
		err = temporary.Chmod(mode)
	}
	if closing := temporary.Close(); err == nil {
		err = closing
	}
	if err != nil {
		return err
	}
	return os.Rename(temporary.Name(), path)
}
