package user

import (
	"errors"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
)

// cayk user keeps two files for a YubiKey's key, in one folder that is
// its user's alone: the public key, from when the key is first asked
// of the YubiKey, and the certificate the authority signed for it, once
// one is imported. Each is a line as ssh-keygen writes one. Neither is
// secret, and neither is of use without the YubiKey.

// storeVariable names another folder for the store, which --store does
// too.
const storeVariable = "CAYK_USER_STORE"

// defaultStore is where cayk user keeps its files unless told
// otherwise: with a user's other data, where the XDG Base Directory
// Specification has it, on a Mac too, since ssh's configuration names
// the files and a path with no space in it is the easier to name.
func defaultStore() string {
	if named := os.Getenv(storeVariable); named != "" {
		return named
	}
	// A relative path there is not one to use, by that
	// specification.
	if data := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(data) {
		return filepath.Join(data, "cayk", "user")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".local", "share", "cayk", "user")
}

// A store is the folder cayk user keeps its files in.
type store struct{ folder string }

// storeFlag gives a command the option that says where the store is.
func storeFlag(flags *flag.FlagSet) *store {
	store := &store{}
	flags.StringVar(&store.folder, "store", defaultStore(), "the `folder` cayk user keeps a key's public key and certificate in, which $"+storeVariable+" names too (default: $XDG_DATA_HOME/cayk/user, or ~/.local/share/cayk/user)")
	return store
}

func (store *store) publicKeyFile(name string) string {
	return filepath.Join(store.folder, name+".pub")
}

// certificateFile is named as ssh-keygen names a public key's
// certificate.
func (store *store) certificateFile(name string) string {
	return filepath.Join(store.folder, name+"-cert.pub")
}

// saveKey keeps a key's public key, in place of any that was there.
// The folder is made if it is not there, for its user alone.
func (store *store) saveKey(name string, publicKey []byte) error {
	if store.folder == "" {
		return errors.New("there is no home folder to keep it in, so --store or $" + storeVariable + " must name a folder")
	}
	if err := os.MkdirAll(store.folder, 0o700); err != nil {
		return err
	}
	return replaceFile(store.publicKeyFile(name), publicKey, 0o644)
}

// save keeps a key's public key and certificate, in place of any that
// were there.
func (store *store) save(name string, publicKey, certificate []byte) error {
	if err := store.saveKey(name, publicKey); err != nil {
		return err
	}
	return replaceFile(store.certificateFile(name), certificate, 0o644)
}

// replaceFile writes a file so that a reader, as ssh is, sees the old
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
