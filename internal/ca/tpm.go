package ca

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/tpmkey"
)

// An authority's key can be in the TPM of the host cayk ca runs on, in
// place of a YubiKey: --tpm says so. It is kept as cayk host keeps a
// host key, with tpmkey, and has no PIN and wants no touch, so whoever
// can read its file and open the TPM can sign with it. That suits an
// authority on a host nobody else is root on, and one in a test, where
// the TPM is software.

const (
	// The folder in the store for the authority in the TPM, where a
	// YubiKey's is named for its serial number.
	tpmFolder = "tpm"
	// The key as the TPM gave it out, beside its ledger.
	tpmKeyName = "ca-key.pem"
	tpmName    = "this host's TPM"
)

// openKey gives the authority's key: the one in the TPM, or the one on
// the YubiKey with the given serial number, or on the only one
// connected when it is 0.
func (program program) openKey(inTPM bool, store string, device uint32) (*authority, error) {
	if inTPM {
		return program.openTPMAuthority(store)
	}
	return program.openAuthority(device)
}

// openTPMAuthority loads the authority's key into the TPM. A YubiKey is
// held by one program at a time, which is what keeps two runs from one
// ledger. A TPM is not, so the key's file is locked for as long as the
// key is held.
func (program program) openTPMAuthority(store string) (*authority, error) {
	path := filepath.Join(store, tpmFolder, tpmKeyName)
	file, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("there is no authority's key at %s, which cayk ca init --tpm makes", path)
	}
	if err != nil {
		return nil, fmt.Errorf("the authority's key can't be read: %v", err)
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		return nil, fmt.Errorf("another cayk ca holds the authority's key, %s", path)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		file.Close()
		return nil, fmt.Errorf("the authority's key can't be read: %v", err)
	}
	stored, err := tpmkey.Decode(contents)
	if err != nil {
		file.Close()
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	tpm, err := program.openTPM()
	if err != nil {
		file.Close()
		return nil, fmt.Errorf("the TPM at %s can't be opened, which takes root or the group the device belongs to: %v", tpmkey.Device, err)
	}
	signer, release, err := tpmkey.Signer(tpm, stored)
	if err != nil {
		tpm.Close()
		file.Close()
		return nil, err
	}
	return &authority{
		signer: signer,
		name:   tpmName,
		folder: tpmFolder,
		close: func() {
			release()
			tpm.Close()
			file.Close()
		},
	}, nil
}

// initTPM has the TPM generate an authority's key, and keeps it in the
// store. It erases nothing, so it asks nothing, and it leaves a key
// that is there alone.
func (program program) initTPM(store string) error {
	folder := filepath.Join(store, tpmFolder)
	path := filepath.Join(folder, tpmKeyName)
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("there is an authority's key at %s already. Whoever trusts it would not know another, so it is only replaced once that file is removed", path)
	}
	if err := prepare(folder); err != nil {
		return err
	}
	tpm, err := program.openTPM()
	if err != nil {
		return fmt.Errorf("the TPM at %s can't be opened, which takes root or the group the device belongs to: %v", tpmkey.Device, err)
	}
	defer tpm.Close()
	// An authority's key outlasts what it signs, so it is on the
	// strongest curve this TPM has.
	template, err := tpmkey.Strongest(tpm)
	if err != nil {
		return err
	}
	stored, err := tpmkey.CreateFrom(tpm, template)
	if err != nil {
		return err
	}
	key, err := stored.SSHKey()
	if err != nil {
		return err
	}
	encoded, err := stored.Encode()
	if err != nil {
		return err
	}
	// O_EXCL, so that a run beside this one does not lose its key to
	// this one's.
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		if _, err = file.Write(encoded); err == nil {
			err = file.Sync()
		}
		if closing := file.Close(); err == nil {
			err = closing
		}
	}
	if err != nil {
		return fmt.Errorf("the authority's key can't be saved: %v", err)
	}
	fmt.Fprintf(program.out, "Authority: %s %s (%s)\n", key.Type(), ssh.FingerprintSHA256(key), tpmName)
	fmt.Fprintf(program.out, "Key: %s, which only this TPM can use\n", path)
	line := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(key)), "\n")
	fmt.Fprintf(program.out, "%s Cayk CA (%s)\n", line, tpmName)
	return nil
}
