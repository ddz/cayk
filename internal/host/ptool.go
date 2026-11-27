package host

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/google/go-tpm/tpm2"
	"gopkg.in/yaml.v3"
)

// tpm2-pkcs11 has no call to certify a key, so the host key is taken
// out of its token as the TPM's own blobs and certified beside it.
// tpm2_ptool, which comes with tpm2-pkcs11, exports them, and with them
// the key's authorization, which the token keeps encrypted under its
// PIN. The private blob is still wrapped by the TPM, so nothing that
// leaves the token is the key.

// keySource says which key of which token is the host key.
type keySource struct {
	token, label string
	// pinFile holds the token's user PIN. A token made with an
	// empty PIN needs none.
	pinFile string
	// store is the folder of the tpm2-pkcs11 store, when it is not
	// where tpm2_ptool looks.
	store string
	// parent is the handle of the token's primary key, when it is
	// not to be read from the export.
	parent uint
}

// An exportedKey is a key as tpm2_ptool exports it.
type exportedKey struct {
	// public and private are a TPM2B_PUBLIC and a TPM2B_PRIVATE, as
	// tpm2-tools has them.
	public, private []byte
	auth            []byte
	// parent is the persistent handle of the token's primary key,
	// and parentName its name, when the export gave one.
	parent     tpm2.TPMHandle
	parentName []byte
	parentAuth []byte
}

// What tpm2_ptool export prints.
type exportOutput struct {
	ObjectAuth    string `yaml:"object-auth"`
	PrimaryObject struct {
		Auth        string `yaml:"auth"`
		IsTransient bool   `yaml:"is_transient"`
	} `yaml:"primary-object"`
}

const ptool = "tpm2_ptool"

func exportKey(source keySource) (*exportedKey, error) {
	tool, err := exec.LookPath(ptool)
	if err != nil {
		return nil, errors.New(ptool + ", which comes with tpm2-pkcs11 and reads its tokens, is not on the path")
	}
	folder, err := os.MkdirTemp("", "cayk-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(folder)
	prefix := filepath.Join(folder, "key")

	arguments := []string{"export", "--format", "tpm2", "--label", source.token, "--key-label", source.label, "--output-prefix", prefix}
	if source.store != "" {
		arguments = append(arguments, "--path", source.store)
	}
	if source.pinFile != "" {
		pin, err := os.ReadFile(source.pinFile)
		if err != nil {
			return nil, fmt.Errorf("the PIN can't be read: %v", err)
		}
		// tpm2_ptool takes the PIN no other way than as an
		// argument.
		arguments = append(arguments, "--userpin", strings.TrimRight(string(pin), "\r\n"))
	}
	command := exec.Command(tool, arguments...)
	var output, complaint bytes.Buffer
	command.Stdout, command.Stderr = &output, &complaint
	if err := command.Run(); err != nil {
		said := strings.TrimSpace(complaint.String())
		if said == "" {
			said = err.Error()
		}
		return nil, fmt.Errorf("%s did not export the key %q of the token %q: %s", ptool, source.label, source.token, said)
	}

	var printed exportOutput
	if err := yaml.Unmarshal(output.Bytes(), &printed); err != nil {
		return nil, fmt.Errorf("what %s printed can't be read: %v", ptool, err)
	}
	key := &exportedKey{auth: []byte(printed.ObjectAuth), parentAuth: []byte(printed.PrimaryObject.Auth)}
	if key.public, err = os.ReadFile(prefix + ".pub"); err != nil {
		return nil, fmt.Errorf("%s exported no public area: %v", ptool, err)
	}
	if key.private, err = os.ReadFile(prefix + ".priv"); err != nil {
		return nil, fmt.Errorf("%s exported no private area: %v", ptool, err)
	}

	if source.parent != 0 {
		key.parent = tpm2.TPMHandle(source.parent)
		return key, nil
	}
	// A token's primary key is persistent unless the token was made
	// otherwise, and then the export names it.
	reference, err := os.ReadFile(prefix + ".tr")
	if err != nil {
		return nil, errors.New("the token's primary key is not a persistent one, which is the only kind cayk host loads a key under")
	}
	if key.parent, key.parentName, err = persistentHandle(reference); err != nil {
		return nil, fmt.Errorf("the token's primary key can't be told from the export, so --parent must give its handle: %v", err)
	}
	return key, nil
}

// persistentHandle reads the handle and name out of a serialized
// ESYS_TR, which is how tpm2-pkcs11 refers to a token's primary key:
// the TPM's handle, in four bytes, then the name as a TPM2B_NAME, then
// what the TSS keeps besides.
func persistentHandle(reference []byte) (tpm2.TPMHandle, []byte, error) {
	if len(reference) < 6 {
		return 0, nil, errors.New("the reference is too short")
	}
	handle := tpm2.TPMHandle(binary.BigEndian.Uint32(reference))
	if handle>>24 != 0x81 {
		return 0, nil, fmt.Errorf("0x%08x is not a persistent handle", uint32(handle))
	}
	size := int(binary.BigEndian.Uint16(reference[4:]))
	if size == 0 || len(reference) < 6+size {
		return 0, nil, errors.New("the reference has no name")
	}
	return handle, reference[6 : 6+size], nil
}
