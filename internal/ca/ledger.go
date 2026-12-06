package ca

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"time"
)

// A ledger is the authority's record of the requests it has signed, one
// JSON object to a line.
//
// A request carries no challenge, so what makes it single-use is the
// attestation certificate's serial number, which a YubiKey makes anew
// each time: a request whose serial is in the ledger has been signed
// before.
type ledger struct {
	path string
}

// An entry is one signed request, a YubiKey's or a TPM's.
type entry struct {
	Time      time.Time `json:"time"`
	PublicKey string    `json:"publicKey"`

	// What a YubiKey's request attests. AttestationSerial is what a
	// replay is recognized by.
	AttestationSerial string `json:"attestationSerial,omitempty"`
	YubiKeySerial     uint64 `json:"yubiKeySerial,omitempty"`
	Slot              string `json:"slot,omitempty"`
	// AppAttestKeyID names the Mac whose Cayk made the request, and
	// AppAttestCounter orders that Mac's requests. A request from
	// cayk user has neither.
	AppAttestKeyID   string `json:"appAttestKeyId,omitempty"`
	AppAttestCounter uint32 `json:"appAttestCounter,omitempty"`

	// What a TPM's request attests. Host is the host's name by its
	// own word, or User the user's for a request from cayk user
	// --tpm. EndorsementKey names the TPM, and TPMClock orders that
	// TPM's requests.
	Host           string    `json:"host,omitempty"`
	User           string    `json:"user,omitempty"`
	EndorsementKey string    `json:"endorsementKey,omitempty"`
	TPMClock       *tpmClock `json:"tpmClock,omitempty"`

	CertificateSerial uint64   `json:"certificateSerial"`
	Identity          string   `json:"identity"`
	Principals        []string `json:"principals"`
	// ValidBefore is absent for a certificate that does not expire.
	ValidBefore *time.Time `json:"validBefore,omitempty"`
	Authority   string     `json:"authority"`
}

// A tpmClock is a TPM's count of the milliseconds it has been powered,
// and of its resets and restarts, when it certified a key.
type tpmClock struct {
	Clock        uint64 `json:"clock"`
	ResetCount   uint32 `json:"resetCount"`
	RestartCount uint32 `json:"restartCount"`
}

// What ca keeps for an authority is in a folder of its own in ca's
// store, named for the serial number of the YubiKey the authority's
// key is on, or "tpm" for the one in the host's TPM: the ledger of
// what it signed, and the attestation of its key or the key's file.
//
// ca reads and writes the ledger only while it holds the authority's
// key, which one program at a time can: a YubiKey is held by one, and
// the file of a key in the TPM is locked. So two runs can't both take a
// ledger to be as they read it.
const (
	ledgerName      = "ca-ledger.jsonl"
	attestationName = "ca-attestation.pem"
)

// Where ca keeps what it must not lose unless told otherwise. It is
// beside the store of cayk host, so that one host can be both.
const defaultStore = "/var/lib/cayk/ca"

// storeVariable names another folder for the store, which --store does
// too.
const storeVariable = "CAYK_CA_STORE"

// storeFlag gives a command the option that says where the store is.
func storeFlag(flags *flag.FlagSet) *string {
	folder := defaultStore
	if named := os.Getenv(storeVariable); named != "" {
		folder = named
	}
	return flags.String("store", folder, "the `folder` cayk ca keeps each authority's ledger and attestation in, which $"+storeVariable+" names too")
}

// prepare makes an authority's folder, and checks that it can be
// written to before anything is done that must be recorded there.
func prepare(folder string) error {
	err := os.MkdirAll(folder, 0o700)
	if err == nil {
		var probe *os.File
		if probe, err = os.CreateTemp(folder, ".writable-*"); err == nil {
			probe.Close()
			err = os.Remove(probe.Name())
		}
	}
	if err != nil {
		return fmt.Errorf("cayk ca can't keep its records in %s, so name another folder with --store or $%s: %v", filepath.Dir(folder), storeVariable, err)
	}
	return nil
}

// entries reads the whole ledger, which is empty when there is no file
// yet.
func (ledger ledger) entries() ([]entry, error) {
	file, err := os.Open(ledger.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var entries []entry
	scanner := bufio.NewScanner(file)
	scanner.Buffer(nil, 1<<20)
	for line := 1; scanner.Scan(); line++ {
		if len(scanner.Bytes()) == 0 {
			continue
		}
		var found entry
		// A ledger that can't be read can't say a request is
		// new.
		if err := json.Unmarshal(scanner.Bytes(), &found); err != nil {
			return nil, fmt.Errorf("%s, line %d: %v", ledger.path, line, err)
		}
		entries = append(entries, found)
	}
	return entries, scanner.Err()
}

// find returns the entry among entries for an attestation serial, or
// nil when no request with it was signed.
func find(entries []entry, attestationSerial string) *entry {
	if attestationSerial == "" {
		return nil
	}
	for index := range entries {
		if entries[index].AttestationSerial == attestationSerial {
			return &entries[index]
		}
	}
	return nil
}

// nextSerial is the serial number for the next certificate: one more
// than the greatest among entries, and 0 for the first.
func nextSerial(entries []entry) (uint64, error) {
	next := uint64(0)
	for _, entry := range entries {
		if entry.CertificateSerial == math.MaxUint64 {
			return 0, errors.New("the ledger holds the last serial number there is")
		}
		if entry.CertificateSerial >= next {
			next = entry.CertificateSerial + 1
		}
	}
	return next, nil
}

// add records a signed request, and returns only once it is on disk.
func (ledger ledger) add(entry entry) error {
	line, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(ledger.path), 0o700); err != nil {
		return err
	}
	file, err := os.OpenFile(ledger.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(append(line, '\n')); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}
