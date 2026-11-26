package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// A ledger is the authority's record of the requests it has signed, one JSON object to a line.
//
// A request carries no challenge, so what makes it single-use is the attestation certificate's
// serial number, which a YubiKey makes anew each time: a request whose serial is in the ledger
// has been signed before.
type ledger struct {
	path string
}

// An entry is one signed request.
type entry struct {
	Time time.Time `json:"time"`
	// AttestationSerial is what a replay is recognized by.
	AttestationSerial string `json:"attestationSerial"`
	YubiKeySerial     uint64 `json:"yubiKeySerial"`
	Slot              string `json:"slot"`
	PublicKey         string `json:"publicKey"`
	// AppAttestKeyID names the Mac whose Cayk made the request, and AppAttestCounter orders
	// that Mac's requests.
	AppAttestKeyID   string `json:"appAttestKeyId"`
	AppAttestCounter uint32 `json:"appAttestCounter"`

	CertificateSerial uint64    `json:"certificateSerial"`
	Identity          string    `json:"identity"`
	Principals        []string  `json:"principals"`
	ValidBefore       time.Time `json:"validBefore"`
	Authority         string    `json:"authority"`
}

// defaultLedgerPath is in the user's configuration folder.
func defaultLedgerPath() (string, error) {
	folder, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(folder, "cayk-ca", "signed.jsonl"), nil
}

// find returns the entry for an attestation serial, or nil when no request with it was signed.
func (ledger ledger) find(attestationSerial string) (*entry, error) {
	file, err := os.Open(ledger.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(nil, 1<<20)
	for line := 1; scanner.Scan(); line++ {
		if len(scanner.Bytes()) == 0 {
			continue
		}
		var found entry
		// A ledger that can't be read can't say a request is new.
		if err := json.Unmarshal(scanner.Bytes(), &found); err != nil {
			return nil, fmt.Errorf("%s, line %d: %v", ledger.path, line, err)
		}
		if found.AttestationSerial == attestationSerial {
			return &found, nil
		}
	}
	return nil, scanner.Err()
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
