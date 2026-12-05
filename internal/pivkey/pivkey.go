// Package pivkey is what cayk ca and cayk user share of reaching a
// YubiKey's PIV application: opening the YubiKey, asking for its PIN,
// and saying what went wrong.
package pivkey

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/term"
)

// Open opens the connected YubiKey, or the one with the given
// serial number when it is not 0, and returns it with its serial
// number. Only one program holds a YubiKey at a time.
func Open(serial uint32) (*piv.YubiKey, uint32, error) {
	readers, err := piv.Cards()
	if err != nil {
		return nil, 0, fmt.Errorf("smart cards can't be listed: %v", err)
	}
	var opened []*piv.YubiKey
	var serials []uint32
	var failure error
	for _, reader := range readers {
		if !strings.Contains(strings.ToLower(reader), "yubikey") {
			continue
		}
		// A YubiKey another program holds, as caykd holds the
		// ones it knows, can't be opened.
		key, err := piv.Open(reader)
		if err != nil {
			failure = fmt.Errorf("%s can't be opened: %v", reader, err)
			continue
		}
		found, err := key.Serial()
		if err != nil {
			failure = fmt.Errorf("%s gives no serial number: %v", reader, err)
			key.Close()
			continue
		}
		if serial != 0 && found != serial {
			key.Close()
			continue
		}
		opened = append(opened, key)
		serials = append(serials, found)
	}
	switch {
	case len(opened) == 0 && failure != nil:
		return nil, 0, failure
	case len(opened) == 0 && serial != 0:
		return nil, 0, fmt.Errorf("YubiKey %d is not connected", serial)
	case len(opened) == 0:
		return nil, 0, errors.New("no YubiKey is connected")
	case len(opened) > 1:
		for _, key := range opened {
			key.Close()
		}
		return nil, 0, fmt.Errorf("%d YubiKeys are connected, with serial numbers %v: name one with --device", len(opened), serials)
	}
	return opened[0], serials[0], nil
}

// Each opens every connected YubiKey that no other program holds, one
// after another, and gives each to visit with its serial number, for
// as long as visit runs. It returns what it could not open.
func Each(visit func(key *piv.YubiKey, serial uint32)) []error {
	readers, err := piv.Cards()
	if err != nil {
		return []error{fmt.Errorf("smart cards can't be listed: %v", err)}
	}
	var failures []error
	for _, reader := range readers {
		if !strings.Contains(strings.ToLower(reader), "yubikey") {
			continue
		}
		key, err := piv.Open(reader)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s can't be opened: %v", reader, err))
			continue
		}
		if serial, err := key.Serial(); err != nil {
			failures = append(failures, fmt.Errorf("%s gives no serial number: %v", reader, err))
		} else {
			visit(key, serial)
		}
		key.Close()
	}
	return failures
}

var errNoTerminal = errors.New("there is no terminal to ask for the PIN on")

// AskPIN reads the PIN from the terminal, without showing it. It is
// given to the YubiKey and kept nowhere.
func AskPIN(serial uint32) (string, error) {
	terminal, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", errNoTerminal
	}
	defer terminal.Close()
	fmt.Fprintf(terminal, "PIN for YubiKey %d: ", serial)
	pin, err := term.ReadPassword(int(terminal.Fd()))
	fmt.Fprintln(terminal)
	if err != nil {
		return "", err
	}
	// An empty PIN would still cost one of the tries.
	if len(pin) == 0 {
		return "", errors.New("no PIN was entered")
	}
	return string(pin), nil
}

// DescribeError names a wrong PIN as what it is, with the tries
// left.
func DescribeError(err error) error {
	var wrong piv.AuthErr
	if errors.As(err, &wrong) {
		if wrong.Retries == 0 {
			return errors.New("the YubiKey refused the PIN, and no tries are left or it is blocked")
		}
		return fmt.Errorf("the PIN is wrong: %d tries are left", wrong.Retries)
	}
	return err
}
