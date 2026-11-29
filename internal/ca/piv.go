package ca

import (
	"crypto"
	"errors"
	"fmt"
	"strings"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"
)

// The authority's key is in the PIV slot for digital signatures.
var authoritySlot = piv.SlotSignature

const authoritySlotName = "9C"

// An authority is a key that signs certificates, and where it is kept.
type authority struct {
	signer ssh.Signer
	// name says where the key is, as in "YubiKey 12345678, slot
	// 9C".
	name string
	// folder names the authority's folder in the store, where its
	// ledger is: the serial number of the YubiKey the key is on, or
	// "tpm".
	folder string
	// asks is what the key wants of whoever is at the terminal
	// before it signs, if anything.
	asks string
	// close lets go of the key.
	close func()
}

// openYubiKey opens the connected YubiKey, or the one with the given
// serial number when it is not 0, and returns it with its serial
// number. Only one program holds a YubiKey at a time.
func openYubiKey(serial uint32) (*piv.YubiKey, uint32, error) {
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

// openPIVAuthority opens the key in slot 9C of the connected YubiKey,
// or of the one with the given serial number when it is not 0. Nothing
// asks for the PIN until the key signs, when askPIN is called with the
// YubiKey's serial number if the slot wants one.
func openPIVAuthority(serial uint32, askPIN func(serial uint32) (string, error)) (*authority, error) {
	key, serial, err := openYubiKey(serial)
	if err != nil {
		return nil, err
	}

	// Slot metadata gives the key and its policies on firmware 5.3
	// and later. Before that the key comes from the slot's
	// certificate, and the PIN is asked for every time.
	var public crypto.PublicKey
	pinPolicy := piv.PINPolicyAlways
	if info, err := key.KeyInfo(authoritySlot); err == nil {
		public, pinPolicy = info.PublicKey, info.PINPolicy
	} else if certificate, certificateError := key.Certificate(authoritySlot); certificateError == nil {
		public = certificate.PublicKey
	} else {
		key.Close()
		return nil, fmt.Errorf("slot %s of YubiKey %d holds no key that can be read: %v", authoritySlotName, serial, err)
	}
	private, err := key.PrivateKey(authoritySlot, public, piv.KeyAuth{
		PINPrompt: func() (string, error) { return askPIN(serial) },
		PINPolicy: pinPolicy,
	})
	if err != nil {
		key.Close()
		return nil, err
	}
	signing, signs := private.(crypto.Signer)
	if !signs {
		key.Close()
		return nil, fmt.Errorf("the key in slot %s of YubiKey %d does not sign", authoritySlotName, serial)
	}
	signer, err := ssh.NewSignerFromSigner(signing)
	if err != nil {
		key.Close()
		return nil, fmt.Errorf("the key in slot %s of YubiKey %d is of a type SSH has no encoding for: %v", authoritySlotName, serial, err)
	}
	return &authority{
		signer: signer,
		name:   fmt.Sprintf("YubiKey %d, slot %s", serial, authoritySlotName),
		folder: fmt.Sprint(serial),
		asks:   "Enter the YubiKey's PIN if it is asked for, and touch the YubiKey if it blinks.",
		close:  func() { key.Close() },
	}, nil
}

// describeSigningError names a wrong PIN as what it is, with the tries
// left.
func describeSigningError(err error) error {
	var wrong piv.AuthErr
	if errors.As(err, &wrong) {
		if wrong.Retries == 0 {
			return errors.New("the YubiKey refused the PIN, and no tries are left or it is blocked")
		}
		return fmt.Errorf("the PIN is wrong: %d tries are left", wrong.Retries)
	}
	return err
}
