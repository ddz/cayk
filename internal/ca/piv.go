package ca

import (
	"crypto"
	"fmt"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/pivkey"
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

// openPIVAuthority opens the key in slot 9C of the connected YubiKey,
// or of the one with the given serial number when it is not 0. Nothing
// asks for the PIN until the key signs, when askPIN is called with the
// YubiKey's serial number if the slot wants one.
func openPIVAuthority(serial uint32, askPIN func(serial uint32) (string, error)) (*authority, error) {
	key, serial, err := pivkey.Open(serial)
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
