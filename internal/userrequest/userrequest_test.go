package userrequest_test

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ddz/cayk/internal/certs"
	"github.com/ddz/cayk/internal/userrequest"
	"github.com/ddz/cayk/internal/userrequest/userrequesttest"
)

// The options that trust the made-up Yubico of a request from cayk
// user, which has nothing of Apple's.
func yubicoOptions(t *testing.T, made *userrequesttest.Request) userrequest.Options {
	t.Helper()
	options := userrequest.DefaultOptions()
	var err error
	if options.YubicoAuthorities, err = certs.Parse(made.YubicoCA); err != nil {
		t.Fatal(err)
	}
	return options
}

func ecdsaKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// exchange does ECDH with a key in memory, as a YubiKey does with one
// in a slot.
func exchange(t *testing.T, key *ecdsa.PrivateKey) func(*ecdh.PublicKey) ([]byte, error) {
	t.Helper()
	private, err := key.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	return private.ECDH
}

const certificateLine = "ecdsa-sha2-nistp256-cert-v01@openssh.com AAAA a made-up certificate\n"

func wrapFor(t *testing.T, key crypto.Signer) (*userrequesttest.Request, *userrequest.WrappedCertificate) {
	t.Helper()
	made := userrequesttest.Make(t, userrequesttest.Spec{Key: key, NoAppAttest: true})
	facts, err := userrequest.Verify(files(made), yubicoOptions(t, made))
	if err != nil {
		t.Fatal(err)
	}
	if facts.AppAttested {
		t.Error("a request with no App Attest file is said to have one")
	}
	wrapped, err := userrequest.Wrap(files(made), facts, []byte(certificateLine))
	if err != nil {
		t.Fatal(err)
	}
	return made, wrapped
}

func TestAWrappedCertificateOpensWithTheAttestedKey(t *testing.T) {
	for name, curve := range map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384()} {
		t.Run(name, func(t *testing.T) {
			key := ecdsaKey(t, curve)
			made, wrapped := wrapFor(t, key)

			if wrapped.Name != made.Name || !bytes.Equal(wrapped.Attestation, made.Attestation) {
				t.Error("the wrapped certificate does not carry the request's name and attestation")
			}
			if bytes.Contains(wrapped.Certificate, []byte("made-up")) {
				t.Error("the certificate is not encrypted")
			}
			// Through an archive, as it reaches the user.
			location := filepath.Join(t.TempDir(), made.Name+userrequest.WrappedCertificateSuffix)
			if err := wrapped.Write(location); err != nil {
				t.Fatal(err)
			}
			read, err := userrequest.ReadWrappedCertificate(location)
			if err != nil {
				t.Fatal(err)
			}
			opened, err := userrequest.Open(read, key.Public(), exchange(t, key))
			if err != nil {
				t.Fatal(err)
			}
			if string(opened) != certificateLine {
				t.Errorf("it opened as %q", opened)
			}
		})
	}
}

func TestAWrappedCertificateDoesNotOpenOtherwise(t *testing.T) {
	key := ecdsaKey(t, elliptic.P256())
	other := ecdsaKey(t, elliptic.P256())

	t.Run("with another key", func(t *testing.T) {
		_, wrapped := wrapFor(t, key)
		if _, err := userrequest.Open(wrapped, other.Public(), exchange(t, other)); err == nil {
			t.Error("another key opened it")
		}
	})
	t.Run("for another request of the same key", func(t *testing.T) {
		made, wrapped := wrapFor(t, key)
		wrapped.Attestation = made.YubiKey.AttestationFile()
		if _, err := userrequest.Open(wrapped, key.Public(), exchange(t, key)); err == nil {
			t.Error("it opened as the answer to another request")
		}
	})
	t.Run("once it is changed", func(t *testing.T) {
		_, wrapped := wrapFor(t, key)
		wrapped.Certificate[len(wrapped.Certificate)-1] ^= 1
		if _, err := userrequest.Open(wrapped, key.Public(), exchange(t, key)); err == nil {
			t.Error("a changed certificate opened")
		}
	})
}

func TestARequestWithNoAppAttestFile(t *testing.T) {
	t.Run("is refused when one is required", func(t *testing.T) {
		made := userrequesttest.Make(t, userrequesttest.Spec{NoAppAttest: true})
		options := yubicoOptions(t, made)
		options.RequireAppAttest = true

		_, err := userrequest.Verify(files(made), options)

		if err == nil || !strings.Contains(err.Error(), "no App Attest file") {
			t.Errorf("it was not refused for that: %v", err)
		}
	})
	t.Run("is refused for a key no certificate is wrapped for", func(t *testing.T) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		made := userrequesttest.Make(t, userrequesttest.Spec{Key: key, NoAppAttest: true})

		_, err = userrequest.Verify(files(made), yubicoOptions(t, made))

		if err == nil || !strings.Contains(err.Error(), "P-256 or P-384") {
			t.Errorf("it was not refused for that: %v", err)
		}
	})
	t.Run("is read from an archive and written to one", func(t *testing.T) {
		made := userrequesttest.Make(t, userrequesttest.Spec{NoAppAttest: true})
		location := filepath.Join(t.TempDir(), "request.zip")
		if err := files(made).Write(location); err != nil {
			t.Fatal(err)
		}

		read, err := userrequest.Read(location)

		if err != nil {
			t.Fatal(err)
		}
		if read.Name != made.Name || read.AppAttest != nil || !bytes.Equal(read.Attestation, made.Attestation) || !bytes.Equal(read.PublicKey, made.PublicKey) {
			t.Errorf("it was read as %+v", read)
		}
	})
}

func TestAnAttestationSaysWhichYubiKeyAndKey(t *testing.T) {
	key := ecdsaKey(t, elliptic.P384())
	made := userrequesttest.Make(t, userrequesttest.Spec{Key: key, NoAppAttest: true})

	attested, err := userrequest.ReadAttestation(made.Attestation)

	if err != nil {
		t.Fatal(err)
	}
	if attested.YubiKeySerial != userrequesttest.Serial || attested.PINPolicy != 2 || attested.TouchPolicy != 3 {
		t.Errorf("it says %+v", attested)
	}
	if !key.PublicKey.Equal(attested.Key) {
		t.Error("it is of another key")
	}
}
