package request_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ddz/cayk/internal/ca/request"
	"github.com/ddz/cayk/internal/ca/requesttest"
)

// The options that trust a made-up request's authorities.
func options(t *testing.T, made *requesttest.Request) request.Options {
	t.Helper()
	options := request.DefaultOptions()
	var err error
	if options.YubicoAuthorities, err = request.ParseCertificates(made.YubicoCA); err != nil {
		t.Fatal(err)
	}
	roots, err := request.ParseCertificates(made.AppleRoot)
	if err != nil {
		t.Fatal(err)
	}
	options.AppleRoot = roots[0]
	return options
}

func files(made *requesttest.Request) *request.Files {
	return &request.Files{Name: made.Name, PublicKey: made.PublicKey, Attestation: made.Attestation, AppAttest: made.AppAttest}
}

func TestThePinnedAuthoritiesAreTheFiveCertificates(t *testing.T) {
	options := request.DefaultOptions()

	var names []string
	for _, authority := range options.YubicoAuthorities {
		names = append(names, authority.Subject.CommonName)
	}
	want := "Yubico PIV Root CA Serial 263751, Yubico PIV Attestation A 1, Yubico PIV Attestation B 1, Yubico PIV Attestation B2 1"
	if got := strings.Join(names, ", "); got != want {
		t.Errorf("the Yubico authorities are %s", got)
	}
	if got := options.AppleRoot.Subject.CommonName; got != "Apple App Attestation Root CA" {
		t.Errorf("the Apple root is %s", got)
	}
	if options.AppID != "TBB7ALYZ7D.org.theta44.cayk.daemon" || options.AllowDevelopment {
		t.Errorf("the defaults accept %s, development %v", options.AppID, options.AllowDevelopment)
	}
}

func TestARequestAttestsItsKeyAndYubiKey(t *testing.T) {
	made := requesttest.Make(t, requesttest.Spec{})

	facts, err := request.Verify(files(made), options(t, made))
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.HasPrefix(made.PublicKey, []byte(facts.PublicKey.Type()+" ")) || facts.Comment != "Authentication 9A (YubiKey 12345678)" {
		t.Errorf("the key is %s with the comment %q", facts.PublicKey.Type(), facts.Comment)
	}
	if facts.Name != "yubikey-12345678-9A" || facts.YubiKeySerial != 12345678 || facts.Firmware != "5.7.1" {
		t.Errorf("the request is %s from YubiKey %d on firmware %s", facts.Name, facts.YubiKeySerial, facts.Firmware)
	}
	if facts.PINPolicy != "once" || facts.TouchPolicy != "cached" || facts.Slot != "CN=YubiKey PIV Attestation 9a" {
		t.Errorf("the slot is %s with PIN %s and touch %s", facts.Slot, facts.PINPolicy, facts.TouchPolicy)
	}
	if facts.Environment != "production" || facts.Counter != 7 || facts.AppID != requesttest.AppID {
		t.Errorf("App Attest is %s for %s at counter %d", facts.Environment, facts.AppID, facts.Counter)
	}
	if facts.AttestationSerial == "" || facts.KeyID == "" || facts.KeyCertificateExpired {
		t.Errorf("the serial is %q, the key %q, expired %v", facts.AttestationSerial, facts.KeyID, facts.KeyCertificateExpired)
	}
}

func TestTwoRequestsHaveDifferentAttestationSerials(t *testing.T) {
	first, second := requesttest.Make(t, requesttest.Spec{}), requesttest.Make(t, requesttest.Spec{})

	one, err := request.Verify(files(first), options(t, first))
	if err != nil {
		t.Fatal(err)
	}
	two, err := request.Verify(files(second), options(t, second))
	if err != nil {
		t.Fatal(err)
	}

	if one.AttestationSerial == two.AttestationSerial {
		t.Errorf("both have the serial %s", one.AttestationSerial)
	}
}

func TestARequestThatWasChangedIsRefused(t *testing.T) {
	other := requesttest.Make(t, requesttest.Spec{})
	cases := []struct {
		name   string
		spec   requesttest.Spec
		change func(made *requesttest.Request, options *request.Options)
		want   string
	}{
		{
			name: "the attestation file has other line endings",
			change: func(made *requesttest.Request, _ *request.Options) {
				made.Attestation = bytes.ReplaceAll(made.Attestation, []byte("\n"), []byte("\r\n"))
			},
			want: "not the App Attest key's signature over this attestation file",
		},
		{
			name: "the public key is another key",
			change: func(made *requesttest.Request, _ *request.Options) {
				made.PublicKey = other.PublicKey
			},
			want: "for a different key",
		},
		{
			name: "the public key file holds two keys",
			change: func(made *requesttest.Request, _ *request.Options) {
				made.PublicKey = append(append([]byte{}, made.PublicKey...), other.PublicKey...)
			},
			want: "not one SSH public key",
		},
		{
			name: "the YubiKey's attestation is from another YubiKey",
			change: func(made *requesttest.Request, _ *request.Options) {
				made.Attestation, made.PublicKey = other.Attestation, other.PublicKey
			},
			want: "not signed by a Yubico PIV attestation authority",
		},
		{
			name: "the YubiKey's authority is not a pinned one",
			change: func(_ *requesttest.Request, options *request.Options) {
				options.YubicoAuthorities = request.DefaultOptions().YubicoAuthorities
			},
			want: "not signed by a Yubico PIV attestation authority",
		},
		{
			name: "the certificate from slot F9 is missing",
			change: func(made *requesttest.Request, _ *request.Options) {
				made.Attestation = made.Attestation[:bytes.Index(made.Attestation[1:], []byte("-----BEGIN"))+1]
			},
			want: "holds 1 certificates, not 2",
		},
		{
			name: "Apple's root is not the pinned one",
			change: func(_ *requesttest.Request, options *request.Options) {
				options.AppleRoot = request.DefaultOptions().AppleRoot
			},
			want: "not signed by Apple's App Attestation Root CA",
		},
		{
			name: "the App Attest file is another request's",
			change: func(made *requesttest.Request, options *request.Options) {
				made.AppAttest = other.AppAttest
				roots, _ := request.ParseCertificates(other.AppleRoot)
				options.AppleRoot = roots[0]
			},
			want: "not the App Attest key's signature over this attestation file",
		},
		{
			name: "another app made the request",
			spec: requesttest.Spec{AppID: "ABCDE12345.com.example.cayk.daemon"},
			want: "belongs to another app",
		},
		{
			name: "the App Attest key is from the development environment",
			spec: requesttest.Spec{Development: true},
			want: "development environment",
		},
		{
			name: "the assertion's counter is 0",
			change: func(made *requesttest.Request, _ *request.Options) {
				made.Assert(t, 0)
			},
			want: "counter is 0",
		},
		{
			name: "the App Attest file lacks a field",
			change: func(made *requesttest.Request, _ *request.Options) {
				made.AppAttest = bytes.Replace(made.AppAttest, []byte(`"keyId"`), []byte(`"keyIdentifier"`), 1)
			},
			want: "a field is missing",
		},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			made := requesttest.Make(t, item.spec)
			options := options(t, made)
			if item.change != nil {
				item.change(made, &options)
			}

			_, err := request.Verify(files(made), options)

			if err == nil || !strings.Contains(err.Error(), item.want) {
				t.Errorf("the error is %v, which does not say %q", err, item.want)
			}
		})
	}
}

func TestADevelopmentKeyIsAcceptedWhenAllowed(t *testing.T) {
	made := requesttest.Make(t, requesttest.Spec{Development: true})
	options := options(t, made)
	options.AllowDevelopment = true

	facts, err := request.Verify(files(made), options)

	if err != nil || facts.Environment != "development" {
		t.Errorf("the environment is %v, the error %v", facts, err)
	}
}

// Apple's certificate for the key lasts three days, and Cayk keeps the
// key far longer.
func TestAnExpiredKeyCertificateIsNotedAndAccepted(t *testing.T) {
	made := requesttest.Make(t, requesttest.Spec{KeyCertificateExpired: true})

	facts, err := request.Verify(files(made), options(t, made))

	if err != nil {
		t.Fatal(err)
	}
	if !facts.KeyCertificateExpired {
		t.Error("the certificate is not noted as expired")
	}
}

func TestAYubiKeyCertificateThatExpiredIsRefused(t *testing.T) {
	made := requesttest.Make(t, requesttest.Spec{})
	options := options(t, made)
	options.Now = options.Now.AddDate(0, 0, 40)

	_, err := request.Verify(files(made), options)

	if err == nil || !strings.Contains(err.Error(), "certificate is not valid now") {
		t.Errorf("the error is %v", err)
	}
}

func TestARequestIsReadFromAnArchiveOrAFolder(t *testing.T) {
	made := requesttest.Make(t, requesttest.Spec{})
	folder := t.TempDir()
	archive := made.Write(t, folder)
	unpacked := filepath.Join(folder, "unpacked")
	if err := os.Mkdir(unpacked, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string][]byte{
		made.Name + ".pub":             made.PublicKey,
		made.Name + "-attestation.pem": made.Attestation,
		made.Name + "-appattest.json":  made.AppAttest,
		// What ssh-keygen -s leaves beside the key, and what a
		// Mac leaves anywhere.
		made.Name + "-cert.pub": []byte("a certificate\n"),
		".DS_Store":             []byte("clutter"),
	} {
		if err := os.WriteFile(filepath.Join(unpacked, name), contents, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	for _, location := range []string{archive, unpacked} {
		read, err := request.Read(location)
		if err != nil {
			t.Fatalf("%s: %v", location, err)
		}
		if read.Name != made.Name || !bytes.Equal(read.PublicKey, made.PublicKey) ||
			!bytes.Equal(read.Attestation, made.Attestation) || !bytes.Equal(read.AppAttest, made.AppAttest) {
			t.Errorf("%s was not read as it was written", location)
		}
	}
}

func TestSomethingElseIsNotARequest(t *testing.T) {
	folder := t.TempDir()
	text := filepath.Join(folder, "notes.txt")
	if err := os.WriteFile(text, []byte("not a zip archive"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := request.Read(text); err == nil || !strings.Contains(err.Error(), "can't be read as a zip archive") {
		t.Errorf("a text file: %v", err)
	}
	if _, err := request.Read(folder); err == nil || !strings.Contains(err.Error(), "expected one public key") {
		t.Errorf("a folder with no request: %v", err)
	}
}
