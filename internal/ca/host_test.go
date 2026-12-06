package ca

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/hostrequest/hostrequesttest"
	"github.com/ddz/cayk/internal/userrequest/userrequesttest"
)

const hostName = "web1.example.com"

// The arguments that sign the host request in folder as web1's,
// trusting its made-up maker.
func hostSignArguments(folder, archive string, more ...string) []string {
	arguments := []string{
		"sign", "--tpm-ca", filepath.Join(folder, "tpm-maker.pem"), "--store", folder,
		"-I", hostName, "-n", hostName + ",web1",
	}
	return append(append(arguments, more...), archive)
}

func TestSignWrapsAHostsCertificateForItsTPM(t *testing.T) {
	folder := t.TempDir()
	host := hostrequesttest.Make(t, hostName)
	archive := host.Write(t, folder)
	key := authorityKey(t)

	run := command(t, key, hostSignArguments(folder, archive, "-V", "+2d")...)

	if run.status != 0 {
		t.Fatalf("status %d: %s", run.status, run.err.String())
	}
	for _, want := range []string{"TPM attestation", "Host, by its own word: " + hostName, "Endorsement key: SHA256:", "after 3 resets and 1 restarts", "The wrapped certificate, which only the request's TPM opens, is"} {
		if !strings.Contains(run.out.String(), want) {
			t.Errorf("the output lacks %q:\n%s", want, run.out.String())
		}
	}
	// The certificate leaves only wrapped.
	entries, err := os.ReadDir(folder)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".pub") {
			t.Errorf("%s was written beside the request", entry.Name())
		}
	}
	wrapped := filepath.Join(folder, "host-"+hostName+"-cert.zip")
	contents, err := host.Open(wrapped)
	if err != nil {
		t.Fatalf("the host does not open the wrapped certificate: %v", err)
	}
	if _, err := hostrequesttest.Make(t, hostName).Open(wrapped); err == nil {
		t.Error("another host opens the wrapped certificate")
	}

	parsed, _, _, _, err := ssh.ParseAuthorizedKey(contents)
	if err != nil {
		t.Fatalf("what was wrapped is not a key: %v", err)
	}
	certificate, isCertificate := parsed.(*ssh.Certificate)
	if !isCertificate || certificate.CertType != ssh.HostCert {
		t.Fatalf("what was wrapped is not a host's certificate")
	}
	authority, _ := ssh.NewPublicKey(key.Public())
	checker := ssh.CertChecker{
		IsHostAuthority: func(candidate ssh.PublicKey, _ string) bool {
			return bytes.Equal(candidate.Marshal(), authority.Marshal())
		},
	}
	if err := checker.CheckCert("web1", certificate); err != nil {
		t.Errorf("web1's certificate is not valid: %v", err)
	}
	if !bytes.Equal(certificate.SignatureKey.Marshal(), authority.Marshal()) {
		t.Error("the certificate was not signed by the authority's key")
	}
	if !bytes.Equal(certificate.Key.Marshal(), host.HostKey.Marshal()) {
		t.Error("the certificate is for another key than the host's")
	}
	if certificate.KeyId != hostName || certificate.Serial != 0 {
		t.Errorf("the identity is %q and the serial number %d", certificate.KeyId, certificate.Serial)
	}

	ledger, err := os.ReadFile(ledgerIn(folder))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"host":"` + hostName + `"`, `"endorsementKey":"SHA256:`, `"tpmClock":{"clock":123456,"resetCount":3,"restartCount":1}`, `"principals":["` + hostName + `","web1"]`} {
		if !strings.Contains(string(ledger), want) {
			t.Errorf("the ledger lacks %s: %s", want, ledger)
		}
	}
	if strings.Contains(string(ledger), "yubiKeySerial") || strings.Contains(string(ledger), "attestationSerial") {
		t.Errorf("the ledger gives a host a YubiKey's facts: %s", ledger)
	}
}

// A host sends its request again for a new certificate, which a
// YubiKey's request can't be.
func TestAHostsRequestIsSignedAgain(t *testing.T) {
	folder := t.TempDir()
	host := hostrequesttest.Make(t, hostName)
	archive := host.Write(t, folder)
	key := authorityKey(t)

	for want := uint64(0); want < 2; want++ {
		if run := command(t, key, hostSignArguments(folder, archive)...); run.status != 0 {
			t.Fatalf("status %d: %s", run.status, run.err.String())
		}
		contents, err := host.Open(filepath.Join(folder, "host-"+hostName+"-cert.zip"))
		if err != nil {
			t.Fatal(err)
		}
		parsed, _, _, _, err := ssh.ParseAuthorizedKey(contents)
		if err != nil {
			t.Fatal(err)
		}
		if serial := parsed.(*ssh.Certificate).Serial; serial != want {
			t.Errorf("the certificate has the serial number %d, not %d", serial, want)
		}
	}
}

func TestAHostsRequestThatIsNotSigned(t *testing.T) {
	folder := t.TempDir()
	host := hostrequesttest.Make(t, hostName)
	archive := host.Write(t, folder)
	other := t.TempDir()
	hostrequesttest.Make(t, "elsewhere").Write(t, other)
	ledger := ledgerIn(folder)

	changed := hostrequesttest.Make(t, hostName)
	changed.Request.PublicKey = bytes.Replace(changed.Request.PublicKey, []byte(hostName), []byte("db1.example.com"), 1)
	changedFolder := t.TempDir()
	changedArchive := changed.Write(t, changedFolder)

	for name, test := range map[string]struct {
		arguments []string
		status    int
		says      string
	}{
		"with no maker trusted": {
			[]string{"sign", "--store", folder, "-I", hostName, "-n", hostName, archive},
			1, "no TPM maker is trusted",
		},
		"from another maker's TPM": {
			[]string{"sign", "--tpm-ca", filepath.Join(other, "tpm-maker.pem"), "--store", folder, "-I", hostName, "-n", hostName, archive},
			1, "does not chain to a trusted TPM maker",
		},
		"with another host's name": {
			append(hostSignArguments(changedFolder, changedArchive), "--store", folder),
			1, "made for another public key file",
		},
	} {
		run := command(t, authorityKey(t), test.arguments...)
		if run.status != test.status || !strings.Contains(run.err.String(), test.says) || run.opened != 0 {
			t.Errorf("%s: status %d, opened %d: %s", name, run.status, run.opened, run.err.String())
		}
	}
	if _, err := os.Stat(ledger); err == nil {
		t.Error("a ledger was written")
	}
	if _, err := os.Stat(filepath.Join(folder, "host-"+hostName+"-cert.zip")); err == nil {
		t.Error("a wrapped certificate was written")
	}
}

// Each request of a run gets the certificate of its kind.
func TestAUsersAndAHostsRequestAreSignedInOneRun(t *testing.T) {
	folder := t.TempDir()
	host := hostrequesttest.Make(t, hostName)
	archive := host.Write(t, folder)
	yubiKey := userrequesttest.Make(t, userrequesttest.Spec{}).Write(t, folder)

	run := command(t, authorityKey(t), append(trusting(folder), "--tpm-ca", filepath.Join(folder, "tpm-maker.pem"), "-I", "both", "-n", "both", yubiKey, archive)...)

	if run.status != 0 {
		t.Fatalf("status %d: %s", run.status, run.err.String())
	}
	user, _ := readCertificate(t, filepath.Join(folder, "yubikey-12345678-9A-cert.pub"))
	if _, pty := user.Extensions["permit-pty"]; user.CertType != ssh.UserCert || user.Serial != 0 || !pty {
		t.Errorf("the user's certificate is of type %d, numbered %d, and permits %v", user.CertType, user.Serial, user.Extensions)
	}
	contents, err := host.Open(filepath.Join(folder, "host-"+hostName+"-cert.zip"))
	if err != nil {
		t.Fatal(err)
	}
	parsed, _, _, _, err := ssh.ParseAuthorizedKey(contents)
	if err != nil {
		t.Fatal(err)
	}
	if certificate := parsed.(*ssh.Certificate); certificate.CertType != ssh.HostCert || certificate.Serial != 1 || len(certificate.Extensions) != 0 {
		t.Errorf("the host's certificate is of type %d, numbered %d, and permits %v", certificate.CertType, certificate.Serial, certificate.Extensions)
	}
}

func TestVerifyPrintsWhatAHostsRequestAttests(t *testing.T) {
	folder := t.TempDir()
	archive := hostrequesttest.Make(t, hostName).Write(t, folder)

	run := command(t, authorityKey(t), "verify", "--tpm-ca", filepath.Join(folder, "tpm-maker.pem"), archive)

	if run.status != 0 || run.opened != 0 {
		t.Fatalf("status %d, opened %d: %s", run.status, run.opened, run.err.String())
	}
	for _, want := range []string{"Public key: ecdsa-sha2-nistp256 SHA256:", "serial 5eed, from CN=Made-up TPM Maker Root", "TPM firmware: 0x7003e", "only the wrapped certificate shows", "Verified."} {
		if !strings.Contains(run.out.String(), want) {
			t.Errorf("the output lacks %q:\n%s", want, run.out.String())
		}
	}
}

// A user's request for a key in a TPM, as cayk user --tpm makes one, is
// answered with a user's certificate, wrapped as a host's is.
func TestSignWrapsAUsersCertificateForTheirTPM(t *testing.T) {
	folder := t.TempDir()
	machine := hostrequesttest.MakeUser(t, "laptop", "alice@laptop")
	archive := machine.Write(t, folder)
	key := authorityKey(t)
	arguments := []string{"sign", "--tpm-ca", filepath.Join(folder, "tpm-maker.pem"), "--store", folder, "-I", "alice@example.com", "-n", "alice", archive}

	run := command(t, key, arguments...)

	if run.status != 0 {
		t.Fatalf("status %d: %s", run.status, run.err.String())
	}
	if !strings.Contains(run.out.String(), "User, by their own word: alice@laptop") || strings.Contains(run.out.String(), "Host, by its own word") {
		t.Errorf("the output does not say whose request it is:\n%s", run.out.String())
	}
	contents, err := machine.Open(filepath.Join(folder, "tpm-laptop-cert.zip"))
	if err != nil {
		t.Fatalf("the machine does not open the wrapped certificate: %v", err)
	}
	parsed, comment, _, _, err := ssh.ParseAuthorizedKey(contents)
	if err != nil {
		t.Fatalf("what was wrapped is not a key: %v", err)
	}
	certificate, isCertificate := parsed.(*ssh.Certificate)
	if !isCertificate || certificate.CertType != ssh.UserCert {
		t.Fatalf("what was wrapped is not a user's certificate")
	}
	if !bytes.Equal(certificate.Key.Marshal(), machine.HostKey.Marshal()) || comment != "alice@laptop" {
		t.Errorf("the certificate is for another key, or has the comment %q", comment)
	}
	// It permits what a user's certificate does unless told
	// otherwise, which a host's has none of.
	if _, permits := certificate.Extensions["permit-pty"]; !permits {
		t.Errorf("the certificate permits %v", certificate.Extensions)
	}
	ledger, err := os.ReadFile(ledgerIn(folder))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ledger), `"user":"alice@laptop"`) || strings.Contains(string(ledger), `"host":`) {
		t.Errorf("the ledger does not record a user's request: %s", ledger)
	}

	// It has no App Attest file, and is refused where one is
	// required.
	if run := command(t, key, append([]string{"sign", "--require-app-attest"}, arguments[1:]...)...); run.status == 0 || !strings.Contains(run.err.String(), "it has no App Attest file") {
		t.Errorf("with --require-app-attest: status %d: %s", run.status, run.err.String())
	}
}

// Whose key a request is for is part of what its TPM certified.
func TestARequestRenamedFromAHostsToAUsersIsRefused(t *testing.T) {
	folder := t.TempDir()
	host := hostrequesttest.Make(t, hostName)
	host.Request.Name = "tpm-" + hostName
	archive := host.Write(t, folder)

	run := command(t, authorityKey(t), hostSignArguments(folder, archive)...)

	if run.status == 0 || !strings.Contains(run.err.String(), "for a request of another name") {
		t.Errorf("status %d: %s", run.status, run.err.String())
	}
}
