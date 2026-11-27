package ca

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/ca/requesttest"
	"github.com/ddz/cayk/internal/hostrequest/hostrequesttest"
)

const hostName = "web1.example.com"

// The arguments that sign the host request in folder as web1's,
// trusting its made-up maker.
func hostSignArguments(folder, archive string, more ...string) []string {
	arguments := []string{
		"sign", "--tpm-ca", filepath.Join(folder, "tpm-maker.pem"), "--ledger", filepath.Join(folder, "ca-ledger.jsonl"),
		"-h", "-I", hostName, "-n", hostName + ",web1",
	}
	return append(append(arguments, more...), archive)
}

func TestSignWrapsAHostsCertificateForItsTPM(t *testing.T) {
	needsKeygen(t)
	folder := t.TempDir()
	host := hostrequesttest.Make(t, hostName)
	archive := host.Write(t, folder)
	key := authorityKey(t)

	run := command(t, key, hostSignArguments(folder, archive, "-V", "+2d")...)

	if run.status != 0 {
		t.Fatalf("status %d: %s", run.status, run.err.String())
	}
	for _, want := range []string{"TPM attestation", "Host, by its own word: " + hostName, "Endorsement key: SHA256:", "after 3 resets and 1 restarts", "The reply, which only the request's TPM opens, is"} {
		if !strings.Contains(run.out.String(), want) {
			t.Errorf("the output lacks %q:\n%s", want, run.out.String())
		}
	}
	// The certificate leaves only in the reply.
	entries, err := os.ReadDir(folder)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".pub") {
			t.Errorf("%s was written beside the request", entry.Name())
		}
	}
	reply := filepath.Join(folder, "host-"+hostName+"-reply.zip")
	contents, err := host.Open(reply)
	if err != nil {
		t.Fatalf("the host does not open the reply: %v", err)
	}
	if _, err := hostrequesttest.Make(t, hostName).Open(reply); err == nil {
		t.Error("another host opens the reply")
	}

	parsed, _, _, _, err := ssh.ParseAuthorizedKey(contents)
	if err != nil {
		t.Fatalf("what the reply holds is not a key: %v", err)
	}
	certificate, isCertificate := parsed.(*ssh.Certificate)
	if !isCertificate || certificate.CertType != ssh.HostCert {
		t.Fatalf("what the reply holds is not a host's certificate")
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

	ledger, err := os.ReadFile(filepath.Join(folder, "ca-ledger.jsonl"))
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
	needsKeygen(t)
	folder := t.TempDir()
	host := hostrequesttest.Make(t, hostName)
	archive := host.Write(t, folder)
	key := authorityKey(t)

	for want := uint64(0); want < 2; want++ {
		if run := command(t, key, hostSignArguments(folder, archive)...); run.status != 0 {
			t.Fatalf("status %d: %s", run.status, run.err.String())
		}
		contents, err := host.Open(filepath.Join(folder, "host-"+hostName+"-reply.zip"))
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
	yubiKey := requesttest.Make(t, requesttest.Spec{}).Write(t, folder)
	ledger := filepath.Join(folder, "ca-ledger.jsonl")

	changed := hostrequesttest.Make(t, hostName)
	changed.Request.PublicKey = bytes.Replace(changed.Request.PublicKey, []byte(hostName), []byte("db1.example.com"), 1)
	changedFolder := t.TempDir()
	changedArchive := changed.Write(t, changedFolder)

	for name, test := range map[string]struct {
		arguments []string
		status    int
		says      string
	}{
		"without -h": {
			[]string{"sign", "--tpm-ca", filepath.Join(folder, "tpm-maker.pem"), "--ledger", ledger, "-I", hostName, archive},
			2, "signed with -h",
		},
		"with a YubiKey's request": {
			append(append(trusting(folder), "--tpm-ca", filepath.Join(folder, "tpm-maker.pem"), "-h", "-I", hostName, yubiKey), archive),
			2, "runs of their own",
		},
		"with no maker trusted": {
			[]string{"sign", "--ledger", ledger, "-h", "-I", hostName, archive},
			1, "no TPM maker is trusted",
		},
		"from another maker's TPM": {
			[]string{"sign", "--tpm-ca", filepath.Join(other, "tpm-maker.pem"), "--ledger", ledger, "-h", "-I", hostName, archive},
			1, "does not chain to a trusted TPM maker",
		},
		"with another host's name": {
			append(hostSignArguments(changedFolder, changedArchive), "--ledger", ledger),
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
	if _, err := os.Stat(filepath.Join(folder, "host-"+hostName+"-reply.zip")); err == nil {
		t.Error("a reply was written")
	}
}

func TestVerifyPrintsWhatAHostsRequestAttests(t *testing.T) {
	folder := t.TempDir()
	archive := hostrequesttest.Make(t, hostName).Write(t, folder)

	run := command(t, authorityKey(t), "verify", "--tpm-ca", filepath.Join(folder, "tpm-maker.pem"), archive)

	if run.status != 0 || run.opened != 0 {
		t.Fatalf("status %d, opened %d: %s", run.status, run.opened, run.err.String())
	}
	for _, want := range []string{"Public key: ecdsa-sha2-nistp256 SHA256:", "serial 5eed, from CN=Made-up TPM Maker Root", "TPM firmware: 0x7003e", "only the reply shows", "Verified."} {
		if !strings.Contains(run.out.String(), want) {
			t.Errorf("the output lacks %q:\n%s", want, run.out.String())
		}
	}
}
