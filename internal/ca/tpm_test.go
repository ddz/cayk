package ca

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/simulator"
	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/tpmkey"
	"github.com/ddz/cayk/internal/userrequest/userrequesttest"
)

// kept is a TPM that stays open when cayk ca closes it, as a real one
// does between runs.
type kept struct{ transport.TPM }

func (kept) Close() error { return nil }

// tpmCommand runs cayk ca with a simulated TPM for the authority's key,
// and no YubiKey.
func tpmCommand(t *testing.T, tpm transport.TPM, arguments ...string) *run {
	t.Helper()
	run := &run{}
	program := run.program(t, authorityKey(t))
	program.openTPM = func() (transport.TPMCloser, error) { return kept{tpm}, nil }
	run.status = program.run(arguments)
	// Whatever a run loaded, it let go of.
	loaded, err := tpm2.GetCapability{Capability: tpm2.TPMCapHandles, Property: 0x80000000, PropertyCount: 8}.Execute(tpm)
	if err != nil {
		t.Fatal(err)
	}
	if handles, err := loaded.CapabilityData.Data.Handles(); err != nil || len(handles.Handle) != 0 {
		t.Errorf("cayk ca %s left keys loaded in the TPM: %v", arguments[0], err)
	}
	return run
}

func TestAnAuthorityInTheTPM(t *testing.T) {
	tpm, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatalf("the simulated TPM can't be started: %v", err)
	}
	defer tpm.Close()
	folder, store := t.TempDir(), t.TempDir()
	keyFile := filepath.Join(store, "tpm", "ca-key.pem")

	// Before there is a key, the commands say how to get one.
	if run := tpmCommand(t, tpm, "public-key", "--tpm", "--store", store); run.status != 1 || !strings.Contains(run.err.String(), "cayk ca init --tpm makes") {
		t.Errorf("public-key with no key: status %d: %s", run.status, run.err.String())
	}

	made := tpmCommand(t, tpm, "init", "--tpm", "--store", store)
	if made.status != 0 {
		t.Fatalf("init: status %d: %s", made.status, made.err.String())
	}
	if info, err := os.Stat(keyFile); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the key's file: %v, %v", info, err)
	}
	printed := tpmCommand(t, tpm, "public-key", "--tpm", "--store", store)
	authority, comment, _, _, err := ssh.ParseAuthorizedKey(printed.out.Bytes())
	// The simulated TPM has P-521, which is the strongest there is.
	if err != nil || authority.Type() != ssh.KeyAlgoECDSA521 || comment != "Cayk CA (this host's TPM)" {
		t.Fatalf("public-key printed %q: %v", printed.out.String(), err)
	}
	if !strings.Contains(made.out.String(), strings.TrimSpace(printed.out.String())) {
		t.Errorf("init printed another key than public-key: %s", made.out.String())
	}

	// A key that is there is left alone.
	before, _ := os.ReadFile(keyFile)
	if again := tpmCommand(t, tpm, "init", "--tpm", "--store", store); again.status != 1 || !strings.Contains(again.err.String(), "already") {
		t.Errorf("a second init: status %d: %s", again.status, again.err.String())
	}
	if after, _ := os.ReadFile(keyFile); !bytes.Equal(before, after) {
		t.Error("a second init changed the key")
	}

	// It signs as a YubiKey's does, with a ledger of its own.
	archive := userrequesttest.Make(t, userrequesttest.Spec{}).Write(t, folder)
	signed := tpmCommand(t, tpm, append(trusting(folder), "--tpm", "--store", store, "-I", "alice", "-n", "alice", "-V", "+1d", archive)...)
	if signed.status != 0 || signed.opened != 0 {
		t.Fatalf("sign: status %d, YubiKey opened %d times: %s", signed.status, signed.opened, signed.err.String())
	}
	if strings.Contains(signed.err.String(), "PIN") {
		t.Errorf("sign asked for a PIN: %s", signed.err.String())
	}
	certificate, _ := readCertificate(t, filepath.Join(folder, "yubikey-12345678-9A-cert.pub"))
	checker := ssh.CertChecker{
		IsUserAuthority: func(candidate ssh.PublicKey) bool { return bytes.Equal(candidate.Marshal(), authority.Marshal()) },
	}
	if err := checker.CheckCert("alice", certificate); err != nil {
		t.Errorf("the certificate is not valid under the TPM's key: %v", err)
	}
	ledger, err := os.ReadFile(filepath.Join(store, "tpm", "ca-ledger.jsonl"))
	if err != nil || !strings.Contains(string(ledger), `"authority":"`+ssh.FingerprintSHA256(authority)+`"`) {
		t.Errorf("the ledger says %q: %v", ledger, err)
	}

	// While one run holds the key, another does not get it.
	program := (&run{}).program(t, authorityKey(t))
	program.openTPM = func() (transport.TPMCloser, error) { return kept{tpm}, nil }
	held, err := program.openTPMAuthority(store)
	if err != nil {
		t.Fatal(err)
	}
	if second := tpmCommand2(t, tpm, "public-key", "--tpm", "--store", store); second.status != 1 || !strings.Contains(second.err.String(), "another cayk ca holds") {
		t.Errorf("a second run: status %d: %s", second.status, second.err.String())
	}
	held.close()
	if after := tpmCommand(t, tpm, "public-key", "--tpm", "--store", store); after.status != 0 {
		t.Errorf("once the key was let go of: status %d: %s", after.status, after.err.String())
	}

	// A key this TPM did not wrap, as another TPM's is to this one.
	// The simulator is one TPM to a process, so the key is changed
	// in place of being made by another.
	stored, err := tpmkey.Decode(before)
	if err != nil {
		t.Fatal(err)
	}
	stored.Private.Buffer[len(stored.Private.Buffer)-1] ^= 1
	foreign, err := stored.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, foreign, 0o600); err != nil {
		t.Fatal(err)
	}
	if run := tpmCommand(t, tpm, "public-key", "--tpm", "--store", store); run.status != 1 || !strings.Contains(run.err.String(), "did not load the key") {
		t.Errorf("another TPM's key: status %d: %s", run.status, run.err.String())
	}
}

// tpmCommand2 is tpmCommand without the check that nothing is loaded,
// for a run beside one that holds the key.
func tpmCommand2(t *testing.T, tpm transport.TPM, arguments ...string) *run {
	t.Helper()
	run := &run{}
	program := run.program(t, authorityKey(t))
	program.openTPM = func() (transport.TPMCloser, error) { return kept{tpm}, nil }
	run.status = program.run(arguments)
	return run
}
