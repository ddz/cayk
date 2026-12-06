package user

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/simulator"
	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/hostrequest"
	"github.com/ddz/cayk/internal/tpmattest/tpmattesttest"
)

// The tests of --tpm run cayk user against a simulated TPM, whose
// endorsement key a made-up maker certifies, with the authority's half
// of the exchange from hostrequest.

// machine is a simulated TPM, as the machine alice works at has one,
// and the store cayk user keeps her key in.
type machine struct {
	t     *testing.T
	tpm   transport.TPMCloser
	maker *x509.Certificate
	store string
}

// keptOpen is a TPM that stays open when cayk user closes it, as a real
// one does between runs.
type keptOpen struct{ transport.TPM }

func (keptOpen) Close() error { return nil }

func newMachine(t *testing.T) *machine {
	t.Helper()
	tpm, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatalf("the simulated TPM can't be started: %v", err)
	}
	t.Cleanup(func() { tpm.Close() })
	return &machine{t: t, tpm: tpm, maker: tpmattesttest.CertifiedTPM(t, tpm).Certificate, store: filepath.Join(t.TempDir(), "store")}
}

// program is cayk user on the machine, which is laptop, as alice.
func (machine *machine) program(run *run) program {
	return program{
		out:      &run.out,
		err:      &run.err,
		openTPM:  func() (transport.TPMCloser, error) { return keptOpen{machine.tpm}, nil },
		hostname: func() (string, error) { return "laptop", nil },
		username: func() string { return "alice" },
		now:      time.Now,
	}
}

// run runs a command of cayk user with --tpm and the machine's store.
func (machine *machine) run(command string, arguments ...string) *run {
	run := &run{}
	run.status = machine.program(run).run(append([]string{command, "--tpm", "--store", machine.store}, arguments...))
	return run
}

// succeed runs a command that is to succeed.
func (machine *machine) succeed(command string, arguments ...string) *run {
	machine.t.Helper()
	run := machine.run(command, arguments...)
	if run.status != 0 {
		machine.t.Fatalf("%s: status %d: %s", command, run.status, run.err.String())
	}
	return run
}

// request has cayk user make a request, and returns where it is.
func (machine *machine) request(arguments ...string) string {
	machine.t.Helper()
	location := filepath.Join(machine.t.TempDir(), "tpm-alice-laptop.zip")
	machine.succeed("request", append([]string{"--output", location}, arguments...)...)
	return location
}

// answer is the authority's half: it verifies the request at location
// against the maker, signs a certificate for it with a new key, and
// wraps that for the request's TPM. It returns where the wrapped
// certificate is, and the authority's key. change alters the
// certificate before it is signed.
func (machine *machine) answer(location string, change func(*ssh.Certificate)) (string, ssh.PublicKey) {
	machine.t.Helper()
	request, err := hostrequest.Read(location)
	if err != nil {
		machine.t.Fatal(err)
	}
	facts, err := hostrequest.Verify(request, hostrequest.Options{Roots: []*x509.Certificate{machine.maker}, Now: time.Now()})
	if err != nil {
		machine.t.Fatalf("the authority refuses the request: %v", err)
	}
	if !facts.User {
		machine.t.Fatalf("the request is not a user's")
	}
	signer := newAuthority(machine.t).signer
	certificate := &ssh.Certificate{
		Key:             facts.PublicKey,
		Serial:          3,
		CertType:        ssh.UserCert,
		KeyId:           "alice@example.com",
		ValidPrincipals: []string{"alice"},
		ValidAfter:      uint64(time.Now().Add(-time.Minute).Unix()),
		ValidBefore:     uint64(time.Now().Add(time.Hour).Unix()),
	}
	if change != nil {
		change(certificate)
	}
	if err := certificate.SignCert(rand.Reader, signer); err != nil {
		machine.t.Fatal(err)
	}
	line := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(certificate)), "\n") + " " + facts.Comment + "\n"
	wrapped, err := hostrequest.Wrap(request, facts, []byte(line), rand.Reader)
	if err != nil {
		machine.t.Fatal(err)
	}
	output := filepath.Join(filepath.Dir(location), request.Name+hostrequest.WrappedCertificateSuffix)
	if err := wrapped.Write(output); err != nil {
		machine.t.Fatal(err)
	}
	return output, signer.PublicKey()
}

// agent runs cayk user agent --tpm on the machine.
func (machine *machine) agent() *running {
	machine.t.Helper()
	folder, err := os.MkdirTemp("", "cayk")
	if err != nil {
		machine.t.Fatal(err)
	}
	machine.t.Cleanup(func() { os.RemoveAll(folder) })
	running := &running{}
	stopping := make(chan struct{})
	program := machine.program(&run{})
	program.out, program.err = &running.out, &running.err
	program.wait = func() { <-stopping }
	program.hangup = func(do func()) func() {
		running.hangup = do
		return func() {}
	}
	return serve(machine.t, running, program, stopping, []string{"agent", "--store", machine.store, "--socket", filepath.Join(folder, "agent.sock"), "--tpm"})
}

func parseKey(t *testing.T, line []byte) (ssh.PublicKey, string) {
	t.Helper()
	key, comment, _, _, err := ssh.ParseAuthorizedKey(line)
	if err != nil {
		t.Fatalf("%q is not a public key: %v", line, err)
	}
	return key, comment
}

func TestTheTPMGeneratesTheKeyOnceAndKeepsItForItsOwner(t *testing.T) {
	machine := newMachine(t)

	first, comment := parseKey(t, machine.succeed("public-key").out.Bytes())
	second, _ := parseKey(t, machine.succeed("public-key").out.Bytes())

	if first.Type() != ssh.KeyAlgoECDSA384 || comment != "alice@laptop" {
		t.Errorf("the key is %s with the comment %q", first.Type(), comment)
	}
	if !bytes.Equal(first.Marshal(), second.Marshal()) {
		t.Error("a second run printed another key")
	}
	info, err := os.Stat(filepath.Join(machine.store, "tpm-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("the key's file has the mode %o", info.Mode().Perm())
	}
	kept, err := os.ReadFile(filepath.Join(machine.store, "tpm.pub"))
	if err != nil {
		t.Fatal(err)
	}
	if key, _ := parseKey(t, kept); !bytes.Equal(key.Marshal(), first.Marshal()) {
		t.Error("the public key that is kept is another")
	}
	// A comment that was given stays until another is.
	machine.succeed("public-key", "--comment", "alice at work")
	if _, comment := parseKey(t, machine.succeed("public-key").out.Bytes()); comment != "alice at work" {
		t.Errorf("the comment is %q", comment)
	}
}

func TestATPMsRequestIsAUsersAndItsCertificateIsImported(t *testing.T) {
	machine := newMachine(t)

	location := machine.request()

	request, err := hostrequest.Read(location)
	if err != nil {
		t.Fatal(err)
	}
	if request.Name != "tpm-alice-laptop" || !request.ForUser() {
		t.Errorf("the request is named %q", request.Name)
	}
	wrapped, authority := machine.answer(location, nil)
	authorityFile := filepath.Join(t.TempDir(), "authority.pub")
	if err := os.WriteFile(authorityFile, ssh.MarshalAuthorizedKey(authority), 0o644); err != nil {
		t.Fatal(err)
	}
	imported := machine.succeed("import", "--authority", authorityFile, wrapped)

	for _, want := range []string{"Identity: alice@example.com, serial 3", "Principals: alice", filepath.Join(machine.store, "tpm-cert.pub")} {
		if !strings.Contains(imported.out.String(), want) {
			t.Errorf("import's output lacks %q:\n%s", want, imported.out.String())
		}
	}
	certificate, comment, err := readCertificate(filepath.Join(machine.store, "tpm-cert.pub"))
	if err != nil {
		t.Fatal(err)
	}
	key, _ := parseKey(t, machine.succeed("public-key").out.Bytes())
	if !bytes.Equal(certificate.Key.Marshal(), key.Marshal()) || comment != "alice@laptop" {
		t.Errorf("the certificate that is kept is for another key, or has the comment %q", comment)
	}

	// config and list go by what is kept, with no option.
	configured := command(t, nil, "", "config", "--store", machine.store)
	for _, want := range []string{"IdentityFile " + filepath.Join(machine.store, "tpm.pub"), "CertificateFile " + filepath.Join(machine.store, "tpm-cert.pub")} {
		if !strings.Contains(configured.out.String(), "\n"+want+"\n") {
			t.Errorf("config's output lacks the line %q:\n%s", want, configured.out.String())
		}
	}
}

func TestARequestRenamedAsAHostsIsRefused(t *testing.T) {
	machine := newMachine(t)
	request, err := hostrequest.Read(machine.request())
	if err != nil {
		t.Fatal(err)
	}

	request.Name = "host-laptop"

	_, err = hostrequest.Verify(request, hostrequest.Options{Roots: []*x509.Certificate{machine.maker}, Now: time.Now()})
	if err == nil || !strings.Contains(err.Error(), "for a request of another name") {
		t.Errorf("a user's request that is named as a host's: %v", err)
	}
}

func TestTheTPMAgentOffersTheKeyAndThenItsCertificate(t *testing.T) {
	machine := newMachine(t)
	agent := machine.agent()

	// The agent had the TPM generate the key, and offers it alone.
	offered, err := agent.List()
	if err != nil || len(offered) != 1 {
		t.Fatalf("the agent offers %d keys: %v", len(offered), err)
	}
	key := identity(t, offered[0])
	if kept, _ := parseKey(t, machine.succeed("public-key").out.Bytes()); !bytes.Equal(kept.Marshal(), key.Marshal()) {
		t.Fatal("the agent offers another key than public-key prints")
	}
	if offered[0].Comment != "alice@laptop" {
		t.Errorf("the key's comment is %q", offered[0].Comment)
	}
	if !strings.Contains(agent.out.String(), "Key: ecdsa-sha2-nistp384 "+ssh.FingerprintSHA256(key)) || strings.Contains(agent.out.String(), "Certificate:") {
		t.Errorf("the agent printed:\n%s", agent.out.String())
	}
	data := []byte("what ssh has signed")
	signature, err := agent.Sign(key, data)
	if err != nil {
		t.Fatalf("the agent did not sign: %v", err)
	}
	if err := key.Verify(data, signature); err != nil {
		t.Errorf("the signature does not verify: %v", err)
	}

	// A certificate that is imported while it runs is offered from
	// then on, before the key.
	wrapped, _ := machine.answer(machine.request(), nil)
	machine.succeed("import", wrapped)
	offered, err = agent.List()
	if err != nil || len(offered) != 2 {
		t.Fatalf("the agent offers %d keys: %v", len(offered), err)
	}
	certificate, isCertificate := identity(t, offered[0]).(*ssh.Certificate)
	if !isCertificate || certificate.KeyId != "alice@example.com" {
		t.Fatalf("the first of what the agent offers is not the certificate")
	}
	signature, err = agent.Sign(certificate, data)
	if err != nil {
		t.Fatalf("the agent did not sign for the certificate: %v", err)
	}
	if err := key.Verify(data, signature); err != nil {
		t.Errorf("the signature does not verify: %v", err)
	}

	// It signs with no other key, and ssh-add -D is no error.
	other := newAuthority(t).signer.PublicKey()
	if _, err := agent.Sign(other, data); err == nil {
		t.Error("the agent signed for a key it does not offer")
	}
	if err := agent.RemoveAll(); err != nil {
		t.Errorf("ssh-add -D: %v", err)
	}
	// A hangup signal, which a service's reload sends, is taken and
	// does not end it.
	if agent.hangup == nil {
		t.Fatal("the agent takes no hangup signal, which ends a program that takes none")
	}
	agent.hangup()
	if offered, err := agent.List(); err != nil || len(offered) != 2 {
		t.Errorf("after a hangup the agent offers %d keys: %v", len(offered), err)
	}
	if status := agent.stop(); status != 0 {
		t.Errorf("the agent ended with status %d: %s", status, agent.err.String())
	}
}

func TestTheTPMAgentOffersNoCertificateThatHasExpired(t *testing.T) {
	machine := newMachine(t)
	wrapped, _ := machine.answer(machine.request(), nil)
	machine.succeed("import", wrapped)
	agent := machine.agent()
	// The certificate ends while the agent runs.
	contents, err := os.ReadFile(filepath.Join(machine.store, "tpm.pub"))
	if err != nil {
		t.Fatal(err)
	}
	key, _ := parseKey(t, contents)
	expired := &ssh.Certificate{
		Key: key, CertType: ssh.UserCert, KeyId: "alice@example.com", ValidPrincipals: []string{"alice"},
		ValidAfter: uint64(time.Now().Add(-time.Hour).Unix()), ValidBefore: uint64(time.Now().Add(-time.Minute).Unix()),
	}
	if err := expired.SignCert(rand.Reader, newAuthority(t).signer); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(machine.store, "tpm-cert.pub"), ssh.MarshalAuthorizedKey(expired), 0o644); err != nil {
		t.Fatal(err)
	}

	offered, err := agent.List()

	if err != nil || len(offered) != 1 {
		t.Fatalf("the agent offers %d keys: %v", len(offered), err)
	}
	if _, isCertificate := identity(t, offered[0]).(*ssh.Certificate); isCertificate {
		t.Error("the agent offers a certificate that has expired")
	}
}

func TestWhatImportRefusesOfATPMsCertificate(t *testing.T) {
	machine := newMachine(t)
	location := machine.request()
	other := newAuthority(t).signer.PublicKey()

	for name, test := range map[string]struct {
		change func(*ssh.Certificate)
		want   string
	}{
		"a host's certificate":          {func(certificate *ssh.Certificate) { certificate.CertType = ssh.HostCert }, "it is a host's certificate, not a user's"},
		"a certificate for another key": {func(certificate *ssh.Certificate) { certificate.Key = other }, "it is for another key than the one in this machine's TPM"},
		"an expired certificate": {func(certificate *ssh.Certificate) {
			certificate.ValidBefore = uint64(time.Now().Add(-time.Second).Unix())
		}, "expired"},
	} {
		wrapped, _ := machine.answer(location, test.change)
		run := machine.run("import", wrapped)
		if run.status == 0 || !strings.Contains(run.err.String(), test.want) {
			t.Errorf("%s: status %d: %s", name, run.status, run.err.String())
		}
	}
	if _, err := os.Stat(filepath.Join(machine.store, "tpm-cert.pub")); err == nil {
		t.Error("a certificate that was refused is kept")
	}

	// One signed by another authority than the one named.
	wrapped, _ := machine.answer(location, nil)
	authorityFile := filepath.Join(t.TempDir(), "authority.pub")
	if err := os.WriteFile(authorityFile, ssh.MarshalAuthorizedKey(other), 0o644); err != nil {
		t.Fatal(err)
	}
	if run := machine.run("import", "--authority", authorityFile, wrapped); run.status == 0 || !strings.Contains(run.err.String(), "not by the authority") {
		t.Errorf("another authority's: status %d: %s", run.status, run.err.String())
	}
}

func TestATPMCommandLineThatCannotBeActedOn(t *testing.T) {
	machine := newMachine(t)

	// import generates no key: a certificate is for one there is.
	if run := machine.run("import", filepath.Join(t.TempDir(), "tpm-alice-laptop-cert.zip")); run.status == 0 || !strings.Contains(run.err.String(), "there is no key from this machine's TPM") {
		t.Errorf("import with no key: status %d: %s", run.status, run.err.String())
	}
	for _, arguments := range [][]string{
		{"public-key", "--device", "12345678"},
		{"request", "--device", "12345678"},
		{"request", "--name", "not a name"},
	} {
		if run := machine.run(arguments[0], arguments[1:]...); run.status != 2 {
			t.Errorf("%v: status %d: %s", arguments, run.status, run.err.String())
		}
	}
	// --name and --ek-cert are for the TPM alone.
	if run := command(t, nil, "", "request", "--name", "laptop"); run.status != 2 {
		t.Errorf("--name with no --tpm: status %d: %s", run.status, run.err.String())
	}
	if _, err := os.Stat(filepath.Join(machine.store, "tpm-key.pem")); err == nil {
		t.Error("a command that was refused had the TPM generate a key")
	}

	// --name gives the whole of the name after tpm-.
	named := filepath.Join(t.TempDir(), "request.zip")
	machine.succeed("request", "--name", "work", "--output", named)
	if request, err := hostrequest.Read(named); err != nil || request.Name != "tpm-work" {
		t.Errorf("the request --name work makes: %v, %v", request, err)
	}
}
