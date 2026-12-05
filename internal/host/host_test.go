package host

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/simulator"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/ddz/cayk/internal/hostrequest"
	"github.com/ddz/cayk/internal/tpmkey"
)

// The tests run cayk host against a simulated TPM, with a made-up maker
// that certifies its endorsement key, and the authority's half of the
// exchange from hostrequest.

const testHostName = "web1.example.com"

// A host is a simulated TPM, the folder cayk host keeps its files in,
// and everything about it that cayk host is told or finds.
type host struct {
	t        *testing.T
	tpm      transport.TPMCloser
	folder   string
	data     string
	maker    *x509.Certificate
	makerKey *ecdsa.PrivateKey
	// hostKey is the host key as SSH has it, once it is generated.
	hostKey  ssh.PublicKey
	out, err bytes.Buffer
	// stop ends an agent that is running.
	stop chan struct{}
}

// kept is a TPM that stays open when cayk host closes it, as a real one
// does between runs.
type kept struct{ transport.TPM }

func (kept) Close() error { return nil }

func newHost(t *testing.T) *host {
	t.Helper()
	tpm, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatalf("the simulated TPM can't be started: %v", err)
	}
	t.Cleanup(func() { tpm.Close() })
	host := &host{t: t, tpm: tpm, folder: t.TempDir(), stop: make(chan struct{})}
	host.data = filepath.Join(host.folder, "store")

	// The maker, whose authority certifies endorsement keys.
	host.makerKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Made-up TPM Maker Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &host.makerKey.PublicKey, host.makerKey)
	check(t, err)
	host.maker, err = x509.ParseCertificate(der)
	check(t, err)

	return host
}

// newHostWithKey is a host that has generated its host key.
func newHostWithKey(t *testing.T) *host {
	t.Helper()
	host := newHost(t)
	host.generate()
	return host
}

// generate has cayk host generate the host key, and reads it back.
func (host *host) generate(extra ...string) {
	host.t.Helper()
	if status := host.run(append([]string{"generate"}, extra...)...); status != 0 {
		host.t.Fatalf("generate ended with %d: %s", status, host.err.String())
	}
	host.hostKey = host.publicKey()
}

// publicKey has cayk host print the host key's public key.
func (host *host) publicKey() ssh.PublicKey {
	host.t.Helper()
	if status := host.run("public-key"); status != 0 {
		host.t.Fatalf("public-key ended with %d: %s", status, host.err.String())
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey(host.out.Bytes())
	check(host.t, err)
	return key
}

// softwareKey is the public area of a host key that is in no TPM. One
// that is not fixed to its TPM could be taken out of it.
func softwareKey(key *ecdsa.PublicKey, fixed bool) tpm2.TPMTPublic {
	public := tpmkey.Template
	public.ObjectAttributes.FixedTPM = fixed
	public.ObjectAttributes.FixedParent = fixed
	public.Unique = eccPoint(key)
	return public
}

// certifyEndorsement has the maker certify the TPM's endorsement key of
// a kind, and returns the certificate.
func (host *host) certifyEndorsement(kind *endorsementKind) *x509.Certificate {
	host.t.Helper()
	endorsement, err := endorsementKey(host.tpm, kind)
	check(host.t, err)
	defer endorsement.Flush(host.tpm)
	key, err := tpm2.Pub(*endorsement.Public)
	check(host.t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(0x5eed),
		Subject:      pkix.Name{CommonName: "Made-up TPM"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, host.maker, key, host.makerKey)
	check(host.t, err)
	certificate, err := x509.ParseCertificate(der)
	check(host.t, err)
	return certificate
}

// store keeps a certificate in the TPM where its maker would, in an
// index larger than it.
func (host *host) store(index tpm2.TPMHandle, certificate *x509.Certificate) {
	host.t.Helper()
	public := tpm2.TPMSNVPublic{
		NVIndex: index,
		NameAlg: tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{
			OwnerWrite: true,
			OwnerRead:  true,
			AuthRead:   true,
			NoDA:       true,
			NT:         tpm2.TPMNTOrdinary,
		},
		DataSize: uint16(len(certificate.Raw) + 40),
	}
	_, err := tpm2.NVDefineSpace{
		AuthHandle: tpm2.TPMRHOwner,
		PublicInfo: tpm2.New2B(public),
	}.Execute(host.tpm)
	check(host.t, err)
	name, err := tpm2.NVName(&public)
	check(host.t, err)
	contents := append(append([]byte{}, certificate.Raw...), bytes.Repeat([]byte{0xff}, 40)...)
	for offset := 0; offset < len(contents); offset += nvChunk {
		_, err := tpm2.NVWrite{
			AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)},
			NVIndex:    tpm2.NamedHandle{Handle: index, Name: *name},
			Data:       tpm2.TPM2BMaxNVBuffer{Buffer: contents[offset:min(offset+nvChunk, len(contents))]},
			Offset:     uint16(offset),
		}.Execute(host.tpm)
		check(host.t, err)
	}
}

// run runs cayk host on the host, with its store, and returns its exit
// status.
func (host *host) run(arguments ...string) int {
	host.out.Reset()
	host.err.Reset()
	program := program{
		out:      &host.out,
		err:      &host.err,
		openTPM:  func() (transport.TPMCloser, error) { return kept{host.tpm}, nil },
		hostname: func() (string, error) { return testHostName, nil },
		wait:     func() { <-host.stop },
	}
	arguments = append([]string{arguments[0], "--store", host.data}, arguments[1:]...)
	status := program.run(arguments)
	host.nothingLoaded(arguments[0])
	return status
}

// offered has the TPM open the certificate that was imported, as the
// agent does for sshd when it starts.
func (host *host) offered() ([]byte, error) {
	contents, _, err := openCertificate(host.tpm, &store{host.data}, host.hostKey)
	return contents, err
}

// nothingLoaded checks that whatever a run loaded, it let go of.
func (host *host) nothingLoaded(command string) {
	loaded, err := tpm2.GetCapability{Capability: tpm2.TPMCapHandles, Property: 0x80000000, PropertyCount: 8}.Execute(host.tpm)
	check(host.t, err)
	handles, err := loaded.CapabilityData.Data.Handles()
	check(host.t, err)
	if len(handles.Handle) != 0 {
		host.t.Errorf("cayk host %s left %d keys loaded in the TPM", command, len(handles.Handle))
	}
}

// request has cayk host make a request, and returns where it is.
func (host *host) request(extra ...string) string {
	host.t.Helper()
	location := filepath.Join(host.folder, "host-"+testHostName+".zip")
	arguments := append([]string{"request", "--output", location}, extra...)
	if status := host.run(arguments...); status != 0 {
		host.t.Fatalf("request ended with %d: %s", status, host.err.String())
	}
	return location
}

// An authority is the certificate authority's half: it verifies a
// request against the maker, signs a host certificate, and wraps it for
// the request's TPM.
type authority struct {
	t      *testing.T
	signer ssh.Signer
	roots  []*x509.Certificate
}

func newAuthority(t *testing.T, maker *x509.Certificate) *authority {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	check(t, err)
	signer, err := ssh.NewSignerFromKey(key)
	check(t, err)
	return &authority{t: t, signer: signer, roots: []*x509.Certificate{maker}}
}

func (authority *authority) verify(request *hostrequest.Request) (*hostrequest.Facts, error) {
	return hostrequest.Verify(request, hostrequest.Options{Roots: authority.roots, Now: time.Now()})
}

// certificate signs a certificate for a key.
func (authority *authority) certificate(key ssh.PublicKey, kind uint32) []byte {
	authority.t.Helper()
	certificate := &ssh.Certificate{
		Key:             key,
		Serial:          7,
		CertType:        kind,
		KeyId:           testHostName,
		ValidPrincipals: []string{testHostName, "web1"},
		ValidAfter:      uint64(time.Now().Add(-time.Hour).Unix()),
		ValidBefore:     uint64(time.Now().Add(time.Hour).Unix()),
	}
	check(authority.t, certificate.SignCert(rand.Reader, authority.signer))
	return ssh.MarshalAuthorizedKey(certificate)
}

// wrapFor verifies the request at a location, and saves a certificate
// wrapped for it. It returns where the wrapped certificate is.
func (authority *authority) wrapFor(location string, certificate []byte) string {
	authority.t.Helper()
	request, err := hostrequest.Read(location)
	check(authority.t, err)
	facts, err := authority.verify(request)
	if err != nil {
		authority.t.Fatalf("the request does not verify: %v", err)
	}
	return authority.wrap(request, facts, certificate, filepath.Dir(location))
}

func (authority *authority) wrap(request *hostrequest.Request, facts *hostrequest.Facts, certificate []byte, folder string) string {
	authority.t.Helper()
	wrapped, err := hostrequest.Wrap(request, facts, certificate, rand.Reader)
	check(authority.t, err)
	location := filepath.Join(folder, request.Name+hostrequest.WrappedCertificateSuffix)
	check(authority.t, wrapped.Write(location))
	return location
}

func (authority *authority) publicKeyFile(folder string) string {
	path := filepath.Join(folder, "authority.pub")
	check(authority.t, os.WriteFile(path, ssh.MarshalAuthorizedKey(authority.signer.PublicKey()), 0o644))
	return path
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestGenerateRequestAndImport(t *testing.T) {
	host := newHost(t)
	host.store(eccEndorsement.certificate, host.certifyEndorsement(eccEndorsement))

	// Before there is a key, every command says how to get one.
	for _, command := range []string{"public-key", "agent", "request"} {
		if status := host.run(command); status != 1 || !strings.Contains(host.err.String(), "cayk host generate makes") {
			t.Errorf("%s with no host key ended with %d: %s", command, status, host.err.String())
		}
	}

	host.generate()
	info, err := os.Stat(filepath.Join(host.data, keyName))
	check(t, err)
	if info.Mode().Perm() != 0o600 {
		t.Errorf("the host key's file has mode %o", info.Mode().Perm())
	}
	if host.hostKey.Type() != ssh.KeyAlgoECDSA256 {
		t.Errorf("the host key is a %s", host.hostKey.Type())
	}
	if _, err := host.offered(); !errors.Is(err, errNoCertificate) || !strings.Contains(err.Error(), "cayk host import saves") {
		t.Errorf("before a certificate was imported, opening it said: %v", err)
	}

	location := host.request()
	for _, want := range []string{"Request for " + testHostName, ssh.FingerprintSHA256(host.hostKey), "ECC P-256 SHA256:", "serial 5eed", "Made-up TPM Maker Root"} {
		if !strings.Contains(host.out.String(), want) {
			t.Errorf("request printed %q, which lacks %q", host.out.String(), want)
		}
	}

	authority := newAuthority(t, host.maker)
	request, err := hostrequest.Read(location)
	check(t, err)
	if request.Name != "host-"+testHostName {
		t.Errorf("the request is named %q", request.Name)
	}
	facts, err := authority.verify(request)
	if err != nil {
		t.Fatalf("the request does not verify: %v", err)
	}
	if !bytes.Equal(facts.PublicKey.Marshal(), host.hostKey.Marshal()) {
		t.Error("the request's public key is not the host key")
	}
	if facts.Comment != testHostName {
		t.Errorf("the public key's comment is %q, not the host's name", facts.Comment)
	}
	if !strings.Contains(host.out.String(), facts.EndorsementFingerprint) {
		t.Errorf("the authority has the endorsement key as %s, which is not what request printed: %s", facts.EndorsementFingerprint, host.out.String())
	}

	certificate := authority.certificate(host.hostKey, ssh.HostCert)
	wrapped := authority.wrap(request, facts, certificate, host.folder)
	if status := host.run("import", "--authority", authority.publicKeyFile(host.folder), wrapped); status != 0 {
		t.Fatalf("import ended with %d: %s", status, host.err.String())
	}
	for _, want := range []string{"Principals: " + testHostName + ", web1", "serial 7", ssh.FingerprintSHA256(authority.signer.PublicKey())} {
		if !strings.Contains(host.out.String(), want) {
			t.Errorf("import printed %q, which lacks %q", host.out.String(), want)
		}
	}
	// What is kept is the certificate as it came, still wrapped.
	arrived, err := hostrequest.ReadWrappedCertificate(wrapped)
	check(t, err)
	for name, want := range map[string][]byte{credentialName: arrived.Credential, certificateName: arrived.Certificate} {
		kept, err := os.ReadFile(filepath.Join(host.data, name))
		check(t, err)
		if !bytes.Equal(kept, want) {
			t.Errorf("the store's %s is not the file the authority wrapped", name)
		}
	}
	files, err := os.ReadDir(host.data)
	check(t, err)
	if len(files) != 3 {
		t.Errorf("the store holds %d files, not the host key and the wrapped certificate's two", len(files))
	}
	if opened, err := host.offered(); err != nil || !bytes.Equal(opened, certificate) {
		t.Errorf("the TPM opened %q, not the certificate the authority signed: %v", opened, err)
	}

	// A second request is for the same keys, so the certificate
	// wrapped for the first still opens.
	host.request()
	if status := host.run("import", wrapped); status != 0 {
		t.Errorf("import of the same wrapped certificate ended with %d: %s", status, host.err.String())
	}
}

// The store is the folder the environment names when no option does,
// and beside cayk ca's when neither does.
func TestTheStoreIsWhereTheEnvironmentSays(t *testing.T) {
	host := newHostWithKey(t)
	t.Setenv("CAYK_HOST_STORE", host.data)
	var out, complaints bytes.Buffer
	program := program{out: &out, err: &complaints}
	if status := program.run([]string{"public-key"}); status != 0 || !bytes.Equal(out.Bytes(), ssh.MarshalAuthorizedKey(host.hostKey)) {
		t.Errorf("public-key ended with %d and printed %q: %s", status, out.String(), complaints.String())
	}
	if status := program.run([]string{"public-key", "--store", filepath.Join(host.folder, "another")}); status != 1 {
		t.Errorf("public-key with a store that has no key ended with %d", status)
	}
	t.Setenv("CAYK_HOST_STORE", "")
	if store := storeFlag(program.flags("public-key", "")); store.folder != "/var/lib/cayk/host" {
		t.Errorf("the store is %s", store.folder)
	}
}

// A host key is replaced only when that is asked for, and its
// certificate goes with it.
func TestGenerateReplacesOnlyWhenTold(t *testing.T) {
	host := newHostWithKey(t)
	host.store(eccEndorsement.certificate, host.certifyEndorsement(eccEndorsement))
	first := host.hostKey
	authority := newAuthority(t, host.maker)
	wrapped := authority.wrapFor(host.request(), authority.certificate(first, ssh.HostCert))
	if status := host.run("import", wrapped); status != 0 {
		t.Fatalf("import ended with %d: %s", status, host.err.String())
	}

	if status := host.run("generate"); status != 1 || !strings.Contains(host.err.String(), "--replace") {
		t.Errorf("generate over a host key ended with %d: %s", status, host.err.String())
	}
	if !bytes.Equal(host.publicKey().Marshal(), first.Marshal()) {
		t.Error("generate that was refused changed the host key")
	}

	host.generate("--replace")
	if bytes.Equal(host.hostKey.Marshal(), first.Marshal()) {
		t.Error("generate --replace left the host key as it was")
	}
	if _, err := host.offered(); !errors.Is(err, errNoCertificate) {
		t.Errorf("after the key was replaced, opening its certificate said: %v", err)
	}
	if files, err := os.ReadDir(host.data); err != nil || len(files) != 1 {
		t.Errorf("the store holds %d files after the key was replaced, not the host key alone: %v", len(files), err)
	}
	// The certificate was for the key that is gone.
	if status := host.run("import", wrapped); status != 1 || !strings.Contains(host.err.String(), "for another key") {
		t.Errorf("import of the old key's certificate ended with %d: %s", status, host.err.String())
	}
}

// The agent signs with the host key, as sshd asks it to, and with
// nothing else.
func TestAgentSignsWithTheHostKey(t *testing.T) {
	host := newHostWithKey(t)
	// A socket's path is short, which a test's folder is not.
	folder, err := os.MkdirTemp("", "cayk")
	check(t, err)
	t.Cleanup(func() { os.RemoveAll(folder) })
	runtime := filepath.Join(folder, "run")
	socket := filepath.Join(runtime, socketName)

	// As systemd does, the test waits to be told the agent answers.
	notified, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: filepath.Join(folder, "notify"), Net: "unixgram"})
	check(t, err)
	defer notified.Close()
	t.Setenv("NOTIFY_SOCKET", filepath.Join(folder, "notify"))

	ended := make(chan int)
	go func() { ended <- host.run("agent", "--directory", runtime) }()
	check(t, notified.SetReadDeadline(time.Now().Add(10*time.Second)))
	message := make([]byte, 64)
	if length, err := notified.Read(message); err != nil || string(message[:length]) != "READY=1" {
		t.Fatalf("the agent told systemd %q: %v", message[:length], err)
	}
	// It is answering by then.
	if _, err := os.Stat(socket); err != nil {
		t.Fatalf("the agent said it was ready before its socket was there: %v", err)
	}
	var connection net.Conn
	for attempt := 0; ; attempt++ {
		if connection, err = net.Dial("unix", socket); err == nil {
			break
		}
		select {
		case status := <-ended:
			t.Fatalf("agent ended with %d: %s", status, host.err.String())
		case <-time.After(10 * time.Millisecond):
		}
		if attempt == 500 {
			t.Fatalf("the agent never answered: %v", err)
		}
	}
	defer connection.Close()
	info, err := os.Stat(socket)
	check(t, err)
	if info.Mode().Perm() != 0o600 {
		t.Errorf("the socket has mode %o", info.Mode().Perm())
	}

	client := agent.NewClient(connection)
	keys, err := client.List()
	check(t, err)
	if len(keys) != 1 || !bytes.Equal(keys[0].Marshal(), host.hostKey.Marshal()) {
		t.Fatalf("the agent lists %v, not the host key", keys)
	}
	// As sshd does: the key is named by its public half.
	signed := []byte("what a key exchange has the host sign")
	signature, err := client.Sign(host.hostKey, signed)
	check(t, err)
	if err := host.hostKey.Verify(signed, signature); err != nil {
		t.Errorf("the agent's signature does not verify: %v", err)
	}

	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	otherKey, err := ssh.NewPublicKey(&other.PublicKey)
	check(t, err)
	if _, err := client.Sign(otherKey, signed); err == nil {
		t.Error("the agent signed for a key it does not hold")
	}
	if err := client.RemoveAll(); err == nil {
		t.Error("the agent let its key be removed")
	}

	// A second agent does not take the socket from the first.
	second := program{out: io.Discard, err: &host.err, openTPM: func() (transport.TPMCloser, error) { return kept{host.tpm}, nil }}
	if status := second.run([]string{"agent", "--store", host.data, "--directory", runtime}); status != 1 || !strings.Contains(host.err.String(), "another agent is answering") {
		t.Errorf("a second agent ended with %d: %s", status, host.err.String())
	}

	close(host.stop)
	if status := <-ended; status != 0 {
		t.Errorf("agent ended with %d: %s", status, host.err.String())
	}
	if !strings.Contains(host.out.String(), ssh.FingerprintSHA256(host.hostKey)) || !strings.Contains(host.out.String(), socket) {
		t.Errorf("agent printed %q", host.out.String())
	}
}

// A TPM that holds no certificate is given one from its maker, here for
// its RSA endorsement key.
func TestEndorsementCertificateFromFile(t *testing.T) {
	host := newHostWithKey(t)
	certificateFile := filepath.Join(host.folder, "ek.pem")
	certificate := host.certifyEndorsement(rsaEndorsement)
	check(t, os.WriteFile(certificateFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw}), 0o644))

	if status := host.run("request"); status != 1 || !strings.Contains(host.err.String(), "--ek-cert must name one") {
		t.Errorf("request with no certificate ended with %d: %s", status, host.err.String())
	}

	location := host.request("--ek-cert", certificateFile)
	if !strings.Contains(host.out.String(), "RSA 2048 SHA256:") {
		t.Errorf("request printed %q", host.out.String())
	}
	authority := newAuthority(t, host.maker)
	wrapped := authority.wrapFor(location, authority.certificate(host.hostKey, ssh.HostCert))
	// The credential says which endorsement key opens it.
	if status := host.run("import", wrapped); status != 0 {
		t.Fatalf("import ended with %d: %s", status, host.err.String())
	}
	if opened, err := host.offered(); err != nil || !bytes.Contains(opened, []byte("-cert-v01@openssh.com ")) {
		t.Errorf("the TPM opened %q: %v", opened, err)
	}
}

// The certificate must be for the endorsement key the TPM makes, since
// that is the one a wrapped certificate is opened with.
func TestEndorsementCertificateForAnotherTPM(t *testing.T) {
	host := newHostWithKey(t)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, host.maker, &other.PublicKey, host.makerKey)
	check(t, err)
	certificateFile := filepath.Join(host.folder, "ek.der")
	check(t, os.WriteFile(certificateFile, der, 0o644))
	if status := host.run("request", "--ek-cert", certificateFile); status != 1 || !strings.Contains(host.err.String(), "for another key") {
		t.Errorf("request ended with %d: %s", status, host.err.String())
	}
}

// The property the wrapping rests on: a request whose attestation key
// is not in the TPM verifies, since nothing in a request can show where
// that key is, but its wrapped certificate is never opened.
func TestForgedAttestationKey(t *testing.T) {
	host := newHostWithKey(t)
	host.store(eccEndorsement.certificate, host.certifyEndorsement(eccEndorsement))
	location := host.request()
	request, err := hostrequest.Read(location)
	check(t, err)

	// A key in software, said to be a TPM's, certifies a key in
	// software, said to be too.
	forger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	attestation := attestationTemplate
	attestation.Unique = eccPoint(&forger.PublicKey)
	stolen, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	hostKey := softwareKey(&stolen.PublicKey, true)
	sshKey, err := ssh.NewPublicKey(&stolen.PublicKey)
	check(t, err)
	request.PublicKey = append(bytes.TrimSuffix(ssh.MarshalAuthorizedKey(sshKey), []byte("\n")), " "+testHostName+"\n"...)
	request.Key = tpm2.Marshal(tpm2.New2B(hostKey))
	request.Attestation = tpm2.Marshal(tpm2.New2B(attestation))
	request.Certification = forge(t, forger, &hostKey, hostrequest.QualifyingData(request.PublicKey))

	authority := newAuthority(t, host.maker)
	facts, err := authority.verify(request)
	if err != nil {
		t.Fatalf("the forged request does not verify, so it does not test the wrapping: %v", err)
	}
	wrapped := authority.wrap(request, facts, authority.certificate(sshKey, ssh.HostCert), host.folder)
	if status := host.run("import", wrapped); status != 1 || !strings.Contains(host.err.String(), "was not wrapped for this TPM") {
		t.Errorf("import of a certificate wrapped for a forged request ended with %d: %s", status, host.err.String())
	}
	if _, err := os.Stat(filepath.Join(host.data, certificateName)); err == nil {
		t.Error("a certificate was saved")
	}
}

func eccPoint(key *ecdsa.PublicKey) tpm2.TPMUPublicID {
	return tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
		X: tpm2.TPM2BECCParameter{Buffer: key.X.FillBytes(make([]byte, 32))},
		Y: tpm2.TPM2BECCParameter{Buffer: key.Y.FillBytes(make([]byte, 32))},
	})
}

// forge makes a certification of a key as a TPM would, signed by a key
// that is in no TPM.
func forge(t *testing.T, signer *ecdsa.PrivateKey, certified *tpm2.TPMTPublic, qualifying []byte) []byte {
	t.Helper()
	name, err := tpm2.ObjectName(certified)
	check(t, err)
	attest := tpm2.Marshal(tpm2.TPMSAttest{
		Magic:     tpm2.TPMGeneratedValue,
		Type:      tpm2.TPMSTAttestCertify,
		ExtraData: tpm2.TPM2BData{Buffer: qualifying},
		Attested:  tpm2.NewTPMUAttest(tpm2.TPMSTAttestCertify, &tpm2.TPMSCertifyInfo{Name: *name, QualifiedName: *name}),
	})
	digest := sha256.Sum256(attest)
	r, s, err := ecdsa.Sign(rand.Reader, signer, digest[:])
	check(t, err)
	return hostrequest.JoinCertification(attest, tpm2.TPMTSignature{
		SigAlg: tpm2.TPMAlgECDSA,
		Signature: tpm2.NewTPMUSignature(tpm2.TPMAlgECDSA, &tpm2.TPMSSignatureECC{
			Hash:       tpm2.TPMAlgSHA256,
			SignatureR: tpm2.TPM2BECCParameter{Buffer: r.FillBytes(make([]byte, 32))},
			SignatureS: tpm2.TPM2BECCParameter{Buffer: s.FillBytes(make([]byte, 32))},
		}),
	})
}

func TestVerifyRefuses(t *testing.T) {
	host := newHostWithKey(t)
	host.store(eccEndorsement.certificate, host.certifyEndorsement(eccEndorsement))
	location := host.request()
	authority := newAuthority(t, host.maker)

	otherMaker := anotherMaker(t)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	otherKey, err := ssh.NewPublicKey(&other.PublicKey)
	check(t, err)

	for _, test := range []struct {
		name   string
		change func(*hostrequest.Request, *hostrequest.Options)
		want   string
	}{
		{"another maker", func(_ *hostrequest.Request, options *hostrequest.Options) {
			options.Roots = []*x509.Certificate{otherMaker}
		}, "does not chain to a trusted TPM maker"},
		{"no maker", func(_ *hostrequest.Request, options *hostrequest.Options) {
			options.Roots = nil
		}, "no TPM maker's authority is trusted"},
		{"an expired certificate", func(_ *hostrequest.Request, options *hostrequest.Options) {
			options.Now = time.Now().Add(48 * time.Hour)
		}, "does not chain to a trusted TPM maker"},
		{"another host name", func(request *hostrequest.Request, _ *hostrequest.Options) {
			request.PublicKey = bytes.Replace(request.PublicKey, []byte(testHostName), []byte("db1.example.com"), 1)
		}, "made for another public key file"},
		{"another public key", func(request *hostrequest.Request, _ *hostrequest.Options) {
			request.PublicKey = append(bytes.TrimSuffix(ssh.MarshalAuthorizedKey(otherKey), []byte("\n")), " "+testHostName+"\n"...)
		}, "made for another public key file"},
		{"another host key", func(request *hostrequest.Request, _ *hostrequest.Options) {
			public := softwareKey(&other.PublicKey, true)
			request.Key = tpm2.Marshal(tpm2.New2B(public))
		}, "of another key than the host key's public area"},
		{"a changed certification", func(request *hostrequest.Request, _ *hostrequest.Options) {
			request.Certification[20] ^= 1
		}, "not signed by the attestation key"},
		{"an attestation key that signs anything", func(request *hostrequest.Request, _ *hostrequest.Options) {
			public := attestationTemplate
			public.ObjectAttributes.Restricted = false
			request.Attestation = tpm2.Marshal(tpm2.New2B(public))
		}, "the attestation key is not restricted"},
		{"an attestation key that can leave", func(request *hostrequest.Request, _ *hostrequest.Options) {
			public := attestationTemplate
			public.ObjectAttributes.FixedTPM = false
			request.Attestation = tpm2.Marshal(tpm2.New2B(public))
		}, "the attestation key is not fixedTPM"},
		{"bytes after the host key", func(request *hostrequest.Request, _ *hostrequest.Options) {
			request.Key = append(request.Key, 0)
		}, "not a TPM2B_PUBLIC"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request, err := hostrequest.Read(location)
			check(t, err)
			options := hostrequest.Options{Roots: authority.roots, Now: time.Now()}
			test.change(request, &options)
			_, err = hostrequest.Verify(request, options)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("Verify said %v, not that %s", err, test.want)
			}
		})
	}
}

func anotherMaker(t *testing.T) *x509.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Another Maker"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	check(t, err)
	certificate, err := x509.ParseCertificate(der)
	check(t, err)
	return certificate
}

// A host key that could be taken out of its TPM, which cayk host never
// generates, is certified by the TPM as what it is, and the authority
// refuses it.
func TestHostKeyThatCanLeave(t *testing.T) {
	host := newHost(t)
	host.store(eccEndorsement.certificate, host.certifyEndorsement(eccEndorsement))
	storage, err := tpmkey.StorageKey(host.tpm)
	check(t, err)
	template := tpmkey.Template
	template.ObjectAttributes.FixedTPM = false
	template.ObjectAttributes.FixedParent = false
	created, err := tpm2.Create{
		ParentHandle: tpm2.AuthHandle{Handle: storage.Handle, Name: storage.Name, Auth: tpm2.PasswordAuth(nil)},
		InPublic:     tpm2.New2B(template),
	}.Execute(host.tpm)
	check(t, err)
	storage.Flush(host.tpm)
	public, err := created.OutPublic.Contents()
	check(t, err)
	check(t, (&store{host.data}).saveKey(&tpmkey.Stored{Public: public, Private: created.OutPrivate}))

	request, err := hostrequest.Read(host.request())
	check(t, err)
	_, err = newAuthority(t, host.maker).verify(request)
	if err == nil || !strings.Contains(err.Error(), "can be moved out of its TPM") {
		t.Errorf("Verify said %v", err)
	}
}

func TestRequestFailures(t *testing.T) {
	host := newHostWithKey(t)
	host.store(eccEndorsement.certificate, host.certifyEndorsement(eccEndorsement))

	if status := host.run("request", "--name", "../web1"); status != 2 {
		t.Errorf("request with a name that is a path ended with %d", status)
	}
	if status := host.run("request", "left over"); status != 2 {
		t.Errorf("request with an argument ended with %d", status)
	}

	// A key the TPM did not wrap, as another TPM's is to this one.
	keys := &store{host.data}
	key, err := keys.key()
	check(t, err)
	key.Private.Buffer[len(key.Private.Buffer)-1] ^= 1
	check(t, keys.saveKey(key))
	for _, command := range []string{"request", "agent"} {
		if status := host.run(command); status != 1 || !strings.Contains(host.err.String(), "did not load the key") {
			t.Errorf("%s with another TPM's key ended with %d: %s", command, status, host.err.String())
		}
	}

	// A file that is some other key.
	check(t, os.WriteFile(filepath.Join(host.data, keyName), []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"), 0o600))
	if status := host.run("public-key"); status != 1 || !strings.Contains(host.err.String(), "not a TSS2 private key") {
		t.Errorf("public-key with another kind of key ended with %d: %s", status, host.err.String())
	}
}

func TestImportRefusesCertificate(t *testing.T) {
	host := newHostWithKey(t)
	host.store(eccEndorsement.certificate, host.certifyEndorsement(eccEndorsement))
	location := host.request()
	authority := newAuthority(t, host.maker)
	impostor := newAuthority(t, host.maker)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	otherKey, err := ssh.NewPublicKey(&other.PublicKey)
	check(t, err)
	saved := filepath.Join(host.data, certificateName)

	for _, test := range []struct {
		name        string
		certificate []byte
		want        string
	}{
		{"a user's certificate", authority.certificate(host.hostKey, ssh.UserCert), "a user's certificate"},
		{"another key's certificate", authority.certificate(otherKey, ssh.HostCert), "for another key"},
		{"another authority's certificate", impostor.certificate(host.hostKey, ssh.HostCert), "not by the authority"},
		{"a public key", ssh.MarshalAuthorizedKey(host.hostKey), "not a certificate"},
		{"something else", []byte("not a certificate at all"), "can't be read"},
	} {
		t.Run(test.name, func(t *testing.T) {
			wrapped := authority.wrapFor(location, test.certificate)
			status := host.run("import", "--authority", authority.publicKeyFile(host.folder), wrapped)
			if status != 1 || !strings.Contains(host.err.String(), test.want) {
				t.Errorf("import ended with %d: %s", status, host.err.String())
			}
			if _, err := os.Stat(saved); err == nil {
				t.Error("a certificate was saved")
			}
		})
	}

	// A wrapped certificate that was changed on its way.
	sealed, err := hostrequest.ReadWrappedCertificate(authority.wrapFor(location, authority.certificate(host.hostKey, ssh.HostCert)))
	check(t, err)
	sealed.Certificate[len(sealed.Certificate)-1] ^= 1
	changed := filepath.Join(host.folder, "changed"+hostrequest.WrappedCertificateSuffix)
	check(t, sealed.Write(changed))
	if status := host.run("import", changed); status != 1 || !strings.Contains(host.err.String(), "does not decrypt") {
		t.Errorf("import of a changed wrapped certificate ended with %d: %s", status, host.err.String())
	}
}
