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
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/simulator"
	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/hostrequest"
)

// The tests run cayk host against a simulated TPM, with a made-up maker
// that certifies its endorsement key, a made-up tpm2_ptool that exports
// a key made beside it, and the authority's half of the exchange from
// hostrequest.

const (
	testParent   tpm2.TPMHandle = 0x81000001
	testKeyAuth                 = "3a6f0c2d9b"
	testHostName                = "web1.example.com"
)

// A host is a simulated TPM with a host key under a persistent primary
// key, as a tpm2-pkcs11 token has it, and everything about it that cayk
// host is told or finds.
type host struct {
	t        *testing.T
	tpm      transport.TPMCloser
	folder   string
	maker    *x509.Certificate
	makerKey *ecdsa.PrivateKey
	// hostKey is the host key as SSH has it, and publicKeyFile
	// where it is for sshd.
	hostKey       ssh.PublicKey
	publicKeyFile string
	out, err      bytes.Buffer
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
	host := &host{t: t, tpm: tpm, folder: t.TempDir()}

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

	// The token's primary key, persistent in the owner hierarchy.
	primary, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}.Execute(tpm)
	check(t, err)
	_, err = tpm2.EvictControl{
		Auth:             tpm2.TPMRHOwner,
		ObjectHandle:     &tpm2.NamedHandle{Handle: primary.ObjectHandle, Name: primary.Name},
		PersistentHandle: testParent,
	}.Execute(tpm)
	check(t, err)
	_, err = tpm2.FlushContext{FlushHandle: primary.ObjectHandle}.Execute(tpm)
	check(t, err)

	// The host key, as tpm2-pkcs11 makes one: it signs, and has an
	// authorization of its own.
	created, err := tpm2.Create{
		ParentHandle: tpm2.AuthHandle{Handle: testParent, Name: primary.Name, Auth: tpm2.PasswordAuth(nil)},
		InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
			UserAuth: tpm2.TPM2BAuth{Buffer: []byte(testKeyAuth)},
		}},
		InPublic: tpm2.New2B(hostKeyTemplate(true)),
	}.Execute(tpm)
	check(t, err)
	public, err := created.OutPublic.Contents()
	check(t, err)
	host.hostKey, err = hostrequest.SSHPublicKey(public)
	check(t, err)
	host.publicKeyFile = filepath.Join(host.folder, "ssh_host_tpm_key.pub")
	check(t, os.WriteFile(host.publicKeyFile, ssh.MarshalAuthorizedKey(host.hostKey), 0o644))

	// tpm2_ptool, which gives out what the token holds of the key.
	reference := binary.BigEndian.AppendUint32(nil, uint32(testParent))
	reference = append(reference, tpm2.Marshal(primary.Name)...)
	reference = append(reference, "what the TSS keeps besides"...)
	host.ptool(tpm2.Marshal(created.OutPublic), tpm2.Marshal(created.OutPrivate), reference, testKeyAuth)
	return host
}

// hostKeyTemplate is a P-256 key that signs. One that is not fixed to
// its TPM could be taken out of it.
func hostKeyTemplate(fixed bool) tpm2.TPMTPublic {
	return tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:            fixed,
			FixedParent:         fixed,
			SensitiveDataOrigin: true,
			UserWithAuth:        true,
			SignEncrypt:         true,
			Decrypt:             true,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{CurveID: tpm2.TPMECCNistP256}),
	}
}

// ptool puts a tpm2_ptool on the path that exports the given files and
// prints the given authorization, and keeps its arguments in the file
// "arguments".
func (host *host) ptool(public, private, reference []byte, auth string) {
	host.t.Helper()
	tools := filepath.Join(host.folder, "tools")
	check(host.t, os.MkdirAll(tools, 0o755))
	for name, contents := range map[string][]byte{"key.pub": public, "key.priv": private, "key.tr": reference} {
		if contents == nil {
			os.Remove(filepath.Join(tools, name))
			continue
		}
		check(host.t, os.WriteFile(filepath.Join(tools, name), contents, 0o600))
	}
	printed := fmt.Sprintf("object-auth: '%s'\nprimary-object:\n  auth: ''\n  hierarchy: '1073741825'\n  is_transient: %v\n", auth, reference == nil)
	check(host.t, os.WriteFile(filepath.Join(tools, "printed"), []byte(printed), 0o600))
	script := `#!/bin/sh
here=` + tools + `
printf '%s\n' "$@" > "$here/arguments"
while [ $# -gt 0 ]; do
  if [ "$1" = --output-prefix ]; then prefix=$2; fi
  shift
done
for kind in pub priv tr; do
  if [ -e "$here/key.$kind" ]; then cp "$here/key.$kind" "$prefix.$kind"; fi
done
cat "$here/printed"
`
	check(host.t, os.WriteFile(filepath.Join(tools, "tpm2_ptool"), []byte(script), 0o755))
	host.t.Setenv("PATH", tools+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func (host *host) ptoolArguments() []string {
	contents, err := os.ReadFile(filepath.Join(host.folder, "tools", "arguments"))
	check(host.t, err)
	return strings.Split(strings.TrimSpace(string(contents)), "\n")
}

// certifyEndorsement has the maker certify the TPM's endorsement key of
// a kind, and returns the certificate.
func (host *host) certifyEndorsement(kind *endorsementKind) *x509.Certificate {
	host.t.Helper()
	endorsement, err := endorsementKey(host.tpm, kind)
	check(host.t, err)
	defer endorsement.flush(host.tpm)
	key, err := tpm2.Pub(*endorsement.public)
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

// run runs cayk host on the host, and returns its exit status.
func (host *host) run(arguments ...string) int {
	host.out.Reset()
	host.err.Reset()
	program := program{
		out:      &host.out,
		err:      &host.err,
		openTPM:  func(string) (transport.TPMCloser, error) { return kept{host.tpm}, nil },
		hostname: func() (string, error) { return testHostName, nil },
	}
	status := program.run(arguments)
	// Whatever a run loaded, it let go of.
	loaded, err := tpm2.GetCapability{Capability: tpm2.TPMCapHandles, Property: 0x80000000, PropertyCount: 8}.Execute(host.tpm)
	check(host.t, err)
	handles, err := loaded.CapabilityData.Data.Handles()
	check(host.t, err)
	if len(handles.Handle) != 0 {
		host.t.Errorf("cayk host %s left %d keys loaded in the TPM", arguments[0], len(handles.Handle))
	}
	return status
}

// request has cayk host make a request, and returns where it is.
func (host *host) request(extra ...string) string {
	host.t.Helper()
	location := filepath.Join(host.folder, "host-"+testHostName+".zip")
	arguments := append([]string{"request", "--token", "ssh", "--key-label", "host", "--output", location}, extra...)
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

// reply verifies the request at a location, and saves the reply that
// wraps a certificate. It returns where the reply is.
func (authority *authority) reply(location string, certificate []byte) string {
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
	reply, err := hostrequest.Wrap(request, facts, certificate, rand.Reader)
	check(authority.t, err)
	location := filepath.Join(folder, request.Name+hostrequest.ReplySuffix)
	check(authority.t, reply.Write(location))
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

func TestRequestAndAccept(t *testing.T) {
	host := newHost(t)
	host.store(eccEndorsement.certificate, host.certifyEndorsement(eccEndorsement))
	pinFile := filepath.Join(host.folder, "pin")
	check(t, os.WriteFile(pinFile, []byte("123456\n"), 0o600))

	location := host.request("--pin-file", pinFile, "--store", "/var/lib/tokens")
	arguments := strings.Join(host.ptoolArguments(), " ")
	for _, want := range []string{"export", "--format tpm2", "--label ssh", "--key-label host", "--userpin 123456", "--path /var/lib/tokens"} {
		if !strings.Contains(arguments, want) {
			t.Errorf("tpm2_ptool was run with %q, which lacks %q", arguments, want)
		}
	}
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
	reply := authority.wrap(request, facts, certificate, host.folder)
	if status := host.run("accept", "--public-key", host.publicKeyFile, "--authority", authority.publicKeyFile(host.folder), reply); status != 0 {
		t.Fatalf("accept ended with %d: %s", status, host.err.String())
	}
	saved, err := os.ReadFile(filepath.Join(host.folder, "ssh_host_tpm_key-cert.pub"))
	check(t, err)
	if !bytes.Equal(saved, certificate) {
		t.Errorf("the certificate that was saved is not the one the authority signed")
	}
	for _, want := range []string{"Principals: " + testHostName + ", web1", "serial 7", ssh.FingerprintSHA256(authority.signer.PublicKey())} {
		if !strings.Contains(host.out.String(), want) {
			t.Errorf("accept printed %q, which lacks %q", host.out.String(), want)
		}
	}

	// A second request is for the same keys, so the reply to the
	// first still opens.
	host.request()
	if status := host.run("accept", "--public-key", host.publicKeyFile, reply); status != 0 {
		t.Errorf("accept of the same reply ended with %d: %s", status, host.err.String())
	}
}

// A TPM that holds no certificate is given one from its maker, here for
// its RSA endorsement key.
func TestEndorsementCertificateFromFile(t *testing.T) {
	host := newHost(t)
	certificateFile := filepath.Join(host.folder, "ek.pem")
	certificate := host.certifyEndorsement(rsaEndorsement)
	check(t, os.WriteFile(certificateFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw}), 0o644))

	if status := host.run("request", "--token", "ssh", "--key-label", "host"); status != 1 || !strings.Contains(host.err.String(), "--ek must say") {
		t.Errorf("request with no certificate ended with %d: %s", status, host.err.String())
	}
	if status := host.run("request", "--token", "ssh", "--key-label", "host", "--ek", "rsa"); status != 1 || !strings.Contains(host.err.String(), "--ek-cert must name one") {
		t.Errorf("request with no certificate for the RSA key ended with %d: %s", status, host.err.String())
	}
	if status := host.run("request", "--token", "ssh", "--key-label", "host", "--ek", "ecc", "--ek-cert", certificateFile); status != 2 {
		t.Errorf("request with a certificate for another kind of key ended with %d: %s", status, host.err.String())
	}

	location := host.request("--ek-cert", certificateFile)
	if !strings.Contains(host.out.String(), "RSA 2048 SHA256:") {
		t.Errorf("request printed %q", host.out.String())
	}
	authority := newAuthority(t, host.maker)
	reply := authority.reply(location, authority.certificate(host.hostKey, ssh.HostCert))
	if status := host.run("accept", "--public-key", host.publicKeyFile, "--ek", "rsa", reply); status != 0 {
		t.Fatalf("accept ended with %d: %s", status, host.err.String())
	}
	// The reply was made for the RSA key, which the ECC one does
	// not open.
	if status := host.run("accept", "--public-key", host.publicKeyFile, "--ek", "ecc", reply); status != 1 || !strings.Contains(host.err.String(), "was not made for this TPM") {
		t.Errorf("accept with the other endorsement key ended with %d: %s", status, host.err.String())
	}
}

// The certificate must be for the endorsement key the TPM makes, since
// that is the one a reply is opened with.
func TestEndorsementCertificateForAnotherTPM(t *testing.T) {
	host := newHost(t)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, host.maker, &other.PublicKey, host.makerKey)
	check(t, err)
	certificateFile := filepath.Join(host.folder, "ek.der")
	check(t, os.WriteFile(certificateFile, der, 0o644))
	if status := host.run("request", "--token", "ssh", "--key-label", "host", "--ek-cert", certificateFile); status != 1 || !strings.Contains(host.err.String(), "for another key") {
		t.Errorf("request ended with %d: %s", status, host.err.String())
	}
}

// The property the reply rests on: a request whose attestation key is
// not in the TPM verifies, since nothing in a request can show where
// that key is, but its reply is never opened.
func TestForgedAttestationKey(t *testing.T) {
	host := newHost(t)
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
	hostKey := hostKeyTemplate(true)
	hostKey.Unique = eccPoint(&stolen.PublicKey)
	sshKey, err := ssh.NewPublicKey(&stolen.PublicKey)
	check(t, err)
	request.PublicKey = append(bytes.TrimSuffix(ssh.MarshalAuthorizedKey(sshKey), []byte("\n")), " "+testHostName+"\n"...)
	request.Key = tpm2.Marshal(tpm2.New2B(hostKey))
	request.Attestation = tpm2.Marshal(tpm2.New2B(attestation))
	request.Certification = forge(t, forger, &hostKey, hostrequest.QualifyingData(request.PublicKey))

	authority := newAuthority(t, host.maker)
	facts, err := authority.verify(request)
	if err != nil {
		t.Fatalf("the forged request does not verify, so it does not test the reply: %v", err)
	}
	check(t, os.WriteFile(host.publicKeyFile, ssh.MarshalAuthorizedKey(sshKey), 0o644))
	reply := authority.wrap(request, facts, authority.certificate(sshKey, ssh.HostCert), host.folder)
	if status := host.run("accept", "--public-key", host.publicKeyFile, reply); status != 1 || !strings.Contains(host.err.String(), "was not made for this TPM") {
		t.Errorf("accept of a reply to a forged request ended with %d: %s", status, host.err.String())
	}
	if _, err := os.Stat(filepath.Join(host.folder, "ssh_host_tpm_key-cert.pub")); err == nil {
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
	host := newHost(t)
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
			public := hostKeyTemplate(true)
			public.Unique = eccPoint(&other.PublicKey)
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

// A host key that could be taken out of its TPM is certified by the TPM
// as what it is, and the authority refuses it.
func TestHostKeyThatCanLeave(t *testing.T) {
	host := newHost(t)
	host.store(eccEndorsement.certificate, host.certifyEndorsement(eccEndorsement))
	parent, err := tpm2.ReadPublic{ObjectHandle: testParent}.Execute(host.tpm)
	check(t, err)
	created, err := tpm2.Create{
		ParentHandle: tpm2.AuthHandle{Handle: testParent, Name: parent.Name, Auth: tpm2.PasswordAuth(nil)},
		InPublic:     tpm2.New2B(hostKeyTemplate(false)),
	}.Execute(host.tpm)
	check(t, err)
	// With no reference to the primary key, its handle is given.
	host.ptool(tpm2.Marshal(created.OutPublic), tpm2.Marshal(created.OutPrivate), nil, "")
	if status := host.run("request", "--token", "ssh", "--key-label", "host"); status != 1 || !strings.Contains(host.err.String(), "not a persistent one") {
		t.Errorf("request with no reference to the primary key ended with %d: %s", status, host.err.String())
	}
	location := host.request("--parent", "0x81000001")
	request, err := hostrequest.Read(location)
	check(t, err)
	_, err = newAuthority(t, host.maker).verify(request)
	if err == nil || !strings.Contains(err.Error(), "can be moved out of its TPM") {
		t.Errorf("Verify said %v", err)
	}
}

func TestRequestFailures(t *testing.T) {
	host := newHost(t)
	host.store(eccEndorsement.certificate, host.certifyEndorsement(eccEndorsement))
	public, err := os.ReadFile(filepath.Join(host.folder, "tools", "key.pub"))
	check(t, err)
	private, err := os.ReadFile(filepath.Join(host.folder, "tools", "key.priv"))
	check(t, err)
	reference, err := os.ReadFile(filepath.Join(host.folder, "tools", "key.tr"))
	check(t, err)

	if status := host.run("request", "--token", "ssh"); status != 2 {
		t.Errorf("request with no key label ended with %d", status)
	}
	if status := host.run("request", "--token", "ssh", "--key-label", "host", "--name", "../web1"); status != 2 {
		t.Errorf("request with a name that is a path ended with %d", status)
	}

	// The wrong authorization for the key, as a wrong PIN would
	// give were the token to allow it.
	host.ptool(public, private, reference, "not the authorization")
	if status := host.run("request", "--token", "ssh", "--key-label", "host"); status != 1 || !strings.Contains(host.err.String(), "did not certify the host key") {
		t.Errorf("request with the wrong authorization ended with %d: %s", status, host.err.String())
	}

	// A reference to a primary key that is another key.
	wrong := append([]byte{}, reference...)
	wrong[10] ^= 1
	host.ptool(public, private, wrong, testKeyAuth)
	if status := host.run("request", "--token", "ssh", "--key-label", "host"); status != 1 || !strings.Contains(host.err.String(), "is not the token's primary key") {
		t.Errorf("request with another primary key ended with %d: %s", status, host.err.String())
	}

	// A tpm2_ptool that fails says why.
	failing := "#!/bin/sh\necho 'error: at least one of the arguments --sopin --userpin is required' >&2\nexit 1\n"
	check(t, os.WriteFile(filepath.Join(host.folder, "tools", "tpm2_ptool"), []byte(failing), 0o755))
	if status := host.run("request", "--token", "ssh", "--key-label", "host"); status != 1 || !strings.Contains(host.err.String(), "--userpin is required") {
		t.Errorf("request with a failing tpm2_ptool ended with %d: %s", status, host.err.String())
	}
}

func TestAcceptRefusesCertificate(t *testing.T) {
	host := newHost(t)
	host.store(eccEndorsement.certificate, host.certifyEndorsement(eccEndorsement))
	location := host.request()
	authority := newAuthority(t, host.maker)
	impostor := newAuthority(t, host.maker)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	otherKey, err := ssh.NewPublicKey(&other.PublicKey)
	check(t, err)
	saved := filepath.Join(host.folder, "ssh_host_tpm_key-cert.pub")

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
			reply := authority.reply(location, test.certificate)
			status := host.run("accept", "--public-key", host.publicKeyFile, "--authority", authority.publicKeyFile(host.folder), reply)
			if status != 1 || !strings.Contains(host.err.String(), test.want) {
				t.Errorf("accept ended with %d: %s", status, host.err.String())
			}
			if _, err := os.Stat(saved); err == nil {
				t.Error("a certificate was saved")
			}
		})
	}

	// A reply that was changed on its way.
	reply, err := hostrequest.ReadReply(authority.reply(location, authority.certificate(host.hostKey, ssh.HostCert)))
	check(t, err)
	reply.Certificate[len(reply.Certificate)-1] ^= 1
	changed := filepath.Join(host.folder, "changed"+hostrequest.ReplySuffix)
	check(t, reply.Write(changed))
	if status := host.run("accept", "--public-key", host.publicKeyFile, changed); status != 1 || !strings.Contains(host.err.String(), "does not decrypt") {
		t.Errorf("accept of a changed reply ended with %d: %s", status, host.err.String())
	}
}
