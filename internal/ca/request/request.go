// Package request reads and verifies a Cayk user certificate request,
// offline.
//
// A request is the three files Save Request… puts in a zip archive: an
// SSH public key, the YubiKey's attestation of it, and an App Attest
// assertion over that attestation. The format and the checks made here
// are described in docs/user-certificate-request.md.
package request

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/certs"
)

// DefaultAppID is the App ID of caykd as this repository builds it: the
// team identifier, then the bundle identifier. A build under another
// team has another, and is not this Cayk.
const DefaultAppID = "TBB7ALYZ7D.org.theta44.cayk.daemon"

// What every Cayk App Attest key's attestation is bound to. See
// AppAttestation in CaykXPC.
const keyAttestationClientData = "cayk-appattest-key-v1"

const (
	yubicoExtensions    = "1.3.6.1.4.1.41482.3"
	appleNonceExtension = "1.2.840.113635.100.8.2"
)

// No file of a request comes near this, so a larger one is not a
// request.
const maxFileSize = 1 << 20

var (
	pinPolicies   = map[byte]string{1: "never", 2: "once", 3: "always", 4: "match once", 5: "match always"}
	touchPolicies = map[byte]string{1: "never", 2: "always", 3: "cached"}
)

// Files are a request's three files, as they were read.
type Files struct {
	// Name is the public key file's name without ".pub", as in
	// "yubikey-12345678-9A".
	Name        string
	PublicKey   []byte
	Attestation []byte
	AppAttest   []byte
}

// Read reads a request from a zip archive or from a folder holding its
// three files.
func Read(location string) (*Files, error) {
	info, err := os.Stat(location)
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{}
	if info.IsDir() {
		entries, err := os.ReadDir(location)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if !entry.Type().IsRegular() || !isRequestFile(entry.Name()) {
				continue
			}
			file, err := os.Open(filepath.Join(location, entry.Name()))
			if err != nil {
				return nil, err
			}
			contents, err := readLimited(file, entry.Name())
			file.Close()
			if err != nil {
				return nil, err
			}
			files[entry.Name()] = contents
		}
	} else {
		archive, err := zip.OpenReader(location)
		if err != nil {
			return nil, fmt.Errorf("%s can't be read as a zip archive: %v", location, err)
		}
		defer archive.Close()
		for _, entry := range archive.File {
			name := path.Base(entry.Name)
			if entry.FileInfo().IsDir() || !isRequestFile(name) {
				continue
			}
			file, err := entry.Open()
			if err != nil {
				return nil, fmt.Errorf("%s can't be read as a zip archive: %v", location, err)
			}
			contents, err := readLimited(file, name)
			file.Close()
			if err != nil {
				return nil, err
			}
			if _, twice := files[name]; twice {
				return nil, fmt.Errorf("the archive holds %s twice", name)
			}
			files[name] = contents
		}
	}

	only := func(what, suffix string) (string, []byte, error) {
		var found []string
		for name := range files {
			if strings.HasSuffix(name, suffix) {
				found = append(found, name)
			}
		}
		if len(found) != 1 {
			return "", nil, fmt.Errorf("expected one %s, found %d", what, len(found))
		}
		return found[0], files[found[0]], nil
	}
	request := &Files{}
	name, contents, err := only("public key (.pub)", ".pub")
	if err != nil {
		return nil, err
	}
	request.Name, request.PublicKey = strings.TrimSuffix(name, ".pub"), contents
	if _, request.Attestation, err = only("attestation (-attestation.pem)", "-attestation.pem"); err != nil {
		return nil, err
	}
	if _, request.AppAttest, err = only("App Attest file (-appattest.json)", "-appattest.json"); err != nil {
		return nil, err
	}
	return request, nil
}

// A certificate that was since written beside the key is not the key.
func isRequestFile(name string) bool {
	if strings.HasSuffix(name, "-cert.pub") {
		return false
	}
	return strings.HasSuffix(name, ".pub") || strings.HasSuffix(name, "-attestation.pem") ||
		strings.HasSuffix(name, "-appattest.json")
}

func readLimited(file io.Reader, name string) ([]byte, error) {
	contents, err := io.ReadAll(io.LimitReader(file, maxFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("%s can't be read: %v", name, err)
	}
	if len(contents) > maxFileSize {
		return nil, fmt.Errorf("%s is too large to be part of a request", name)
	}
	return contents, nil
}

// Options say what a request must chain to and which Cayk may have made
// it.
type Options struct {
	// AppID is the App ID of the caykd to accept.
	AppID string
	// AllowDevelopment accepts an App Attest key from Apple's
	// development environment.
	AllowDevelopment bool
	// YubicoAuthorities sign the certificate from a YubiKey's slot
	// F9.
	YubicoAuthorities []*x509.Certificate
	// AppleRoot is the root of the App Attest key's certificate
	// chain.
	AppleRoot *x509.Certificate
	// Now is when the request is verified.
	Now time.Time
}

// DefaultOptions accept caykd as this repository builds it, in Apple's
// production environment, with the Yubico and Apple authorities pinned
// in the certs folder.
func DefaultOptions() Options {
	var authorities []*x509.Certificate
	for _, pem := range certs.YubicoPIVAuthorities() {
		authorities = append(authorities, pinned(pem))
	}
	return Options{
		AppID:             DefaultAppID,
		YubicoAuthorities: authorities,
		AppleRoot:         pinned(certs.AppleAppAttestationRootCA()),
		Now:               time.Now(),
	}
}

// A certificate from the certs folder, which holds one to a file.
func pinned(pem []byte) *x509.Certificate {
	certificates, err := ParseCertificates(pem)
	if err != nil || len(certificates) != 1 {
		panic(fmt.Sprintf("a pinned certificate is not one certificate: %v", err))
	}
	return certificates[0]
}

// ParseCertificates reads every certificate in a PEM file, which must
// hold at least one and nothing else.
func ParseCertificates(data []byte) ([]*x509.Certificate, error) {
	var certificates []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("a %s is where a certificate should be", block.Type)
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certificates = append(certificates, certificate)
	}
	if len(bytes.TrimSpace(data)) != 0 {
		return nil, errors.New("something that is not a certificate follows the certificates")
	}
	if len(certificates) == 0 {
		return nil, errors.New("no certificates")
	}
	return certificates, nil
}

// Facts are what a verified request attests.
type Facts struct {
	// Name is the request's name, as in "yubikey-12345678-9A".
	Name string
	// PublicKey is the key to certify, and Comment the comment Cayk
	// keeps for it.
	PublicKey ssh.PublicKey
	Comment   string

	// Authority is the Yubico authority the attestation chains to.
	Authority     string
	YubiKeySerial uint64
	Firmware      string
	// Slot is the subject of the attestation certificate, which
	// names the slot.
	Slot        string
	PINPolicy   string
	TouchPolicy string
	// AttestationSerial is the attestation certificate's serial
	// number, in upper-case hex. A YubiKey gives every attestation
	// a new one: recording it refuses a replay.
	AttestationSerial string

	AppID       string
	Environment string
	// KeyID is the App Attest key's identifier, in base64.
	KeyID string
	// Counter is the count of assertions this Mac's key has made,
	// which orders its requests.
	Counter uint32
	// The lifetime of Apple's certificate for the App Attest key,
	// which is checked as of its first day.
	KeyCertificateNotBefore time.Time
	KeyCertificateNotAfter  time.Time
	KeyCertificateExpired   bool
}

// Print writes the facts, a line to each.
func (facts *Facts) Print(out io.Writer) {
	const layout = "2006-01-02 15:04:05 UTC"
	fmt.Fprintln(out, "YubiKey attestation")
	fmt.Fprintf(out, "  YubiKey attestation chains to: %s\n", facts.Authority)
	fmt.Fprintf(out, "  Public key: %s %s\n", facts.PublicKey.Type(), ssh.FingerprintSHA256(facts.PublicKey))
	if facts.Comment != "" {
		fmt.Fprintf(out, "  Comment: %s\n", facts.Comment)
	}
	fmt.Fprintf(out, "  YubiKey serial number: %d\n", facts.YubiKeySerial)
	if facts.Firmware != "" {
		fmt.Fprintf(out, "  Firmware: %s\n", facts.Firmware)
	}
	fmt.Fprintf(out, "  Slot: %s\n", facts.Slot)
	fmt.Fprintf(out, "  PIN policy: %s\n", facts.PINPolicy)
	fmt.Fprintf(out, "  Touch policy: %s\n", facts.TouchPolicy)
	fmt.Fprintf(out, "  Attestation certificate serial: %s\n", facts.AttestationSerial)
	fmt.Fprintln(out, "App Attest")
	fmt.Fprintf(out, "  App Attest key certificate: %s to %s\n",
		facts.KeyCertificateNotBefore.UTC().Format(layout), facts.KeyCertificateNotAfter.UTC().Format(layout))
	if facts.KeyCertificateExpired {
		fmt.Fprintln(out, "  Note: that certificate has expired, as is usual: it was checked as of its first day")
	}
	fmt.Fprintf(out, "  App Attest app: %s\n", facts.AppID)
	fmt.Fprintf(out, "  App Attest environment: %s\n", facts.Environment)
	fmt.Fprintf(out, "  App Attest keyId: %s\n", facts.KeyID)
	fmt.Fprintf(out, "  App Attest counter: %d\n", facts.Counter)
}

// Verify makes every check on a request and returns what it attests.
func Verify(files *Files, options Options) (*Facts, error) {
	facts := &Facts{Name: files.Name}
	if err := verifyYubiKey(files, options, facts); err != nil {
		return nil, err
	}
	if err := verifyAppAttest(files, options, facts); err != nil {
		return nil, err
	}
	return facts, nil
}

func isValidAt(certificate *x509.Certificate, moment time.Time) bool {
	return !moment.Before(certificate.NotBefore) && !moment.After(certificate.NotAfter)
}

// Whether issuer is named as the issuer of certificate and its key
// signed it.
func isIssuedBy(certificate, issuer *x509.Certificate) bool {
	return bytes.Equal(certificate.RawIssuer, issuer.RawSubject) &&
		issuer.CheckSignature(certificate.SignatureAlgorithm, certificate.RawTBSCertificate, certificate.Signature) == nil
}

// The raw value of the extension oid, or nil.
func extension(certificate *x509.Certificate, oid string) []byte {
	for _, item := range certificate.Extensions {
		if item.Id.String() == oid {
			return item.Value
		}
	}
	return nil
}

// The YubiKey's attestation, and that it is of the public key.
func verifyYubiKey(files *Files, options Options, facts *Facts) error {
	certificates, err := ParseCertificates(files.Attestation)
	if err != nil {
		return fmt.Errorf("the attestation file holds no certificates: %v", err)
	}
	if len(certificates) != 2 {
		return fmt.Errorf("the attestation file holds %d certificates, not 2", len(certificates))
	}
	slot, signer := certificates[0], certificates[1]

	var authority *x509.Certificate
	for _, candidate := range options.YubicoAuthorities {
		if isIssuedBy(signer, candidate) {
			authority = candidate
			break
		}
	}
	if authority == nil {
		return errors.New("the certificate from slot F9 is not signed by a Yubico PIV attestation authority")
	}
	if !isIssuedBy(slot, signer) {
		return errors.New("the key's attestation is not signed by the certificate from slot F9")
	}
	for _, item := range []struct {
		name        string
		certificate *x509.Certificate
	}{{"authority", authority}, {"slot F9", signer}, {"attestation", slot}} {
		if !isValidAt(item.certificate, options.Now) {
			return fmt.Errorf("the %s certificate is not valid now", item.name)
		}
	}
	facts.Authority = authority.Subject.String()

	line := strings.TrimRight(string(files.PublicKey), "\r\n")
	if strings.ContainsAny(line, "\r\n") {
		return errors.New("the public key file is not one SSH public key")
	}
	key, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return errors.New("the public key file is not one SSH public key")
	}
	attested, err := ssh.NewPublicKey(slot.PublicKey)
	if err != nil {
		return errors.New("the attested key is of a type SSH has no encoding for")
	}
	if !bytes.Equal(attested.Marshal(), key.Marshal()) {
		return errors.New("the attestation is for a different key from the public key file")
	}
	facts.PublicKey, facts.Comment = key, comment

	serial := extension(slot, yubicoExtensions+".7")
	policy := extension(slot, yubicoExtensions+".8")
	if serial == nil || policy == nil {
		return errors.New("the attestation lacks Yubico's serial number or policy extension")
	}
	var number *big.Int
	if rest, err := asn1.Unmarshal(serial, &number); err != nil || len(rest) != 0 || !number.IsUint64() {
		return errors.New("the serial number extension is malformed")
	}
	if len(policy) != 2 {
		return errors.New("the policy extension is malformed")
	}
	facts.YubiKeySerial = number.Uint64()
	if firmware := extension(slot, yubicoExtensions+".3"); len(firmware) == 3 {
		facts.Firmware = fmt.Sprintf("%d.%d.%d", firmware[0], firmware[1], firmware[2])
	}
	facts.Slot = slot.Subject.String()
	facts.PINPolicy = policyName(pinPolicies, policy[0])
	facts.TouchPolicy = policyName(touchPolicies, policy[1])
	facts.AttestationSerial = fmt.Sprintf("%X", slot.SerialNumber)
	return nil
}

func policyName(names map[byte]string, value byte) string {
	if name, known := names[value]; known {
		return name
	}
	return fmt.Sprintf("unknown (%d)", value)
}

// The App Attest file. Its fields are named after the parameters of
// DCAppAttestService.
type appAttestFile struct {
	KeyID             *string `json:"keyId"`
	AttestationObject *string `json:"attestationObject"`
	AssertionObject   *string `json:"assertionObject"`
}

type attestationObject struct {
	Format    string `cbor:"fmt"`
	Statement struct {
		Certificates [][]byte `cbor:"x5c"`
	} `cbor:"attStmt"`
	AuthenticatorData []byte `cbor:"authData"`
}

type assertionObject struct {
	Signature         []byte `cbor:"signature"`
	AuthenticatorData []byte `cbor:"authenticatorData"`
}

func digest(parts ...[]byte) []byte {
	hash := sha256.New()
	for _, part := range parts {
		hash.Write(part)
	}
	return hash.Sum(nil)
}

// Apple's attestation of Cayk's key, and that key's assertion over the
// YubiKey's attestation.
func verifyAppAttest(files *Files, options Options, facts *Facts) error {
	var file appAttestFile
	if err := json.Unmarshal(files.AppAttest, &file); err != nil {
		return fmt.Errorf("the App Attest file is malformed: %v", err)
	}
	if file.KeyID == nil || file.AttestationObject == nil || file.AssertionObject == nil {
		return errors.New("the App Attest file is malformed: a field is missing")
	}
	var decoded [3][]byte
	for index, field := range []string{*file.KeyID, *file.AttestationObject, *file.AssertionObject} {
		var err error
		if decoded[index], err = base64.StdEncoding.Strict().DecodeString(field); err != nil {
			return fmt.Errorf("the App Attest file is malformed: %v", err)
		}
	}
	keyID := decoded[0]
	var attestation attestationObject
	if err := cbor.Unmarshal(decoded[1], &attestation); err != nil {
		return fmt.Errorf("the attestation object is malformed: %v", err)
	}
	var assertion assertionObject
	if err := cbor.Unmarshal(decoded[2], &assertion); err != nil {
		return fmt.Errorf("the assertion object is malformed: %v", err)
	}
	appIDHash := digest([]byte(options.AppID))

	// The key's attestation, as Apple's "Validating apps that
	// connect to your server" has it.
	if attestation.Format != "apple-appattest" {
		return errors.New("the attestation object is not App Attest's")
	}
	if len(attestation.Statement.Certificates) != 2 {
		return fmt.Errorf("the attestation object holds %d certificates, not 2", len(attestation.Statement.Certificates))
	}
	var chain [2]*x509.Certificate
	for index, der := range attestation.Statement.Certificates {
		var err error
		if chain[index], err = x509.ParseCertificate(der); err != nil {
			return fmt.Errorf("the attestation object is malformed: %v", err)
		}
	}
	credential, intermediate, root := chain[0], chain[1], options.AppleRoot
	if !isIssuedBy(intermediate, root) {
		return errors.New("the App Attest intermediate is not signed by Apple's App Attestation Root CA")
	}
	if !isIssuedBy(credential, intermediate) {
		return errors.New("the App Attest key's certificate is not signed by Apple's intermediate")
	}
	if !isValidAt(root, options.Now) {
		return errors.New("Apple's App Attest root certificate is not valid now")
	}
	if !isValidAt(intermediate, options.Now) {
		return errors.New("Apple's App Attest intermediate certificate is not valid now")
	}
	// The key's certificate lasts three days, and a request may be
	// verified long after the key was attested, so it is checked as
	// of its own first day.
	if !isValidAt(intermediate, credential.NotBefore) {
		return errors.New("the App Attest key was certified outside its issuer's lifetime")
	}
	facts.KeyCertificateNotBefore, facts.KeyCertificateNotAfter = credential.NotBefore, credential.NotAfter
	facts.KeyCertificateExpired = !isValidAt(credential, options.Now)

	authenticatorData := attestation.AuthenticatorData
	nonce := digest(authenticatorData, digest([]byte(keyAttestationClientData)))
	// SEQUENCE { [1] { OCTET STRING nonce } }
	expected := append([]byte{0x30, 0x24, 0xA1, 0x22, 0x04, 0x20}, nonce...)
	if !bytes.Equal(extension(credential, appleNonceExtension), expected) {
		return errors.New("the App Attest key's attestation is not bound to Cayk's client data")
	}

	publicKey, isEC := credential.PublicKey.(*ecdsa.PublicKey)
	if !isEC {
		return errors.New("the App Attest key is not an elliptic curve key")
	}
	point, err := publicKey.ECDH()
	if err != nil {
		return errors.New("the App Attest key is not an elliptic curve key")
	}
	if !bytes.Equal(digest(point.Bytes()), keyID) {
		return errors.New("keyId is not the hash of the attested key")
	}

	if len(authenticatorData) < 55 {
		return errors.New("the attestation object's authenticator data is too short")
	}
	if !bytes.Equal(authenticatorData[:32], appIDHash) {
		return fmt.Errorf("the App Attest key belongs to another app, not %s", options.AppID)
	}
	if !bytes.Equal(authenticatorData[33:37], make([]byte, 4)) {
		return errors.New("the attestation's counter is not 0")
	}
	switch string(authenticatorData[37:53]) {
	case "appattest\x00\x00\x00\x00\x00\x00\x00":
		facts.Environment = "production"
	case "appattestdevelop":
		facts.Environment = "development"
		if !options.AllowDevelopment {
			return errors.New("the App Attest key is from Apple's development environment, which is not allowed")
		}
	default:
		return errors.New("the App Attest key's environment is not one of Apple's")
	}
	length := int(authenticatorData[53])<<8 | int(authenticatorData[54])
	if len(authenticatorData) < 55+length || !bytes.Equal(authenticatorData[55:55+length], keyID) {
		return errors.New("the attestation's credential is not keyId")
	}
	facts.AppID, facts.KeyID = options.AppID, *file.KeyID

	// The assertion over the YubiKey's attestation, byte for byte
	// as the file holds it.
	signed := digest(assertion.AuthenticatorData, digest(files.Attestation))
	if !ecdsa.VerifyASN1(publicKey, digest(signed), assertion.Signature) {
		return errors.New("the assertion is not the App Attest key's signature over this attestation file")
	}
	if len(assertion.AuthenticatorData) < 37 {
		return errors.New("the assertion's authenticator data is too short")
	}
	if !bytes.Equal(assertion.AuthenticatorData[:32], appIDHash) {
		return errors.New("the assertion is for another app")
	}
	data := assertion.AuthenticatorData
	facts.Counter = uint32(data[33])<<24 | uint32(data[34])<<16 | uint32(data[35])<<8 | uint32(data[36])
	if facts.Counter == 0 {
		return errors.New("the assertion's counter is 0")
	}
	return nil
}
