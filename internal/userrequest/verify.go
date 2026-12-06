package userrequest

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/certs"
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

var (
	pinPolicies   = map[byte]string{1: "never", 2: "once", 3: "always", 4: "match once", 5: "match always"}
	touchPolicies = map[byte]string{1: "never", 2: "always", 3: "cached"}
)

// Options say what a request must chain to and which Cayk may have made
// it.
type Options struct {
	// AppID is the App ID of the caykd to accept.
	AppID string
	// AllowDevelopment accepts an App Attest key from Apple's
	// development environment.
	AllowDevelopment bool
	// RequireAppAttest refuses a request with no App Attest file, as
	// one from cayk user is.
	RequireAppAttest bool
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
	certificates, err := certs.Parse(pem)
	if err != nil || len(certificates) != 1 {
		panic(fmt.Sprintf("a pinned certificate is not one certificate: %v", err))
	}
	return certificates[0]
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
	// attested is the key as the attestation certificate holds it,
	// which a certificate is wrapped for.
	attested crypto.PublicKey

	// AppAttested is whether the request holds an App Attest file,
	// which one from the Cayk app does and one from cayk user does
	// not. What follows is of that file.
	AppAttested bool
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
	if !facts.AppAttested {
		fmt.Fprintln(out, "  None: the request is cayk user's, with Yubico's word for the key and nobody's for what made the request")
		fmt.Fprintln(out, "  Note: its certificate is given out only wrapped, so that the YubiKey alone opens it")
		return
	}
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
	if files.AppAttest == nil {
		if options.RequireAppAttest {
			return nil, errors.New("it has no App Attest file, which is required: the Cayk app did not make it")
		}
		// Its certificate will be wrapped, so the key must be one
		// that can be wrapped for.
		if _, err := recipient(facts.attested); err != nil {
			return nil, err
		}
		return facts, nil
	}
	if err := verifyAppAttest(files, options, facts); err != nil {
		return nil, err
	}
	facts.AppAttested = true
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
	certificates, err := certs.Parse(files.Attestation)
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
	facts.PublicKey, facts.Comment, facts.attested = key, comment, slot.PublicKey

	read, err := readSlot(slot)
	if err != nil {
		return err
	}
	facts.YubiKeySerial = read.YubiKeySerial
	if firmware := extension(slot, yubicoExtensions+".3"); len(firmware) == 3 {
		facts.Firmware = fmt.Sprintf("%d.%d.%d", firmware[0], firmware[1], firmware[2])
	}
	facts.Slot = slot.Subject.String()
	facts.PINPolicy = policyName(pinPolicies, read.PINPolicy)
	facts.TouchPolicy = policyName(touchPolicies, read.TouchPolicy)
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
