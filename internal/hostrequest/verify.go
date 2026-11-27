package hostrequest

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"time"

	"github.com/google/go-tpm/tpm2"
	"golang.org/x/crypto/ssh"
)

// The subject alternative name, which names the TPM's maker, model and
// version in an endorsement key's certificate. It is critical there,
// and crypto/x509 does not read the form it takes.
var subjectAlternativeName = asn1.ObjectIdentifier{2, 5, 29, 17}

// Options say which TPMs a request may come from.
type Options struct {
	// Roots are the TPM makers' authorities that an endorsement
	// key's certificate must chain to.
	Roots []*x509.Certificate
	// Intermediates are authorities between those and the
	// certificate, beside any the request brings itself.
	Intermediates []*x509.Certificate
	// Now is when the request is verified.
	Now time.Time
}

// Facts are what a verified request attests.
type Facts struct {
	// PublicKey is the host key, and Comment what the public key
	// file says after it, which is the host's name as the host gave
	// it.
	PublicKey ssh.PublicKey
	Comment   string
	// Endorsement is the endorsement key's certificate, and
	// EndorsementFingerprint names its key, which is the TPM's for
	// as long as the TPM lasts.
	Endorsement            *x509.Certificate
	EndorsementFingerprint string
	// Clock, ResetCount and RestartCount are the TPM's when it
	// certified the key, which order one TPM's requests.
	// FirmwareVersion is the TPM's.
	Clock           uint64
	ResetCount      uint32
	RestartCount    uint32
	FirmwareVersion uint64

	// What Wrap makes the credential for.
	endorsementKey  *tpm2.TPMTPublic
	attestationName []byte
}

// ParseCertificates reads the certificates in a PEM file, in order.
func ParseCertificates(contents []byte) ([]*x509.Certificate, error) {
	var certificates []*x509.Certificate
	for {
		var block *pem.Block
		block, contents = pem.Decode(contents)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certificates = append(certificates, certificate)
	}
	if len(certificates) == 0 {
		return nil, errors.New("there is no certificate in the PEM")
	}
	return certificates, nil
}

// EndorsementKey gives the endorsement key that a certificate is for as
// the TPM's own public area for it, which is the TCG's standard
// template with the key filled in: RSA 2048 or ECC P-256. A credential
// is made for that, and its name is the one the TPM knows the key by.
func EndorsementKey(certificate *x509.Certificate) (*tpm2.TPMTPublic, error) {
	switch key := certificate.PublicKey.(type) {
	case *rsa.PublicKey:
		if key.N.BitLen() != 2048 || key.E != 65537 {
			return nil, errors.New("the endorsement key is RSA, but not 2048 bits with the usual exponent")
		}
		public := tpm2.RSAEKTemplate
		public.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{Buffer: key.N.FillBytes(make([]byte, 256))})
		return &public, nil
	case *ecdsa.PublicKey:
		if key.Curve != elliptic.P256() {
			return nil, errors.New("the endorsement key is on a curve other than P-256")
		}
		public := tpm2.ECCEKTemplate
		public.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
			X: tpm2.TPM2BECCParameter{Buffer: key.X.FillBytes(make([]byte, 32))},
			Y: tpm2.TPM2BECCParameter{Buffer: key.Y.FillBytes(make([]byte, 32))},
		})
		return &public, nil
	case nil:
		return nil, errors.New("the endorsement key's certificate has a key of a kind that can't be read, as one marked RSA-OAEP is")
	default:
		return nil, fmt.Errorf("the endorsement key is a %T, not RSA or ECC", key)
	}
}

// PublicFingerprint names the key in a TPM's public area, as
// Fingerprint does.
func PublicFingerprint(public *tpm2.TPMTPublic) (string, error) {
	key, err := tpm2.Pub(*public)
	if err != nil {
		return "", err
	}
	encoded, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return "", err
	}
	return Fingerprint(encoded), nil
}

// SSHPublicKey gives the key in a TPM's public area as SSH has it.
func SSHPublicKey(public *tpm2.TPMTPublic) (ssh.PublicKey, error) {
	key, err := tpm2.Pub(*public)
	if err != nil {
		return nil, err
	}
	return ssh.NewPublicKey(key)
}

// publicArea reads a TPM2B_PUBLIC file.
func publicArea(file []byte, what string) (*tpm2.TPMTPublic, error) {
	contents, rest, err := sized(file)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("the %s is not a TPM2B_PUBLIC", what)
	}
	public, err := tpm2.Unmarshal[tpm2.TPMTPublic](contents)
	if err != nil {
		return nil, fmt.Errorf("the %s can't be read: %v", what, err)
	}
	// The name is of these bytes, so they must be all there is.
	if !bytes.Equal(tpm2.Marshal(public), contents) {
		return nil, fmt.Errorf("the %s is not a TPM2B_PUBLIC", what)
	}
	return public, nil
}

// Verify checks a request and returns what it attests: that the host
// key was generated in a TPM and can't leave it, by the word of an
// attestation key that says it is in the TPM the endorsement key's
// certificate is for.
//
// That last part is only the request's word. Nothing here shows that
// the attestation key is in that TPM, or in any. What does is that the
// certificate is given out only as Wrap makes it, which a TPM opens
// only if it holds both keys.
func Verify(request *Request, options Options) (*Facts, error) {
	facts := &Facts{}

	// The public key, which is what the authority signs.
	key, comment, _, rest, err := ssh.ParseAuthorizedKey(request.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("the public key can't be read: %v", err)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("the public key file holds more than one key")
	}
	facts.PublicKey, facts.Comment = key, comment

	// The endorsement key's certificate, which the TPM's maker
	// vouches for.
	certificates, err := ParseCertificates(request.Endorsement)
	if err != nil {
		return nil, fmt.Errorf("the endorsement key's certificate can't be read: %v", err)
	}
	endorsement := certificates[0]
	if len(options.Roots) == 0 {
		return nil, errors.New("no TPM maker's authority is trusted")
	}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	for _, root := range options.Roots {
		roots.AddCert(root)
	}
	for _, intermediate := range append(certificates[1:], options.Intermediates...) {
		intermediates.AddCert(intermediate)
	}
	unhandled := endorsement.UnhandledCriticalExtensions
	endorsement.UnhandledCriticalExtensions = nil
	for _, extension := range unhandled {
		if !extension.Equal(subjectAlternativeName) {
			endorsement.UnhandledCriticalExtensions = append(endorsement.UnhandledCriticalExtensions, extension)
		}
	}
	if _, err := endorsement.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   options.Now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return nil, fmt.Errorf("the endorsement key's certificate does not chain to a trusted TPM maker: %v", err)
	}
	facts.Endorsement = endorsement
	if facts.endorsementKey, err = EndorsementKey(endorsement); err != nil {
		return nil, err
	}
	if facts.EndorsementFingerprint, err = PublicFingerprint(facts.endorsementKey); err != nil {
		return nil, err
	}

	// The attestation key: one that only signs what its TPM made,
	// and can't leave the TPM.
	attestation, err := publicArea(request.Attestation, "attestation key's public area")
	if err != nil {
		return nil, err
	}
	attributes := attestation.ObjectAttributes
	var lacks []string
	for _, attribute := range []struct {
		name string
		set  bool
	}{
		{"fixedTPM", attributes.FixedTPM},
		{"fixedParent", attributes.FixedParent},
		{"sensitiveDataOrigin", attributes.SensitiveDataOrigin},
		{"restricted", attributes.Restricted},
		{"sign", attributes.SignEncrypt},
	} {
		if !attribute.set {
			lacks = append(lacks, attribute.name)
		}
	}
	if len(lacks) != 0 {
		return nil, fmt.Errorf("the attestation key is not %s", strings.Join(lacks, ", "))
	}
	if attributes.Decrypt {
		return nil, errors.New("the attestation key also decrypts")
	}
	if attestation.NameAlg != tpm2.TPMAlgSHA256 {
		return nil, errors.New("the attestation key is not named with SHA-256")
	}
	name, err := tpm2.ObjectName(attestation)
	if err != nil {
		return nil, err
	}
	facts.attestationName = name.Buffer

	// Its signature over the certification.
	attestBytes, signatureBytes, err := SplitCertification(request.Certification)
	if err != nil {
		return nil, err
	}
	signature, err := tpm2.Unmarshal[tpm2.TPMTSignature](signatureBytes)
	if err != nil {
		return nil, fmt.Errorf("the certification's signature can't be read: %v", err)
	}
	if err := verifySignature(attestation, attestBytes, signature); err != nil {
		return nil, err
	}

	// What it certifies: the host key, by name, for this public key
	// file.
	attest, err := tpm2.Unmarshal[tpm2.TPMSAttest](attestBytes)
	if err != nil {
		return nil, fmt.Errorf("the certification can't be read: %v", err)
	}
	if attest.Magic != tpm2.TPMGeneratedValue {
		return nil, errors.New("the certification was not made by a TPM")
	}
	if attest.Type != tpm2.TPMSTAttestCertify {
		return nil, errors.New("the attestation key signed something other than a certification of a key")
	}
	certified, err := attest.Attested.Certify()
	if err != nil {
		return nil, fmt.Errorf("the certification can't be read: %v", err)
	}
	if !bytes.Equal(attest.ExtraData.Buffer, QualifyingData(request.PublicKey)) {
		return nil, errors.New("the certification was made for another public key file")
	}
	hostKey, err := publicArea(request.Key, "host key's public area")
	if err != nil {
		return nil, err
	}
	hostName, err := tpm2.ObjectName(hostKey)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(certified.Name.Buffer, hostName.Buffer) {
		return nil, errors.New("the certification is of another key than the host key's public area")
	}
	facts.Clock, facts.ResetCount, facts.RestartCount = attest.ClockInfo.Clock, attest.ClockInfo.ResetCount, attest.ClockInfo.RestartCount
	facts.FirmwareVersion = attest.FirmwareVersion

	// The host key: generated in the TPM, unable to leave it, and
	// the key in the public key file.
	attributes = hostKey.ObjectAttributes
	switch {
	case !attributes.FixedTPM || !attributes.FixedParent:
		return nil, errors.New("the host key can be moved out of its TPM")
	case !attributes.SensitiveDataOrigin:
		return nil, errors.New("the host key was not generated in its TPM")
	case !attributes.SignEncrypt:
		return nil, errors.New("the host key does not sign")
	}
	fromTPM, err := SSHPublicKey(hostKey)
	if err != nil {
		return nil, fmt.Errorf("the host key's public area holds no key SSH can use: %v", err)
	}
	if !bytes.Equal(fromTPM.Marshal(), key.Marshal()) {
		return nil, errors.New("the public key is not the key in the host key's public area")
	}
	return facts, nil
}

// verifySignature checks an attestation key's signature. cayk host
// makes its attestation key ECDSA on P-256 with SHA-256, so that is all
// that is taken.
func verifySignature(attestation *tpm2.TPMTPublic, signed []byte, signature *tpm2.TPMTSignature) error {
	key, err := tpm2.Pub(*attestation)
	if err != nil {
		return fmt.Errorf("the attestation key can't be read: %v", err)
	}
	public, isECDSA := key.(*ecdsa.PublicKey)
	if !isECDSA || public.Curve != elliptic.P256() || signature.SigAlg != tpm2.TPMAlgECDSA {
		return errors.New("the attestation key is not an ECDSA key on P-256")
	}
	ecdsaSignature, err := signature.Signature.ECDSA()
	if err != nil {
		return fmt.Errorf("the certification's signature can't be read: %v", err)
	}
	if ecdsaSignature.Hash != tpm2.TPMAlgSHA256 {
		return errors.New("the certification is not signed with SHA-256")
	}
	digest := sha256.Sum256(signed)
	r := new(big.Int).SetBytes(ecdsaSignature.SignatureR.Buffer)
	s := new(big.Int).SetBytes(ecdsaSignature.SignatureS.Buffer)
	if !ecdsa.Verify(public, digest[:], r, s) {
		return errors.New("the certification is not signed by the attestation key")
	}
	return nil
}

// Wrap makes the reply to a verified request: the certificate,
// encrypted with a new key, and that key as a credential for the
// request's endorsement key and attestation key. A TPM gives the key up
// only if it holds that endorsement key and an attestation key of that
// name, so a certificate for a request that lied about either is never
// read.
func Wrap(request *Request, facts *Facts, certificate []byte, random io.Reader) (*Reply, error) {
	encapsulation, err := tpm2.ImportEncapsulationKey(facts.endorsementKey)
	if err != nil {
		return nil, err
	}
	key := make([]byte, KeySize)
	if _, err := io.ReadFull(random, key); err != nil {
		return nil, err
	}
	idObject, secret, err := tpm2.CreateCredential(random, encapsulation, facts.attestationName, key)
	if err != nil {
		return nil, err
	}
	sealed, err := seal(key, certificate, random)
	if err != nil {
		return nil, err
	}
	return &Reply{Name: request.Name, Credential: joinCredential(idObject, secret), Certificate: sealed}, nil
}

// SameKey says whether a certificate's key is the key in a TPM's public
// area.
func SameKey(certificate *x509.Certificate, public *tpm2.TPMTPublic) bool {
	key, err := tpm2.Pub(*public)
	if err != nil {
		return false
	}
	equal, can := key.(interface{ Equal(crypto.PublicKey) bool })
	return can && certificate.PublicKey != nil && equal.Equal(certificate.PublicKey)
}
