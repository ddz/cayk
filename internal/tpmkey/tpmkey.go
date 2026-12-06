// Package tpmkey keeps an SSH key in a TPM: it has the TPM generate
// the key, keeps what the TPM gives out of it in a file, and signs with
// it. cayk host keeps a host key this way, and cayk ca can keep an
// authority's.
//
// The key is an ordinary TPM key under the primary storage key of the
// owner hierarchy. A TPM makes that primary key the same from the same
// template for as long as the hierarchy's seed lasts, so each run makes
// it again, nothing is made persistent in the TPM, and the file is all
// there is to keep.
package tpmkey

import (
	"bytes"
	"crypto"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sync"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/hostrequest"
)

// Device is the TPM as Linux gives it to several programs at once,
// which is how an agent and other commands both use it.
const Device = "/dev/tpmrm0"

// A Key is one that is loaded in the TPM.
type Key struct {
	Handle tpm2.TPMHandle
	Name   tpm2.TPM2BName
	Public *tpm2.TPMTPublic
}

// Flush lets go of the key, for which a TPM has little room.
func (key *Key) Flush(tpm transport.TPM) {
	tpm2.FlushContext{FlushHandle: key.Handle}.Execute(tpm)
}

// Primary makes a primary key in a hierarchy, whose authorization is
// taken to be empty, as it is unless the host's owner set one.
func Primary(tpm transport.TPM, hierarchy tpm2.TPMHandle, template tpm2.TPMTPublic) (*Key, error) {
	created, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.AuthHandle{Handle: hierarchy, Auth: tpm2.PasswordAuth(nil)},
		InPublic:      tpm2.New2B(template),
	}.Execute(tpm)
	if err != nil {
		return nil, err
	}
	public, err := created.OutPublic.Contents()
	if err != nil {
		return nil, err
	}
	return &Key{Handle: created.ObjectHandle, Name: created.Name, Public: public}, nil
}

// Template is the key's, on P-256, which Preferred and Strongest
// change the curve of: ECDSA, which signs and does nothing else, and which the TPM made and won't let go of. Its authorization
// is empty, since it must be reached unattended: what keeps others from
// it is who can read its file and open the TPM.
var Template = tpm2.TPMTPublic{
	Type:    tpm2.TPMAlgECC,
	NameAlg: tpm2.TPMAlgSHA256,
	ObjectAttributes: tpm2.TPMAObject{
		FixedTPM:            true,
		FixedParent:         true,
		SensitiveDataOrigin: true,
		UserWithAuth:        true,
		NoDA:                true,
		SignEncrypt:         true,
	},
	Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
		Scheme: tpm2.TPMTECCScheme{
			Scheme:  tpm2.TPMAlgECDSA,
			Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
		},
		CurveID: tpm2.TPMECCNistP256,
	}),
}

// The storage key's template: the TCG's for an ECC storage key on
// P-256, as the EK Credential Profile has it as H-2, whose unique field
// is empty. It is the one the TPM 2.0 Key Files specification has a
// reader make when a key file names a hierarchy as its parent, so that
// is the key the key must be under. go-tpm's ECCSRKTemplate fills the
// unique field with zeros, which makes another key.
var storageTemplate = func() tpm2.TPMTPublic {
	template := tpm2.ECCSRKTemplate
	template.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{})
	return template
}()

// StorageKey makes the key the key is kept under: the owner hierarchy's
// primary storage key, which is the same each time it is made, until
// the TPM is cleared.
func StorageKey(tpm transport.TPM) (*Key, error) {
	key, err := Primary(tpm, tpm2.TPMRHOwner, storageTemplate)
	if err != nil {
		return nil, fmt.Errorf("the TPM did not make its storage key, which takes the owner hierarchy's authorization to be empty: %v", err)
	}
	return key, nil
}

// A Stored key is the key as the TPM gives it out: its public area, and
// its private area, which is encrypted under a key that never leaves
// the TPM.
type Stored struct {
	Public  *tpm2.TPMTPublic
	Private tpm2.TPM2BPrivate
}

// The file is a TSS2 private key, as the TCG's TPM 2.0 Key Files
// specification has it and as OpenSSL's TPM providers read it. What it
// calls a private key is the wrapped private area, which is of no use
// away from the TPM.
const fileType = "TSS2 PRIVATE KEY"

// id-loadablekey, which says the file holds a key for TPM2_Load.
var loadableKey = asn1.ObjectIdentifier{2, 23, 133, 10, 1, 3}

// A keyFile is the specification's TPMKey, without the optional fields
// that are never written.
type keyFile struct {
	Type      asn1.ObjectIdentifier
	EmptyAuth bool `asn1:"optional,explicit,tag:0"`
	// Parent is the owner hierarchy, which says that the key is
	// under that hierarchy's primary storage key.
	Parent int64
	// Public is a TPM2B_PUBLIC and Private a TPM2B_PRIVATE.
	Public  []byte
	Private []byte
}

// Encode gives the key's file.
func (key *Stored) Encode() ([]byte, error) {
	der, err := asn1.Marshal(keyFile{
		Type:      loadableKey,
		EmptyAuth: true,
		Parent:    int64(tpm2.TPMRHOwner),
		Public:    tpm2.Marshal(tpm2.New2B(*key.Public)),
		Private:   tpm2.Marshal(key.Private),
	})
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: fileType, Bytes: der}), nil
}

// Decode reads a key's file.
func Decode(contents []byte) (*Stored, error) {
	block, _ := pem.Decode(contents)
	if block == nil || block.Type != fileType {
		return nil, errors.New("it is not a TSS2 private key")
	}
	var file keyFile
	if rest, err := asn1.Unmarshal(block.Bytes, &file); err != nil || len(rest) != 0 {
		return nil, errors.New("it is not a key cayk made")
	}
	if !file.Type.Equal(loadableKey) || !file.EmptyAuth || file.Parent != int64(tpm2.TPMRHOwner) {
		return nil, errors.New("it is not a key cayk made")
	}
	public, err := hostrequest.PublicArea(file.Public, "key's public area")
	if err != nil {
		return nil, err
	}
	private, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](file.Private)
	if err != nil || !bytes.Equal(tpm2.Marshal(private), file.Private) {
		return nil, errors.New("the key's private area is not a TPM2B_PRIVATE")
	}
	return &Stored{Public: public, Private: *private}, nil
}

// SSHKey gives the key as SSH has it, which takes no TPM.
func (key *Stored) SSHKey() (ssh.PublicKey, error) {
	sshKey, err := hostrequest.SSHPublicKey(key.Public)
	if err != nil {
		return nil, fmt.Errorf("the key is of a kind SSH can't use: %v", err)
	}
	return sshKey, nil
}

// A strength is a curve a key may be on, with the hash its signatures
// are made with, which is the one SSH has for a key on that curve.
type strength struct {
	curve tpm2.TPMECCCurve
	hash  tpm2.TPMAlgID
}

// The curves SSH has ECDSA keys on, the strongest first.
var strengths = []strength{
	{tpm2.TPMECCNistP521, tpm2.TPMAlgSHA512},
	{tpm2.TPMECCNistP384, tpm2.TPMAlgSHA384},
	{tpm2.TPMECCNistP256, tpm2.TPMAlgSHA256},
}

// has says whether a TPM has what a capability lists: a curve among
// its curves, or an algorithm among its algorithms. It asks from the
// one that is sought, so the first that is listed is that one or none
// is.
func has(tpm transport.TPM, capability tpm2.TPMCap, property uint32) (bool, error) {
	listed, err := tpm2.GetCapability{Capability: capability, Property: property, PropertyCount: 1}.Execute(tpm)
	if err != nil {
		return false, err
	}
	switch capability {
	case tpm2.TPMCapECCCurves:
		curves, err := listed.CapabilityData.Data.ECCCurves()
		if err != nil {
			return false, err
		}
		return len(curves.ECCCurves) != 0 && uint32(curves.ECCCurves[0]) == property, nil
	default:
		algorithms, err := listed.CapabilityData.Data.Algorithms()
		if err != nil {
			return false, err
		}
		return len(algorithms.AlgProperties) != 0 && uint32(algorithms.AlgProperties[0].Alg) == property, nil
	}
}

// Strongest is the template of a key as Template has it, on the
// strongest curve this TPM has of those SSH has ECDSA keys on: P-521,
// P-384 or P-256, with the hash that goes with each, which the TPM
// must have too. A TPM has P-256 or it is not a TPM 2.0, and many have
// no other. It is for a key that outlasts what it signs and signs
// seldom, as an authority's does.
func Strongest(tpm transport.TPM) (tpm2.TPMTPublic, error) {
	return strongest(strengths, func(capability tpm2.TPMCap, property uint32) (bool, error) {
		return has(tpm, capability, property)
	})
}

// Preferred is the template of a key that signs often and is
// replaced sooner, as a host's and a user's are: on P-384 where the
// TPM has it, and on P-256 otherwise. P-521 costs more for each
// signature than such a key is worth.
func Preferred(tpm transport.TPM) (tpm2.TPMTPublic, error) {
	return strongest(strengths[1:], func(capability tpm2.TPMCap, property uint32) (bool, error) {
		return has(tpm, capability, property)
	})
}

// strongest is the template on the first of the strengths that a TPM
// has, which has what has says it does.
func strongest(strengths []strength, has func(capability tpm2.TPMCap, property uint32) (bool, error)) (tpm2.TPMTPublic, error) {
	for _, strength := range strengths {
		curve, err := has(tpm2.TPMCapECCCurves, uint32(strength.curve))
		if err != nil {
			return tpm2.TPMTPublic{}, fmt.Errorf("the TPM did not say which curves it has: %v", err)
		}
		hash, err := has(tpm2.TPMCapAlgs, uint32(strength.hash))
		if err != nil {
			return tpm2.TPMTPublic{}, fmt.Errorf("the TPM did not say which hashes it has: %v", err)
		}
		if !curve || !hash {
			continue
		}
		template := Template
		template.Parameters = tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			Scheme: tpm2.TPMTECCScheme{
				Scheme:  tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: strength.hash}),
			},
			CurveID: strength.curve,
		})
		return template, nil
	}
	return tpm2.TPMTPublic{}, errors.New("the TPM has none of the curves P-256, P-384 and P-521 with its hash")
}

// Create has the TPM generate a key on the curve Preferred has, and
// returns it as the TPM gives it out: its public area, and its private
// area wrapped so that only this TPM can load it.
func Create(tpm transport.TPM) (*Stored, error) {
	template, err := Preferred(tpm)
	if err != nil {
		return nil, err
	}
	return CreateFrom(tpm, template)
}

// CreateFrom has the TPM generate a key from a template, as Create
// does from Template.
func CreateFrom(tpm transport.TPM, template tpm2.TPMTPublic) (*Stored, error) {
	storage, err := StorageKey(tpm)
	if err != nil {
		return nil, err
	}
	defer storage.Flush(tpm)
	created, err := tpm2.Create{
		ParentHandle: tpm2.AuthHandle{Handle: storage.Handle, Name: storage.Name, Auth: tpm2.PasswordAuth(nil)},
		InPublic:     tpm2.New2B(template),
	}.Execute(tpm)
	if err != nil {
		return nil, fmt.Errorf("the TPM did not generate a key: %v", err)
	}
	public, err := created.OutPublic.Contents()
	if err != nil {
		return nil, err
	}
	return &Stored{Public: public, Private: created.OutPrivate}, nil
}

// Load loads the key under the storage key, which only the TPM that
// generated it can do.
func Load(tpm transport.TPM, stored *Stored) (*Key, error) {
	storage, err := StorageKey(tpm)
	if err != nil {
		return nil, err
	}
	// A TPM has room for few keys at once, and the storage key is
	// only needed to load this one.
	defer storage.Flush(tpm)
	loaded, err := tpm2.Load{
		ParentHandle: tpm2.AuthHandle{Handle: storage.Handle, Name: storage.Name, Auth: tpm2.PasswordAuth(nil)},
		InPrivate:    stored.Private,
		InPublic:     tpm2.New2B(*stored.Public),
	}.Execute(tpm)
	if err != nil {
		return nil, fmt.Errorf("the TPM did not load the key, which it does only if it generated it and has not been cleared since: %v", err)
	}
	return &Key{Handle: loaded.ObjectHandle, Name: loaded.Name, Public: stored.Public}, nil
}

// A signer signs with a key that is loaded in a TPM.
type signer struct {
	// lock is held while the TPM is used, which is by one caller at
	// a time.
	lock   sync.Mutex
	tpm    transport.TPM
	key    *Key
	public crypto.PublicKey
}

func (signer *signer) Public() crypto.PublicKey { return signer.public }

// Sign has the key sign a digest, made with the hash of the key's own
// scheme, and returns the ECDSA signature as crypto.Signer has one.
func (signer *signer) Sign(_ io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	signer.lock.Lock()
	defer signer.lock.Unlock()
	if signer.key == nil {
		return nil, errors.New("the key was let go of")
	}
	signed, err := tpm2.Sign{
		KeyHandle: tpm2.AuthHandle{Handle: signer.key.Handle, Name: signer.key.Name, Auth: tpm2.PasswordAuth(nil)},
		Digest:    tpm2.TPM2BDigest{Buffer: digest},
		// The key's own scheme.
		InScheme: tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		// The digest was not made by the TPM, which a key that is
		// not restricted signs all the same.
		Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
	}.Execute(signer.tpm)
	if err != nil {
		return nil, fmt.Errorf("the TPM did not sign: %v", err)
	}
	signature, err := signed.Signature.Signature.ECDSA()
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(struct{ R, S *big.Int }{
		new(big.Int).SetBytes(signature.SignatureR.Buffer),
		new(big.Int).SetBytes(signature.SignatureS.Buffer),
	})
}

// Signer loads the key and gives what signs with it as SSH does. The
// key stays loaded until release is called, which lets whoever is
// signing finish first.
func Signer(tpm transport.TPM, stored *Stored) (sshSigner ssh.Signer, release func(), err error) {
	public, err := tpm2.Pub(*stored.Public)
	if err != nil {
		return nil, nil, fmt.Errorf("the key is of a kind SSH can't use: %v", err)
	}
	key, err := Load(tpm, stored)
	if err != nil {
		return nil, nil, err
	}
	signing := &signer{tpm: tpm, key: key, public: public}
	release = func() {
		signing.lock.Lock()
		defer signing.lock.Unlock()
		key.Flush(tpm)
		signing.key = nil
	}
	if sshSigner, err = ssh.NewSignerFromSigner(signing); err != nil {
		release()
		return nil, nil, fmt.Errorf("the key is of a kind SSH can't use: %v", err)
	}
	return sshSigner, release, nil
}
