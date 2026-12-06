package user

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/google/go-tpm/tpm2/transport"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/ddz/cayk/internal/cli"
	"github.com/ddz/cayk/internal/hostrequest"
	"github.com/ddz/cayk/internal/sshagent"
	"github.com/ddz/cayk/internal/tpmattest"
	"github.com/ddz/cayk/internal/tpmkey"
)

// With --tpm, the user's key is in the TPM of the machine they work
// at, and not on a YubiKey. The TPM generates it, and its request and
// wrapped certificate are the ones cayk host has for a host's key,
// named as a user's: the TPM's maker vouches for its endorsement key,
// and the certificate comes back as a credential that only that TPM
// opens. A use of the key asks for no PIN and no touch.

const (
	// What the key's files are named for in the store: tpm.pub and
	// tpm-cert.pub, as a YubiKey's are yubikey-<serial>-9A.pub and
	// its certificate.
	tpmName = "tpm"
	// The key as the TPM gave it out, which only that TPM loads.
	tpmKeyName = "tpm-key.pem"
)

// A request's name is part of its file names, so it is one that is
// safe there.
var machineName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// tpmFlag gives a command the option that says the key is in the TPM.
func tpmFlag(flags *flag.FlagSet) *bool {
	return flags.Bool("tpm", false, "the key is in this machine's TPM, which generates one when there is none, and not on a YubiKey")
}

// noYubiKey refuses the option that names a YubiKey beside --tpm.
func noYubiKey(device uint) error {
	if device != 0 {
		return cli.Usagef("--device names a YubiKey, which --tpm uses none of")
	}
	return nil
}

// tpm opens the TPM, and says what to do when it can't be.
func (program program) tpm() (transport.TPMCloser, error) {
	tpm, err := program.openTPM()
	if err != nil {
		return nil, fmt.Errorf("the TPM at %s can't be opened, which takes the group the device belongs to, tss most often: %v", tpmkey.Device, err)
	}
	return tpm, nil
}

func (store *store) tpmKeyFile() string { return filepath.Join(store.folder, tpmKeyName) }

// keptTPMKey is the key in the store that the TPM generated, or nil
// when there is none.
func (store *store) keptTPMKey() (*tpmkey.Stored, error) {
	contents, err := os.ReadFile(store.tpmKeyFile())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	stored, err := tpmkey.Decode(contents)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", store.tpmKeyFile(), err)
	}
	return stored, nil
}

// tpmKey is the user's key in the TPM: the one kept, or one the TPM
// generates now and that is kept from now on, for its owner alone.
func (program program) tpmKey(tpm transport.TPM, store *store) (*tpmkey.Stored, error) {
	stored, err := store.keptTPMKey()
	if stored != nil || err != nil {
		return stored, err
	}
	if store.folder == "" {
		return nil, errors.New("there is no home folder to keep the key in, so --store or $" + storeVariable + " must name a folder")
	}
	if stored, err = tpmkey.Create(tpm); err != nil {
		return nil, err
	}
	contents, err := stored.Encode()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(store.folder, 0o700); err != nil {
		return nil, err
	}
	if err := replaceFile(store.tpmKeyFile(), contents, 0o600); err != nil {
		return nil, fmt.Errorf("the key the TPM generated can't be kept: %v", err)
	}
	return stored, nil
}

// tpmComment is what follows the key in its public key file: what
// --comment gave, or the user and the machine, as ssh-keygen has it.
func (program program) tpmComment(given string) (string, error) {
	if strings.ContainsAny(given, "\r\n") {
		return "", cli.Usagef("--comment is one line")
	}
	if given != "" {
		return given, nil
	}
	machine, err := program.hostname()
	if err != nil {
		return "", fmt.Errorf("the machine's name can't be told, so --comment must say whose key it is: %v", err)
	}
	return program.username() + "@" + machine, nil
}

// keepTPMKey keeps the public key of the key in the TPM where cayk
// user agent --tpm and config read it, unless it is kept already with
// that comment or, when none was given, with any.
func (program program) keepTPMKey(store *store, key ssh.PublicKey, given string) ([]byte, error) {
	if given == "" {
		if kept, comment, err := readKeptKey(store.publicKeyFile(tpmName)); err == nil && bytes.Equal(kept.Marshal(), key.Marshal()) && comment != "" {
			return publicKeyLine(key, comment), nil
		}
	}
	comment, err := program.tpmComment(given)
	if err != nil {
		return nil, err
	}
	line := publicKeyLine(key, comment)
	if err := store.saveKey(tpmName, line); err != nil {
		return line, fmt.Errorf("the public key can't be kept for cayk user agent to offer: %v", err)
	}
	return line, nil
}

func (program program) publicKeyTPM(store *store, given string) error {
	tpm, err := program.tpm()
	if err != nil {
		return err
	}
	defer tpm.Close()
	stored, err := program.tpmKey(tpm, store)
	if err != nil {
		return err
	}
	key, err := stored.SSHKey()
	if err != nil {
		return err
	}
	line, err := program.keepTPMKey(store, key, given)
	// The key is printed whether or not it can be kept.
	program.out.Write(line)
	return err
}

func (program program) requestTPM(store *store, given, name, output, certificateFile string) error {
	var err error
	// A request is named for the user and the machine, since a
	// machine's TPM has a key for each of its users, whose requests
	// would else be one file's name at the authority.
	if name == "" {
		machine, err := program.hostname()
		if err != nil {
			return fmt.Errorf("the machine's name can't be told, so --name must give the request's: %v", err)
		}
		name = program.username() + "-" + machine
	}
	if !machineName.MatchString(name) {
		return cli.Usagef("%q can't be a request's name, which is letters, digits, dots, dashes and underscores, so --name must give one", name)
	}
	requestName := hostrequest.UserPrefix + name
	if output == "" {
		output = requestName + ".zip"
	}
	var certificates []*x509.Certificate
	if certificateFile != "" {
		if certificates, err = tpmattest.ReadCertificates(certificateFile); err != nil {
			return fmt.Errorf("%s: %v", certificateFile, err)
		}
	}

	tpm, err := program.tpm()
	if err != nil {
		return err
	}
	defer tpm.Close()
	stored, err := program.tpmKey(tpm, store)
	if err != nil {
		return err
	}
	key, err := stored.SSHKey()
	if err != nil {
		return err
	}
	line, err := program.keepTPMKey(store, key, given)
	if err != nil {
		return err
	}
	_, comment, _, _, _ := ssh.ParseAuthorizedKey(line)
	made, err := tpmattest.Request(tpm, stored, requestName, comment, certificates)
	if err != nil {
		if certificateFile != "" {
			return fmt.Errorf("%s: %v", certificateFile, err)
		}
		return err
	}
	if err := made.Request.Write(output); err != nil {
		return fmt.Errorf("the request can't be saved: %v", err)
	}

	fmt.Fprintln(program.out, "Request for the key in this machine's TPM")
	fmt.Fprintf(program.out, "  Public key: %s %s\n", key.Type(), ssh.FingerprintSHA256(key))
	fmt.Fprintf(program.out, "  Comment: %s\n", comment)
	fmt.Fprintf(program.out, "  Endorsement key: %s %s\n", made.Kind.Description, made.Fingerprint)
	fmt.Fprintf(program.out, "  Endorsement certificate: serial %s, from %s\n", made.Certificate.SerialNumber.Text(16), made.Certificate.Issuer)
	fmt.Fprintf(program.out, "Saved. The request is %s\n", output)
	fmt.Fprintf(program.out, "The public key is kept as %s, and cayk user agent --tpm offers it, with no certificate until one is imported.\n", store.publicKeyFile(tpmName))
	return nil
}

func (program program) importTPM(store *store, authority ssh.PublicKey, location string) error {
	stored, err := store.keptTPMKey()
	if err != nil {
		return err
	}
	if stored == nil {
		return fmt.Errorf("there is no key from this machine's TPM in %s, which cayk user request --tpm keeps when it makes a request", store.folder)
	}
	key, err := stored.SSHKey()
	if err != nil {
		return err
	}
	wrapped, err := hostrequest.ReadWrappedCertificate(location)
	if err != nil {
		return err
	}
	tpm, err := program.tpm()
	if err != nil {
		return err
	}
	defer tpm.Close()
	contents, err := tpmattest.Open(tpm, wrapped)
	if err != nil {
		return fmt.Errorf("%s: %v", location, err)
	}
	certificate, comment, err := userCertificate(contents, key, authority, "in this machine's TPM")
	if err != nil {
		return fmt.Errorf("%s: the certificate is refused: %v", location, err)
	}
	publicKey := ssh.MarshalAuthorizedKey(key)
	if comment != "" {
		publicKey = publicKeyLine(key, comment)
	}
	if err := store.save(tpmName, publicKey, contents); err != nil {
		return fmt.Errorf("the certificate can't be saved: %v", err)
	}

	fmt.Fprintln(program.out, "Certificate")
	fmt.Fprintf(program.out, "  Public key: %s %s\n", key.Type(), ssh.FingerprintSHA256(key))
	fmt.Fprintf(program.out, "  Authority: %s %s\n", certificate.SignatureKey.Type(), ssh.FingerprintSHA256(certificate.SignatureKey))
	fmt.Fprintf(program.out, "  Identity: %s, serial %d\n", certificate.KeyId, certificate.Serial)
	fmt.Fprintf(program.out, "  Principals: %s\n", strings.Join(certificate.ValidPrincipals, ", "))
	fmt.Fprintf(program.out, "Saved. The certificate is %s\n", store.certificateFile(tpmName))
	fmt.Fprintln(program.out, "cayk user agent --tpm offers it with the TPM's key from now on.")
	return nil
}

// A tpmAgent is an SSH agent that signs with the user's key in the
// TPM, which stays loaded for as long as the agent runs, and offers
// the certificate the store has for it.
type tpmAgent struct {
	program program
	store   *store
	signer  ssh.Signer
}

// certificate is what the store has as the key's certificate, or nil
// when it has none that can be read. It is read each time, so one
// that import keeps while the agent runs is offered from then on.
func (keys *tpmAgent) certificate() *kept {
	certificate := &kept{name: tpmName, path: keys.store.certificateFile(tpmName)}
	certificate.certificate, certificate.comment, certificate.err = readCertificate(certificate.path)
	if certificate.err != nil {
		return nil
	}
	return certificate
}

// forKey says whether a certificate is for the key in the TPM.
func (keys *tpmAgent) forKey(certificate *kept) bool {
	return bytes.Equal(certificate.certificate.Key.Marshal(), keys.signer.PublicKey().Marshal())
}

// List offers the key, after its certificate when it has one that is
// valid now.
func (keys *tpmAgent) List() ([]*agent.Key, error) {
	key := keys.signer.PublicKey()
	comment := tpmName
	if _, kept, err := readKeptKey(keys.store.publicKeyFile(tpmName)); err == nil && kept != "" {
		comment = kept
	}
	var identities []*agent.Key
	if certificate := keys.certificate(); certificate != nil && keys.forKey(certificate) && !certificate.expired(keys.program.now()) {
		identities = append(identities, &agent.Key{Format: certificate.certificate.Type(), Blob: certificate.certificate.Marshal(), Comment: comment})
	}
	return append(identities, &agent.Key{Format: key.Type(), Blob: key.Marshal(), Comment: comment}), nil
}

func (keys *tpmAgent) Sign(wanted ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	// ssh names the certificate when it signs in with one, and the
	// signature is the key's either way. The key comes as the bytes
	// the client sent.
	if parsed, err := ssh.ParsePublicKey(wanted.Marshal()); err == nil {
		wanted = parsed
	}
	if certificate, isCertificate := wanted.(*ssh.Certificate); isCertificate {
		wanted = certificate.Key
	}
	if !bytes.Equal(wanted.Marshal(), keys.signer.PublicKey().Marshal()) {
		return nil, errOnlySigns
	}
	signature, err := keys.signer.Sign(rand.Reader, data)
	if err != nil {
		keys.program.printNotSigned(err)
	}
	return signature, err
}

func (keys *tpmAgent) SignWithFlags(key ssh.PublicKey, data []byte, _ agent.SignatureFlags) (*ssh.Signature, error) {
	return keys.Sign(key, data)
}

func (keys *tpmAgent) Add(agent.AddedKey) error   { return errOnlySigns }
func (keys *tpmAgent) Remove(ssh.PublicKey) error { return errOnlySigns }

// RemoveAll is what ssh-add -D asks, which has the agent let go of a
// YubiKey. A TPM is held by no one program, so there is nothing to
// let go of.
func (keys *tpmAgent) RemoveAll() error               { return nil }
func (keys *tpmAgent) Lock([]byte) error              { return errOnlySigns }
func (keys *tpmAgent) Unlock([]byte) error            { return errOnlySigns }
func (keys *tpmAgent) Signers() ([]ssh.Signer, error) { return nil, errOnlySigns }
func (keys *tpmAgent) Extension(string, []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}

var _ agent.ExtendedAgent = (*tpmAgent)(nil)

// agentTPM is cayk user agent --tpm: an agent for the key in the TPM
// and no other, which looks at no YubiKey.
func (program program) agentTPM(store *store, path string) error {
	tpm, err := program.tpm()
	if err != nil {
		return err
	}
	defer tpm.Close()
	stored, err := program.tpmKey(tpm, store)
	if err != nil {
		return err
	}
	// The key stays loaded for as long as the agent runs. Whoever
	// is signing when the agent stops is let finish before the key
	// is let go of.
	signer, release, err := tpmkey.Signer(tpm, stored)
	if err != nil {
		return err
	}
	defer release()
	if _, err := program.keepTPMKey(store, signer.PublicKey(), ""); err != nil {
		return err
	}
	keys := &tpmAgent{program: program, store: store, signer: signer}

	listener, err := sshagent.Listen(path, 0o700)
	if err != nil {
		return errCantAnswer(path, err)
	}
	defer os.Remove(path)
	defer listener.Close()
	// A hangup signal has the agent let go of a YubiKey, and a
	// service's reload sends one. This agent has nothing to let go
	// of, and goes on: the signal would end it otherwise.
	defer program.hangup(func() {})()
	go sshagent.Serve(listener, keys)

	program.printStore(store.folder)
	program.printKey(signer.PublicKey())
	if certificate := keys.certificate(); certificate != nil {
		switch {
		case !keys.forKey(certificate):
			program.printCertificateForAnotherKey(tpmName)
		case certificate.expired(program.now()):
			program.printCertificateExpired(tpmName)
		default:
			program.printCertificate(certificate.certificate)
		}
	}
	program.printSocket(path)
	program.wait()
	return nil
}
