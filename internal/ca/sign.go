package ca

import (
	"bytes"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/ddz/cayk/internal/ca/request"
	"github.com/ddz/cayk/internal/hostrequest"
)

// ssh-keygen makes the certificates, so that what it can put in one is
// what ca can. ca gives it the authority's key by being its SSH agent
// for as long as it runs.

// A keyAgent is an SSH agent that holds the authority's key and nothing
// else.
type keyAgent struct {
	signer  ssh.Signer
	comment string

	lock sync.Mutex
	// failure is why the key last refused to sign, which ssh-keygen
	// is not told.
	failure error
}

var errOnlySigns = errors.New("this agent only signs with the authority's key")

func (keys *keyAgent) List() ([]*agent.Key, error) {
	public := keys.signer.PublicKey()
	return []*agent.Key{{Format: public.Type(), Blob: public.Marshal(), Comment: keys.comment}}, nil
}

func (keys *keyAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return keys.SignWithFlags(key, data, 0)
}

func (keys *keyAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	if !bytes.Equal(key.Marshal(), keys.signer.PublicKey().Marshal()) {
		return nil, errOnlySigns
	}
	// An RSA key signs with the SHA-2 that ssh-keygen asks for, not
	// the SHA-1 of ssh-rsa.
	algorithm := ""
	switch {
	case flags&agent.SignatureFlagRsaSha512 != 0:
		algorithm = ssh.KeyAlgoRSASHA512
	case flags&agent.SignatureFlagRsaSha256 != 0:
		algorithm = ssh.KeyAlgoRSASHA256
	}
	var signature *ssh.Signature
	var err error
	if chooses, can := keys.signer.(ssh.AlgorithmSigner); can && algorithm != "" {
		signature, err = chooses.SignWithAlgorithm(rand.Reader, data, algorithm)
	} else {
		signature, err = keys.signer.Sign(rand.Reader, data)
	}
	if err != nil {
		keys.lock.Lock()
		keys.failure = err
		keys.lock.Unlock()
	}
	return signature, err
}

func (keys *keyAgent) refusal() error {
	keys.lock.Lock()
	defer keys.lock.Unlock()
	return keys.failure
}

func (keys *keyAgent) Add(agent.AddedKey) error       { return errOnlySigns }
func (keys *keyAgent) Remove(ssh.PublicKey) error     { return errOnlySigns }
func (keys *keyAgent) RemoveAll() error               { return errOnlySigns }
func (keys *keyAgent) Lock([]byte) error              { return errOnlySigns }
func (keys *keyAgent) Unlock([]byte) error            { return errOnlySigns }
func (keys *keyAgent) Signers() ([]ssh.Signer, error) { return nil, errOnlySigns }
func (keys *keyAgent) Extension(string, []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}

// serve answers on a socket at path until the returned function is
// called.
func (keys *keyAgent) serve(path string) (stop func(), err error) {
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer connection.Close()
				agent.ServeAgent(keys, connection)
			}()
		}
	}()
	return func() { listener.Close() }, nil
}

// splitSignArguments tells cayk ca sign's own options, which flags
// defines, from what is passed to ssh-keygen. ca's are written with two
// dashes, which ssh-keygen has no options with, and are also taken with
// one, as ca's other commands take them.
func splitSignArguments(arguments []string, flags *flag.FlagSet) (own, passed []string, err error) {
	for index := 0; index < len(arguments); index++ {
		argument := arguments[index]
		if argument == "--" {
			return own, append(passed, arguments[index:]...), nil
		}
		trimmed := strings.TrimLeft(argument, "-")
		dashes := len(argument) - len(trimmed)
		name, _, hasValue := strings.Cut(trimmed, "=")
		option := flags.Lookup(name)
		switch {
		case dashes == 2 && name == "help":
			return nil, nil, flag.ErrHelp
		case (dashes == 1 || dashes == 2) && option != nil:
			own = append(own, argument)
			boolean, isBoolean := option.Value.(interface{ IsBoolFlag() bool })
			if hasValue || (isBoolean && boolean.IsBoolFlag()) {
				continue
			}
			if index+1 == len(arguments) {
				return nil, nil, usageError{fmt.Errorf("%s needs a value", argument)}
			}
			index++
			own = append(own, arguments[index])
		case dashes == 2:
			return nil, nil, usageError{fmt.Errorf("neither cayk ca sign nor ssh-keygen has an option %s", argument)}
		default:
			passed = append(passed, argument)
		}
	}
	return own, passed, nil
}

// isRequest says whether an argument for ssh-keygen names a request,
// which ca verifies and replaces with the public key inside.
func isRequest(argument string) bool {
	return strings.HasSuffix(strings.ToLower(argument), ".zip")
}

// A pending request is one that was verified and awaits its
// certificate.
type pending struct {
	location string
	// name is the request's, as in "yubikey-12345678-9A" or
	// "host-web1", and key the key it asks a certificate for.
	name string
	key  ssh.PublicKey
	// facts are what a YubiKey's request attests.
	facts *request.Facts
	// host and hostFacts are a host's request and what it attests,
	// in place of facts.
	host      *hostrequest.Request
	hostFacts *hostrequest.Facts
	// publicKey is where ssh-keygen reads the request's public key.
	publicKey string
}

// certificate is where ssh-keygen writes a public key's certificate.
func certificatePath(publicKey string) string {
	return strings.TrimSuffix(publicKey, ".pub") + "-cert.pub"
}

// without drops each of some texts from what is written, which keeps
// the folder ca works in out of what ssh-keygen says.
type without struct {
	to    io.Writer
	texts []string
}

func (without without) Write(written []byte) (int, error) {
	kept := written
	for _, text := range without.texts {
		kept = bytes.ReplaceAll(kept, []byte(text), nil)
	}
	if _, err := without.to.Write(kept); err != nil {
		return 0, err
	}
	return len(written), nil
}

// keygenSign runs ssh-keygen with the arguments, in which each
// request's place is taken by its public key in folder, and returns the
// certificate it made for each request. The certificates stay in
// folder. The certificates are numbered from first, in the order of the
// requests.
func (program program) keygenSign(authority *authority, folder string, first uint64, arguments []string, requests []*pending) ([]*ssh.Certificate, error) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		return nil, errors.New("ssh-keygen, which makes the certificate, is not on the path")
	}
	public := authority.signer.PublicKey()
	authorityFile := filepath.Join(folder, "authority.pub")
	if err := os.WriteFile(authorityFile, ssh.MarshalAuthorizedKey(public), 0o600); err != nil {
		return nil, err
	}
	keys := &keyAgent{signer: authority.signer, comment: authority.name}
	socket := filepath.Join(folder, "agent")
	stop, err := keys.serve(socket)
	if err != nil {
		return nil, fmt.Errorf("the socket ssh-keygen reaches the authority's key by can't be made at %s: %v", socket, err)
	}
	defer stop()

	// -U has ssh-keygen sign with the agent's key that -s names,
	// and the plus has it count up from the serial number, a
	// certificate at a time.
	own := []string{"-U", "-s", authorityFile, "-z", fmt.Sprintf("+%d", first)}
	command := exec.Command(keygen, append(own, arguments...)...)
	command.Env = append(os.Environ(), "SSH_AUTH_SOCK="+socket)
	var folders []string
	for _, request := range requests {
		folders = append(folders, filepath.Dir(request.publicKey)+string(filepath.Separator))
	}
	command.Stdout = without{program.out, folders}
	command.Stderr = without{program.err, folders}
	if err := command.Run(); err != nil {
		if refusal := keys.refusal(); refusal != nil {
			return nil, fmt.Errorf("the authority's key did not sign: %v", describeSigningError(refusal))
		}
		return nil, fmt.Errorf("ssh-keygen did not sign: %v", err)
	}

	var certificates []*ssh.Certificate
	for index, request := range requests {
		contents, err := os.ReadFile(certificatePath(request.publicKey))
		if err != nil {
			return nil, fmt.Errorf("ssh-keygen made no certificate for %s", request.location)
		}
		key, _, _, _, err := ssh.ParseAuthorizedKey(contents)
		certificate, isCertificate := key.(*ssh.Certificate)
		if err != nil || !isCertificate {
			return nil, fmt.Errorf("what ssh-keygen made for %s is not a certificate", request.location)
		}
		// Arguments that had ssh-keygen sign with another key,
		// or another key, end here.
		if !bytes.Equal(certificate.SignatureKey.Marshal(), public.Marshal()) {
			return nil, fmt.Errorf("the certificate for %s was not signed by the authority's key", request.location)
		}
		if !bytes.Equal(certificate.Key.Marshal(), request.key.Marshal()) {
			return nil, fmt.Errorf("the certificate for %s is for another key than the request's", request.location)
		}
		if want := first + uint64(index); certificate.Serial != want {
			return nil, fmt.Errorf("the certificate for %s has the serial number %d, not %d", request.location, certificate.Serial, want)
		}
		certificates = append(certificates, certificate)
	}
	return certificates, nil
}
