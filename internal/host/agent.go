package host

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/go-tpm/tpm2/transport"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/ddz/cayk/internal/cli"
	"github.com/ddz/cayk/internal/tpmkey"
)

// sshd has no way to use a key in a TPM itself. It asks an SSH agent,
// which its HostKeyAgent names, to sign with the key its HostKey names
// the public half of. cayk host agent is that agent, and what tells
// sshd of it.

// Where the agent answers and keeps what sshd reads unless told
// otherwise. On a host with systemd it is gone by the next start.
const defaultRuntime = "/run/cayk"

// The agent's socket, in that folder.
const socketName = "host-agent.sock"

// A keyAgent is an SSH agent that holds the host key, loaded in the
// TPM, and nothing else.
type keyAgent struct{ signer ssh.Signer }

var errOnlySigns = errors.New("this agent only signs with the host key")

func (keys *keyAgent) List() ([]*agent.Key, error) {
	public := keys.signer.PublicKey()
	return []*agent.Key{{Format: public.Type(), Blob: public.Marshal(), Comment: "host key in the TPM"}}, nil
}

func (keys *keyAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	if !bytes.Equal(key.Marshal(), keys.signer.PublicKey().Marshal()) {
		return nil, errOnlySigns
	}
	return keys.signer.Sign(rand.Reader, data)
}

// The flags choose among an RSA key's algorithms, which the host key
// has none of.
func (keys *keyAgent) SignWithFlags(key ssh.PublicKey, data []byte, _ agent.SignatureFlags) (*ssh.Signature, error) {
	return keys.Sign(key, data)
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

// listen makes the agent's socket, which only its owner connects to.
// A socket that was left there by an agent that is gone is replaced.
func listen(path string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	if info, err := os.Stat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s is there already, and is not a socket", path)
		}
		if answering, err := net.Dial("unix", path); err == nil {
			answering.Close()
			return nil, fmt.Errorf("another agent is answering on %s", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		listener.Close()
		return nil, err
	}
	return listener, nil
}

func (program program) agent(arguments []string) error {
	flags := program.flags("agent", "[options]")
	store := storeFlag(flags)
	directory := flags.String("directory", defaultRuntime, "the `folder` for the agent's socket and what sshd reads: the public key, the certificate and "+directivesName+", which sshd's configuration includes")
	if err := cli.Parse(flags, arguments, 0, "no arguments"); err != nil {
		return err
	}
	// sshd takes the paths as they are written, from wherever it is
	// started.
	runtime, err := filepath.Abs(*directory)
	if err != nil {
		return err
	}
	if strings.ContainsAny(runtime, "\"\n\r") {
		return cli.Usagef("--directory names a path sshd's configuration can't hold: %q", runtime)
	}
	socket := filepath.Join(runtime, socketName)
	stored, err := store.key()
	if err != nil {
		return err
	}
	sshKey, err := stored.SSHKey()
	if err != nil {
		return err
	}

	tpm, err := program.tpm()
	if err != nil {
		return err
	}
	defer tpm.Close()
	// A host with no certificate it can offer still starts sshd with
	// its key in the TPM, so that it can be reached to be given one.
	// So what is wrong with the certificate is said, in the
	// directives too, and is not a failure.
	var without string
	certificate, err := openCertificate(tpm, store, sshKey)
	switch {
	case errors.Is(err, errNoCertificate):
		without = "No certificate has been imported for the host key."
	case err != nil:
		without = "The certificate that was imported is not offered: " + strings.ReplaceAll(err.Error(), "\n", " ")
		fmt.Fprintf(program.err, "cayk host: %v\n", err)
	}

	// The key stays loaded for as long as the agent runs, so that a
	// connection to sshd waits for one signature and no more.
	// Whoever is signing when the agent stops is let finish before
	// the key is let go of.
	signer, release, err := tpmkey.Signer(tpm, stored)
	if err != nil {
		return err
	}
	defer release()
	keys := &keyAgent{signer: signer}

	listener, err := listen(socket)
	if err != nil {
		return fmt.Errorf("the agent can't answer on %s: %v", socket, err)
	}
	defer listener.Close()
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

	// sshd is told of the agent only once it answers.
	if err := configureSSHD(runtime, sshKey, certificate, without); err != nil {
		return err
	}
	if err := notifyReady(); err != nil {
		return fmt.Errorf("systemd can't be told that the agent is answering: %v", err)
	}
	fmt.Fprintf(program.out, "Agent for the host key %s %s\n", sshKey.Type(), ssh.FingerprintSHA256(sshKey))
	fmt.Fprintf(program.out, "Answering on %s\n", socket)
	fmt.Fprintf(program.out, "sshd's configuration includes %s\n", filepath.Join(runtime, directivesName))
	program.wait()
	return nil
}

// openCertificate has the TPM open the wrapped certificate in the
// store, and returns the certificate for the host key as the authority
// wrote its file.
func openCertificate(tpm transport.TPM, store *store, hostKey ssh.PublicKey) ([]byte, error) {
	wrapped, err := store.certificate()
	if err != nil {
		return nil, err
	}
	// The certificate is kept wrapped, so the TPM opens it each
	// time.
	contents, err := open(tpm, wrapped)
	if err != nil {
		return nil, err
	}
	// It was checked when it was imported, and has since had time
	// to expire.
	if _, err := hostCertificate(contents, hostKey, nil); err != nil {
		return nil, fmt.Errorf("the certificate is refused: %v", err)
	}
	return contents, nil
}

// notifyReady tells systemd, when it started the agent as a service of
// Type=notify, that the socket is answering. So a service that is
// ordered after the agent, as sshd is, starts only once it can reach
// the host key.
func notifyReady() error {
	name := os.Getenv("NOTIFY_SOCKET")
	if name == "" {
		return nil
	}
	// A name that starts with @ is in Linux's abstract namespace,
	// which Go writes the same way.
	connection, err := net.Dial("unixgram", name)
	if err != nil {
		return err
	}
	defer connection.Close()
	_, err = connection.Write([]byte("READY=1"))
	return err
}
