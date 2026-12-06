package host

import (
	"bytes"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/go-tpm/tpm2/transport"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/ddz/cayk/internal/cli"
	"github.com/ddz/cayk/internal/sshagent"
	"github.com/ddz/cayk/internal/tpmattest"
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

func (program program) agent(arguments []string) error {
	flags := program.flags("agent", "[options]")
	store := storeFlag(flags)
	directory := flags.String("directory", defaultRuntime, "the `folder` for the agent's socket and what sshd reads: the public key, the certificate and "+directivesName+", which sshd's configuration includes")
	flags.StringVar(&store.archive, "certificate", "", "the wrapped certificate to offer, the `file` host-<name>-cert.zip as the authority made it, when it is not the one cayk host import kept")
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
		return errDirectory(runtime)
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
	certificate, parsed, err := openCertificate(tpm, store, sshKey)
	switch {
	case errors.Is(err, errNoCertificate):
		without = noteNoCertificate()
	case err != nil && store.archive != "":
		without = noteNamedCertificateNotOffered(store.archive, err)
		program.printNamedCertificateNotOffered(store.archive, err)
	case err != nil:
		without = noteCertificateNotOffered(err)
		program.printCertificateNotOffered(err)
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

	listener, err := sshagent.Listen(socket, 0o755)
	if err != nil {
		return errCantAnswer(socket, err)
	}
	defer listener.Close()
	go sshagent.Serve(listener, keys)

	// sshd is told of the agent only once it answers.
	if err := configureSSHD(runtime, sshKey, certificate, without); err != nil {
		return err
	}
	if err := notifyReady(); err != nil {
		return errCantNotify(err)
	}
	program.printStore(store.folder)
	program.printKey(sshKey)
	if parsed != nil {
		program.printCertificate(parsed)
	}
	program.printSocket(socket)
	program.printSSHDConfiguration(filepath.Join(runtime, directivesName))
	program.wait()
	return nil
}

// openCertificate has the TPM open the wrapped certificate in the
// store, or the one named in its place, and returns the certificate
// for the host key as the authority wrote its file.
func openCertificate(tpm transport.TPM, store *store, hostKey ssh.PublicKey) ([]byte, *ssh.Certificate, error) {
	wrapped, err := store.certificate()
	if err != nil {
		return nil, nil, err
	}
	// The certificate is kept wrapped, so the TPM opens it each
	// time.
	contents, err := tpmattest.Open(tpm, wrapped)
	if err != nil {
		return nil, nil, err
	}
	// One that was imported was checked then, and has since had
	// time to expire. One that was named has not been checked.
	certificate, err := hostCertificate(contents, hostKey, nil)
	if err != nil {
		return nil, nil, errCertificateRefused(err)
	}
	return contents, certificate, nil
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
