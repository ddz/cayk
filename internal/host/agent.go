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
	"time"

	"github.com/google/go-tpm/tpm2/transport"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/ddz/cayk/internal/cli"
	"github.com/ddz/cayk/internal/sshagent"
	"github.com/ddz/cayk/internal/tpmkey"
)

// sshd has no way to use a key in a TPM itself. It asks an SSH agent,
// which its HostKeyAgent names, to sign with the key its HostKey names
// the public half of. cayk host agent is that agent, and what tells
// sshd of it.

// Where the agent answers and keeps what sshd reads unless told
// otherwise. On a host with systemd it is gone by the next start.
const defaultRuntime = "/run/cayk"

// What the host key is called in what the agent prints, where cayk
// user agent has a key's name.
const keyLabel = "host"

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
	certificate, parsed, err := openCertificate(tpm, store, sshKey)
	offers := ""
	switch {
	case errors.Is(err, errNoCertificate):
		without = "No certificate has been imported for the host key."
	case err != nil:
		without = "The certificate that was imported is not offered: " + strings.ReplaceAll(err.Error(), "\n", " ")
		fmt.Fprintf(program.err, "cayk host: %s: certificate not offered: %v\n", keyLabel, err)
	default:
		offers = fmt.Sprintf("%s, serial %d%s", strings.Join(strings.Fields(parsed.KeyId), " "), parsed.Serial, validUntil(parsed))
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
		return fmt.Errorf("the agent can't answer on %s: %v", socket, err)
	}
	defer listener.Close()
	go sshagent.Serve(listener, keys)

	// sshd is told of the agent only once it answers.
	if err := configureSSHD(runtime, sshKey, certificate, without); err != nil {
		return err
	}
	if err := notifyReady(); err != nil {
		return fmt.Errorf("systemd can't be told that the agent is answering: %v", err)
	}
	// What a journal is read for, a fact to a line.
	// The same lines as cayk user agent prints, and sshd's last.
	fmt.Fprintf(program.out, "Store: %s\n", store.folder)
	fmt.Fprintf(program.out, "Key: %s %s %s\n", keyLabel, sshKey.Type(), ssh.FingerprintSHA256(sshKey))
	if offers != "" {
		fmt.Fprintf(program.out, "Certificate: %s: %s\n", keyLabel, offers)
	}
	fmt.Fprintf(program.out, "Socket: %s\n", socket)
	fmt.Fprintf(program.out, "sshd configuration: %s\n", filepath.Join(runtime, directivesName))
	program.wait()
	return nil
}

// validUntil is when a certificate ends, as cayk user agent prints
// it after what else it says of one, and nothing for one with no end.
func validUntil(certificate *ssh.Certificate) string {
	if certificate.ValidBefore == ssh.CertTimeInfinity {
		return ""
	}
	return ", until " + time.Unix(int64(certificate.ValidBefore), 0).UTC().Format(time.RFC3339)
}

// openCertificate has the TPM open the wrapped certificate in the
// store, and returns the certificate for the host key as the authority
// wrote its file.
func openCertificate(tpm transport.TPM, store *store, hostKey ssh.PublicKey) ([]byte, *ssh.Certificate, error) {
	wrapped, err := store.certificate()
	if err != nil {
		return nil, nil, err
	}
	// The certificate is kept wrapped, so the TPM opens it each
	// time.
	contents, err := open(tpm, wrapped)
	if err != nil {
		return nil, nil, err
	}
	// It was checked when it was imported, and has since had time
	// to expire.
	certificate, err := hostCertificate(contents, hostKey, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("the certificate is refused: %v", err)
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
