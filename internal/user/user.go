// Package user is the cayk user command, which asks a certificate
// authority for a user's SSH certificate for the key in PIV slot 9A of
// a YubiKey.
//
// public-key prints the key, and keeps its public key. request has the
// YubiKey attest it, which shows that the key was generated on the
// YubiKey and can't leave it, and saves that as a certificate request.
// import takes the certificate the authority wrapped, which only that
// YubiKey can open, has the YubiKey open it, and keeps the certificate
// for ssh. agent is an SSH agent that offers the keys that are kept,
// each with its certificate once it has one, and signs with the
// YubiKey. config prints what is kept as a file of ssh's configuration,
// and list prints the certificates' files.
// docs/cayk-user.md describes them all.
//
// The key is one the YubiKey generated already: cayk user makes none.
package user

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"os/user"
	"syscall"
	"time"

	"github.com/go-piv/piv-go/v2/piv"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"

	"github.com/ddz/cayk/internal/cli"
	"github.com/ddz/cayk/internal/pivkey"
	"github.com/ddz/cayk/internal/tpmkey"
	"github.com/ddz/cayk/internal/userrequest"
)

const usage = `cayk user asks a certificate authority for a user's SSH certificate,
for the key in PIV slot 9A of a YubiKey.

  cayk user public-key [options]
      Print the key's public key, and keep it for agent to offer.
  cayk user request [options]
      Save a certificate request for the key, yubikey-<serial>-9A.zip,
      to take to the authority, and keep the public key too.
  cayk user import [options] yubikey-<serial>-9A-cert.zip
      Have the YubiKey open the authority's wrapped certificate, and
      keep the certificate for ssh.
  cayk user list [options]
      Print the files of the certificates that are kept, a path to a
      line.
  cayk user config [options]
      Print what is kept as a file of ssh's configuration: the agent,
      an IdentityFile line for each key, and a CertificateFile line
      once it has a certificate, with what it says in comments.
  cayk user agent [options]
      Offer the keys that are kept whose YubiKeys are connected, each
      with its certificate once it has one, and sign with them on the
      YubiKey, as an SSH agent.

The key is one the YubiKey generated, on P-256 or P-384, as "ykman piv
keys generate" has it do. request asks for no PIN and no touch. import
asks for what the slot's policies have a use of the key ask for.

What they keep is in $XDG_DATA_HOME/cayk/user, which is
~/.local/share/cayk/user unless that is set, or in the folder that
--store or $CAYK_USER_STORE names.

A key is of use before it has a certificate, as any SSH key is. agent
and config look at the YubiKeys that are connected and keep the public
key of each, as public-key does, so nothing is run for a YubiKey first.
agent offers a key from then on, and with its certificate from when
import keeps that. ssh uses the agent and the
keys once its configuration names them, which a file that config wrote
does, included from ~/.ssh/config:

  cayk user config > ~/.ssh/cayk.conf
  Include ~/.ssh/cayk.conf

Another agent can hold the certificates with the YubiKey's keys in
place of cayk user agent. It is given them by ssh-add, after the
PKCS#11 module that reaches the keys:

  ssh-add -s pkcs11.so $(cayk user list)

The agent asks for a PIN with the program $SSH_ASKPASS names, as
OpenSSH's agent does, and on its own terminal when that names none.
$SSH_ASKPASS_REQUIRE is never to keep to the terminal, and force to
keep to the program. A YubiKey that waits for a touch blinks, and
nothing else says so.

The agent holds a YubiKey whose key it offers, and no other program
can open one that is held. "ssh-add -D" through the agent, or a hangup
signal to it, has it let go until it is next asked what it offers.

With --tpm, public-key, request, import and agent go by a key in this
machine's TPM and by no YubiKey. The TPM generates the key when the
store has none, the request is tpm-<user>-<host>.zip, and its
certificate comes back wrapped so that only this TPM opens it.
A use of the key asks for no PIN and no touch. It runs on Linux, as
whoever can open /dev/tpmrm0.

"cayk user <command> --help" lists a command's options.
`

// The key is in the PIV slot for authentication.
var keySlot = piv.SlotAuthentication

const keySlotName = "9A"

// A card is what cayk user asks of a YubiKey's PIV application, which
// *piv.YubiKey is.
type card interface {
	Attest(slot piv.Slot) (*x509.Certificate, error)
	AttestationCertificate() (*x509.Certificate, error)
	PrivateKey(slot piv.Slot, public crypto.PublicKey, auth piv.KeyAuth) (crypto.PrivateKey, error)
	Close() error
}

// program is the command with what it reaches outside itself, which
// tests replace.
type program struct {
	out, err io.Writer
	// openCard opens the YubiKey with the given serial number, or
	// the only one connected when it is 0, and returns its serial
	// number.
	openCard func(serial uint32) (card, uint32, error)
	// eachCard opens every connected YubiKey that no other program
	// holds, one after another, for as long as visit runs, and
	// returns what it could not open.
	eachCard func(visit func(card card, serial uint32)) []error
	// openTPM opens the machine's TPM, for a key that --tpm says
	// is there.
	openTPM func() (transport.TPMCloser, error)
	// hostname is the machine's name and username the user's, for
	// a request and a comment with --tpm.
	hostname func() (string, error)
	username func() string
	// askPIN asks whoever is at the terminal for the YubiKey's PIN.
	askPIN func(serial uint32) (string, error)
	// agentPIN asks for the PIN as the agent does, which may have
	// no terminal.
	agentPIN func(serial uint32) (string, error)
	now      func() time.Time
	// wait returns when the agent is to stop.
	wait func()
	// hangup has do called at each hangup signal, until stop is
	// called.
	hangup func(do func()) (stop func())
}

// Run runs cayk user with the arguments after those two words, and
// returns its exit status.
func Run(arguments []string) int {
	program := program{
		out: os.Stdout,
		err: os.Stderr,
		openCard: func(serial uint32) (card, uint32, error) {
			key, serial, err := pivkey.Open(serial)
			if err != nil {
				return nil, 0, err
			}
			return key, serial, nil
		},
		eachCard: func(visit func(card card, serial uint32)) []error {
			return pivkey.Each(func(key *piv.YubiKey, serial uint32) { visit(key, serial) })
		},
		openTPM:  func() (transport.TPMCloser, error) { return linuxtpm.Open(tpmkey.Device) },
		hostname: os.Hostname,
		username: func() string {
			if current, err := user.Current(); err == nil && current.Username != "" {
				return current.Username
			}
			return "user"
		},
		askPIN:   pivkey.AskPIN,
		agentPIN: pivkey.AskPINUnattended,
		now:      time.Now,
		wait: func() {
			signals := make(chan os.Signal, 1)
			signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
			<-signals
		},
		hangup: func(do func()) func() {
			signals := make(chan os.Signal, 1)
			signal.Notify(signals, syscall.SIGHUP)
			done := make(chan struct{})
			go func() {
				for {
					select {
					case <-signals:
						do()
					case <-done:
						return
					}
				}
			}()
			return func() {
				signal.Stop(signals)
				close(done)
			}
		},
	}
	return program.run(arguments)
}

func (program program) run(arguments []string) int {
	if len(arguments) == 0 {
		fmt.Fprint(program.err, usage)
		return 2
	}
	var err error
	switch arguments[0] {
	case "public-key":
		err = program.publicKey(arguments[1:])
	case "request":
		err = program.request(arguments[1:])
	case "import":
		err = program.importCertificate(arguments[1:])
	case "list":
		err = program.list(arguments[1:])
	case "config":
		err = program.config(arguments[1:])
	case "agent":
		err = program.agent(arguments[1:])
	case "help", "-h", "-help", "--help":
		fmt.Fprint(program.out, usage)
		return 0
	default:
		fmt.Fprintf(program.err, "cayk user: there is no command %q\n\n%s", arguments[0], usage)
		return 2
	}
	return cli.Status(program.err, "cayk user", err)
}

func (program program) flags(name, arguments string) *flag.FlagSet {
	return cli.Flags(program.err, "cayk user", name, arguments)
}

// deviceFlag gives a command the option that names a YubiKey.
func deviceFlag(flags *flag.FlagSet) *uint {
	return flags.Uint("device", 0, "the serial `number` of the YubiKey, when several are connected")
}

// open opens the YubiKey, and says what else may hold it when it can't
// be opened.
func (program program) open(serial uint32) (card, uint32, error) {
	card, serial, err := program.openCard(serial)
	if err != nil {
		return nil, 0, fmt.Errorf("%v. One program holds a YubiKey at a time: on a Mac, the Cayk app holds the ones connected in it, and makes their requests itself", err)
	}
	return card, serial, nil
}

// requestName is what a request for the key of a YubiKey is named.
func requestName(serial uint32) string {
	return fmt.Sprintf("yubikey-%d-%s", serial, keySlotName)
}

// attest has the YubiKey attest the key in slot 9A, and returns the
// attestation as a request holds it, the key's certificate and then the
// one from slot F9 that signed it, with what it says. The YubiKey gives
// each attestation a serial number of its own, and asks for no PIN.
func attest(card card, serial uint32) ([]byte, *userrequest.Attested, error) {
	slot, err := card.Attest(keySlot)
	if err != nil {
		return nil, nil, fmt.Errorf("YubiKey %d did not attest a key in slot %s, which it does only for one it generated there, as ykman piv keys generate has it do: %v", serial, keySlotName, err)
	}
	signer, err := card.AttestationCertificate()
	if err != nil {
		return nil, nil, fmt.Errorf("YubiKey %d gave no certificate from slot F9, which signs its attestations: %v", serial, err)
	}
	var file bytes.Buffer
	for _, certificate := range []*x509.Certificate{slot, signer} {
		pem.Encode(&file, &pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})
	}
	attested, err := userrequest.ReadAttestation(file.Bytes())
	if err != nil {
		return nil, nil, fmt.Errorf("YubiKey %d: %v", serial, err)
	}
	return file.Bytes(), attested, nil
}
