// Package host is the cayk host command, which keeps an SSH host key in
// the host's TPM from the day it is generated: it makes the key, signs
// with it for sshd, and asks a certificate authority for its
// certificate.
//
// generate has the TPM make the key, and public-key prints the half
// that others are told of. request makes a certificate request, which
// shows that the key was generated in the TPM and can't leave it.
// import takes the certificate the authority wrapped, which only that
// TPM can open, and keeps it as it came. agent is the SSH agent sshd
// reaches the key through: when it starts it has the TPM open the
// certificate, and writes what sshd is configured with.
// docs/host-certificate-request.md describes them all.
package host

import (
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"

	"github.com/ddz/cayk/internal/cli"
	"github.com/ddz/cayk/internal/tpmkey"
)

const usage = `cayk host keeps an SSH host key in this host's TPM, and asks a
certificate authority for its certificate.

  cayk host generate [options]
      Have the TPM generate the host key.
  cayk host public-key [options]
      Print the host key's public key.
  cayk host request [options]
      Save a certificate request for the host key, host-<name>.zip,
      to take to the authority.
  cayk host import [options] host-<name>-cert.zip
      Check the authority's wrapped certificate with the TPM, and
      keep it as it came.
  cayk host agent [options]
      Sign with the host key for sshd, as the SSH agent its
      HostKeyAgent names. When it starts, it saves the public key,
      the certificate and the directives that have sshd use them, for
      sshd's configuration to include.

"cayk host <command> --help" lists a command's options.
`

// program is the command with what it reaches outside itself, which
// tests replace.
type program struct {
	out, err io.Writer
	// openTPM opens the TPM.
	openTPM func() (transport.TPMCloser, error)
	// hostname is the host's name, for the request.
	hostname func() (string, error)
	// wait returns when the agent is to stop.
	wait func()
}

// Run runs cayk host with the arguments after those two words, and
// returns its exit status.
func Run(arguments []string) int {
	program := program{
		out:      os.Stdout,
		err:      os.Stderr,
		openTPM:  func() (transport.TPMCloser, error) { return linuxtpm.Open(tpmkey.Device) },
		hostname: os.Hostname,
		wait: func() {
			signals := make(chan os.Signal, 1)
			signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
			<-signals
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
	case "generate":
		err = program.generate(arguments[1:])
	case "public-key":
		err = program.publicKey(arguments[1:])
	case "request":
		err = program.request(arguments[1:])
	case "import":
		err = program.importCertificate(arguments[1:])
	case "agent":
		err = program.agent(arguments[1:])
	case "help", "-h", "-help", "--help":
		fmt.Fprint(program.out, usage)
		return 0
	default:
		fmt.Fprintf(program.err, "cayk host: there is no command %q\n\n%s", arguments[0], usage)
		return 2
	}
	return cli.Status(program.err, "cayk host", err)
}

func (program program) flags(name, arguments string) *flag.FlagSet {
	return cli.Flags(program.err, "cayk host", name, arguments)
}

// tpm opens the TPM, and says what to do when it can't be.
func (program program) tpm() (transport.TPMCloser, error) {
	tpm, err := program.openTPM()
	if err != nil {
		return nil, fmt.Errorf("the TPM at %s can't be opened, which takes root or the group the device belongs to: %v", tpmkey.Device, err)
	}
	return tpm, nil
}
