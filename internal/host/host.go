// Package host is the cayk host command, which asks a certificate
// authority for an SSH host certificate, for a host key that
// tpm2-pkcs11 keeps in the host's TPM.
//
// request makes a certificate request, which shows that the key was
// generated in the TPM and can't leave it. accept takes the authority's
// reply, which only that TPM can open, and puts the certificate where
// sshd reads it. docs/host-certificate-request.md describes both.
package host

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

const usage = `cayk host asks a certificate authority for an SSH host certificate, for a host key that
tpm2-pkcs11 keeps in this host's TPM.

  cayk host request --token label --key-label label [options]
      Save a certificate request for the host key, host-<name>.zip, to take to the authority.
  cayk host accept [options] host-<name>-reply.zip
      Open the authority's reply with the TPM and save the certificate for sshd.

"cayk host <command> --help" lists a command's options.
`

// The TPM as Linux gives it to several programs at once, which is how
// cayk host and the agent that holds the host key for sshd both use it.
const defaultTPM = "/dev/tpmrm0"

// program is the command with what it reaches outside itself, which
// tests replace.
type program struct {
	out, err io.Writer
	// openTPM opens the TPM at a path.
	openTPM func(path string) (transport.TPMCloser, error)
	// hostname is the host's name, for the request.
	hostname func() (string, error)
}

// Run runs cayk host with the arguments after those two words, and
// returns its exit status.
func Run(arguments []string) int {
	program := program{
		out:      os.Stdout,
		err:      os.Stderr,
		openTPM:  linuxtpm.Open,
		hostname: os.Hostname,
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
	case "request":
		err = program.request(arguments[1:])
	case "accept":
		err = program.accept(arguments[1:])
	case "help", "-h", "-help", "--help":
		fmt.Fprint(program.out, usage)
		return 0
	default:
		fmt.Fprintf(program.err, "cayk host: there is no command %q\n\n%s", arguments[0], usage)
		return 2
	}
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		return 0
	case errors.As(err, new(usageError)):
		fmt.Fprintf(program.err, "cayk host: %v\n", err)
		return 2
	default:
		fmt.Fprintf(program.err, "cayk host: %v\n", err)
		return 1
	}
}

// A usageError is a command line that can't be acted on.
type usageError struct{ error }

func (program program) flags(name, arguments string) *flag.FlagSet {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(program.err)
	flags.Usage = func() {
		fmt.Fprintf(program.err, "usage: cayk host %s %s\n", name, arguments)
		flags.PrintDefaults()
	}
	return flags
}

func parse(flags *flag.FlagSet, arguments []string, positional int, what string) error {
	if err := flags.Parse(arguments); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usageError{err}
	}
	if flags.NArg() != positional {
		flags.Usage()
		return usageError{fmt.Errorf("%s takes %s, after its options", flags.Name(), what)}
	}
	return nil
}

// tpm opens the TPM, and says what to do when it can't be.
func (program program) tpm(path string) (transport.TPMCloser, error) {
	tpm, err := program.openTPM(path)
	if err != nil {
		return nil, fmt.Errorf("the TPM at %s can't be opened, which takes root or the group the device belongs to: %v", path, err)
	}
	return tpm, nil
}
