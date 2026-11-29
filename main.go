// Command cayk is Cayk's command line: the certificate authority, and
// the host's side, which keeps a host key in a TPM and asks for its
// certificate.
//
// cayk ca verifies certificate requests and signs SSH certificates for
// them with a key on a YubiKey. cayk host keeps a host's SSH key in its
// TPM, and asks for its host certificate. Each is a package in
// internal, and docs describes what passes between them.
//
// It is at the top of the repository so that go install finds it there:
// go install github.com/ddz/cayk@latest.
package main

import (
	"fmt"
	"os"

	"github.com/ddz/cayk/internal/ca"
	"github.com/ddz/cayk/internal/host"
)

const usage = `cayk signs and requests the SSH certificates that Cayk uses.

  cayk ca <command>
      The certificate authority, whose key is on a YubiKey: sign,
      verify, public-key and init.
  cayk host <command>
      On a host with a TPM, keep its SSH host key there: generate,
      public-key, request, import and agent.

"cayk ca help" and "cayk host help" describe the commands.
`

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(arguments []string) int {
	if len(arguments) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	switch arguments[0] {
	case "ca":
		return ca.Run(arguments[1:])
	case "host":
		return host.Run(arguments[1:])
	case "help", "-h", "-help", "--help":
		fmt.Fprint(os.Stdout, usage)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "cayk: there is no command %q\n\n%s", arguments[0], usage)
		return 2
	}
}
