package user

import (
	"fmt"

	"github.com/ddz/cayk/internal/cli"
)

// list prints the files of the certificates in the store that are
// valid now, a path to a line and nothing else, for a command that
// takes certificates' files, as ssh-add -s does after its PKCS#11
// module. A certificate that has expired is left out, and said to be
// on standard error.
func (program program) list(arguments []string) error {
	flags := program.flags("list", "[options]")
	store := storeFlag(flags)
	if err := cli.Parse(flags, arguments, 0, "no arguments"); err != nil {
		return err
	}
	found, err := store.certificates()
	if err != nil {
		return err
	}
	now := program.now()
	for _, kept := range found {
		switch {
		case kept.err != nil:
		case kept.expired(now):
			fmt.Fprintf(program.err, "cayk user: %s expired on %s and is left out: a new request renews it\n", kept.path, validUntil(kept.certificate))
		default:
			fmt.Fprintln(program.out, kept.path)
		}
	}
	return notCertificates(found)
}
