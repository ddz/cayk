// Package ca is the cayk ca command, a certificate authority for Cayk's
// certificate requests.
//
// It verifies a request, a user's or a host's, and signs an SSH
// certificate for its public key with the key in PIV slot 9C of a
// YubiKey, or one in the host's TPM. docs/certificate-authority.md
// describes it, and docs/host-certificate-request.md a host's request.
package ca

import (
	"crypto/rand"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"github.com/ddz/cayk/internal/ca/request"
	"github.com/ddz/cayk/internal/certs"
	"github.com/ddz/cayk/internal/cli"
	"github.com/ddz/cayk/internal/tpmkey"
)

const usage = `cayk ca is a certificate authority for Cayk's certificate requests.

  cayk ca sign [options] request.zip ...
      Verify a request and sign a certificate for its public key.
  cayk ca verify [options] request.zip
      Verify a request and print what it attests.
  cayk ca public-key [options]
      Print the authority's public key, for those who are to trust
      its certificates.
  cayk ca init [options]
      Erase a YubiKey's PIV application and make it an authority,
      with a new key in slot 9C. With --tpm, have this host's TPM
      generate an authority's key, which erases nothing.

A request is a zip archive, of one of two kinds, which ca tells apart
by what is in it:

  A user's, yubikey-<serial>-<slot>.zip, which the Cayk app saves on a
      Mac for a key in a YubiKey's PIV slot. Its certificate is a
      user's, saved beside it, ending -cert.pub.
  A host's, host-<name>.zip, which cayk host request saves for a host
      key in a TPM. sign then needs --tpm-ca for the TPM makers'
      authorities that are trusted. Its certificate is a host's, saved
      wrapped, as host-<name>-cert.zip, so that only that TPM opens
      it.

sign's options for what goes in a certificate are ssh-keygen's: -I for
the identity, -n for the principals, -V for how long it lasts and -O
for an option. It numbers the certificates from 0, in the order its
ledger records.

  cayk ca sign -I alice@example.com -n alice -V +52w \
      yubikey-12345678-9A.zip
  cayk ca sign --tpm-ca makers.pem -I web1.example.com \
      -n web1.example.com -V +52w host-web1.example.com.zip

The authority's key is the one in PIV slot 9C of the connected
YubiKey, or with --tpm the one init --tpm made in this host's TPM,
which has no PIN and wants no touch. Its ledger, and what init saves,
are kept in /var/lib/cayk/ca, or in the folder that --store or
$CAYK_CA_STORE names.

"cayk ca <command> --help" lists a command's options.
`

// program is the command with what it reaches outside itself, which
// tests replace.
type program struct {
	out, err io.Writer
	now      func() time.Time
	// openAuthority opens the authority's key on the YubiKey with
	// the given serial number, or on the only one connected when it
	// is 0.
	openAuthority func(serial uint32) (*authority, error)
	// openTPM opens the host's TPM, for an authority whose key is
	// there.
	openTPM func() (transport.TPMCloser, error)
	// openCard opens the YubiKey that init makes the authority's,
	// and returns its serial number.
	openCard func(serial uint32) (card, uint32, error)
	// terminal is where init asks before it erases and shows the
	// PIN and PUK it made.
	terminal func() (io.ReadWriteCloser, error)
	// random is where the PIN, PUK and management key come from.
	random io.Reader
}

// Run runs cayk ca with the arguments after those two words, and
// returns its exit status.
func Run(arguments []string) int {
	program := program{
		out: os.Stdout,
		err: os.Stderr,
		now: time.Now,
		openAuthority: func(serial uint32) (*authority, error) {
			return openPIVAuthority(serial, askPIN)
		},
		openTPM: func() (transport.TPMCloser, error) { return linuxtpm.Open(tpmkey.Device) },
		openCard: func(serial uint32) (card, uint32, error) {
			key, serial, err := openYubiKey(serial)
			if err != nil {
				return nil, 0, err
			}
			return key, serial, nil
		},
		terminal: func() (io.ReadWriteCloser, error) {
			return os.OpenFile("/dev/tty", os.O_RDWR, 0)
		},
		random: rand.Reader,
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
	case "sign":
		err = program.sign(arguments[1:])
	case "verify":
		err = program.verify(arguments[1:])
	case "public-key":
		err = program.publicKey(arguments[1:])
	case "init":
		err = program.init(arguments[1:])
	case "help", "-h", "-help", "--help":
		fmt.Fprint(program.out, usage)
		return 0
	default:
		fmt.Fprintf(program.err, "cayk ca: there is no command %q\n\n%s", arguments[0], usage)
		return 2
	}
	return cli.Status(program.err, "cayk ca", err)
}

func (program program) flags(name, arguments string) *flag.FlagSet {
	return cli.Flags(program.err, "cayk ca", name, arguments)
}

// tpmFlag gives a command the option that says the authority's key is
// in the host's TPM.
func tpmFlag(flags *flag.FlagSet) *bool {
	return flags.Bool("tpm", false, "the authority's key is in this host's TPM, not on a YubiKey")
}

// trust is the options that say which requests are accepted.
type trust struct {
	appID            string
	allowDevelopment bool
	yubicoCAs        paths
	appleRoot        string
	tpmCAs           paths
}

type paths []string

func (paths *paths) String() string { return strings.Join(*paths, ",") }

func (paths *paths) Set(path string) error {
	*paths = append(*paths, path)
	return nil
}

func (trust *trust) register(flags *flag.FlagSet) {
	flags.StringVar(&trust.appID, "app-id", request.DefaultAppID, "the App ID of the caykd to accept a user's request from")
	flags.BoolVar(&trust.allowDevelopment, "allow-development", false, "accept a user's request with an App Attest key from Apple's development environment")
	flags.Var(&trust.yubicoCAs, "yubico-ca", "trust the PIV attestation authorities in this PEM `file` for a user's request, in place of the pinned ones; may be repeated")
	flags.StringVar(&trust.appleRoot, "apple-root", "", "trust the root in this PEM `file` for a user's request, in place of the pinned Apple App Attestation Root CA")
	flags.Var(&trust.tpmCAs, "tpm-ca", "trust the TPM makers' authorities in this PEM `file` for a host's request, of which none is pinned; may be repeated")
}

func (trust *trust) options(now time.Time) (request.Options, error) {
	options := request.DefaultOptions()
	options.AppID, options.AllowDevelopment, options.Now = trust.appID, trust.allowDevelopment, now
	read := func(path string) ([]*x509.Certificate, error) {
		contents, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		certificates, err := certs.Parse(contents)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", path, err)
		}
		return certificates, nil
	}
	if len(trust.yubicoCAs) != 0 {
		options.YubicoAuthorities = nil
		for _, path := range trust.yubicoCAs {
			certificates, err := read(path)
			if err != nil {
				return options, err
			}
			options.YubicoAuthorities = append(options.YubicoAuthorities, certificates...)
		}
	}
	if trust.appleRoot != "" {
		certificates, err := read(trust.appleRoot)
		if err != nil {
			return options, err
		}
		if len(certificates) != 1 {
			return options, fmt.Errorf("%s holds %d certificates, not one root", trust.appleRoot, len(certificates))
		}
		options.AppleRoot = certificates[0]
	}
	return options, nil
}

// verified reads and verifies the request at location, printing what it
// attests.
func (program program) verified(location string, trust *trust) (*request.Files, *request.Facts, error) {
	options, err := trust.options(program.now())
	if err != nil {
		return nil, nil, err
	}
	files, err := request.Read(location)
	if err != nil {
		return nil, nil, err
	}
	facts, err := request.Verify(files, options)
	if err != nil {
		return nil, nil, fmt.Errorf("%s is refused: %v", location, err)
	}
	facts.Print(program.out)
	return files, facts, nil
}

func (program program) verify(arguments []string) error {
	flags := program.flags("verify", "[options] request.zip")
	var trust trust
	trust.register(flags)
	if err := cli.Parse(flags, arguments, 1, "a request"); err != nil {
		return err
	}
	if isHostRequest(flags.Arg(0)) {
		if _, _, err := program.verifiedHost(flags.Arg(0), &trust); err != nil {
			return err
		}
	} else if _, _, err := program.verified(flags.Arg(0), &trust); err != nil {
		return err
	}
	fmt.Fprintln(program.out, "Verified.")
	return nil
}

func (program program) publicKey(arguments []string) error {
	flags := program.flags("public-key", "[options]")
	device := flags.Uint("device", 0, "the serial `number` of the authority's YubiKey, when several are connected")
	store := storeFlag(flags)
	inTPM := tpmFlag(flags)
	if err := cli.Parse(flags, arguments, 0, "no arguments"); err != nil {
		return err
	}
	authority, err := program.openKey(*inTPM, *store, uint32(*device))
	if err != nil {
		return err
	}
	defer authority.close()
	line := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(authority.signer.PublicKey())), "\n")
	fmt.Fprintf(program.out, "%s Cayk CA (%s)\n", line, authority.name)
	return nil
}

// askPIN reads the PIN from the terminal, without showing it. It is
// given to the YubiKey and kept nowhere.
func askPIN(serial uint32) (string, error) {
	terminal, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", errors.New("there is no terminal to ask for the PIN on")
	}
	defer terminal.Close()
	fmt.Fprintf(terminal, "PIN for YubiKey %d: ", serial)
	pin, err := term.ReadPassword(int(terminal.Fd()))
	fmt.Fprintln(terminal)
	if err != nil {
		return "", err
	}
	// An empty PIN would still cost one of the tries.
	if len(pin) == 0 {
		return "", errors.New("no PIN was entered")
	}
	return string(pin), nil
}
