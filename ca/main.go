// Command ca is a certificate authority for Cayk's certificate requests.
//
// It verifies a request, as docs/certificate-request.md describes, and signs an SSH user
// certificate for its public key with the key in PIV slot 9C of a YubiKey.
package main

import (
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"github.com/ddz/cayk/ca/internal/request"
)

const usage = `ca is a certificate authority for Cayk's certificate requests.

  ca sign -I identity -n principals [options] request
      Verify a request and sign a certificate for its public key.
  ca verify [options] request
      Verify a request and print what it attests.
  ca public-key [-serial number]
      Print the authority's public key, for sshd's TrustedUserCAKeys.

A request is the zip archive Cayk's Save Request… saves, or a folder holding its three files.
The authority's key is the one in PIV slot 9C of the connected YubiKey.
"ca <command> -h" lists a command's options.
`

// program is the command with what it reaches outside itself, which tests replace.
type program struct {
	out, err io.Writer
	now      func() time.Time
	// openAuthority opens the authority's key on the YubiKey with the given serial number, or
	// on the only one connected when it is 0.
	openAuthority func(serial uint32) (*authority, error)
}

func main() {
	program := program{
		out: os.Stdout,
		err: os.Stderr,
		now: time.Now,
		openAuthority: func(serial uint32) (*authority, error) {
			return openPIVAuthority(serial, askPIN)
		},
	}
	os.Exit(program.run(os.Args[1:]))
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
	case "help", "-h", "-help", "--help":
		fmt.Fprint(program.out, usage)
		return 0
	default:
		fmt.Fprintf(program.err, "ca: there is no command %q\n\n%s", arguments[0], usage)
		return 2
	}
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		return 0
	case errors.As(err, new(usageError)):
		fmt.Fprintf(program.err, "ca: %v\n", err)
		return 2
	default:
		fmt.Fprintf(program.err, "ca: %v\n", err)
		return 1
	}
}

// A usageError is a command line that can't be acted on.
type usageError struct{ error }

func (program program) flags(name, arguments string) *flag.FlagSet {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(program.err)
	flags.Usage = func() {
		fmt.Fprintf(program.err, "usage: ca %s %s\n", name, arguments)
		flags.PrintDefaults()
	}
	return flags
}

func parse(flags *flag.FlagSet, arguments []string, positional int) error {
	if err := flags.Parse(arguments); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usageError{err}
	}
	if flags.NArg() != positional {
		flags.Usage()
		return usageError{fmt.Errorf("%s takes %d request, after its options", flags.Name(), positional)}
	}
	return nil
}

// trust is the options that say which requests are accepted.
type trust struct {
	appID            string
	allowDevelopment bool
	yubicoCAs        paths
	appleRoot        string
}

type paths []string

func (paths *paths) String() string { return strings.Join(*paths, ",") }

func (paths *paths) Set(path string) error {
	*paths = append(*paths, path)
	return nil
}

func (trust *trust) register(flags *flag.FlagSet) {
	flags.StringVar(&trust.appID, "app-id", request.DefaultAppID, "the App ID of the caykd to accept")
	flags.BoolVar(&trust.allowDevelopment, "allow-development", false, "accept an App Attest key from Apple's development environment")
	flags.Var(&trust.yubicoCAs, "yubico-ca", "trust the PIV attestation authorities in this PEM `file` in place of the pinned ones; may be repeated")
	flags.StringVar(&trust.appleRoot, "apple-root", "", "trust the root in this PEM `file` in place of the pinned Apple App Attestation Root CA")
}

func (trust *trust) options(now time.Time) (request.Options, error) {
	options := request.DefaultOptions()
	options.AppID, options.AllowDevelopment, options.Now = trust.appID, trust.allowDevelopment, now
	read := func(path string) ([]*x509.Certificate, error) {
		contents, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		certificates, err := request.ParseCertificates(contents)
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

// verified reads and verifies the request at location, printing what it attests.
func (program program) verified(location string, trust *trust) (*request.Facts, error) {
	options, err := trust.options(program.now())
	if err != nil {
		return nil, err
	}
	files, err := request.Read(location)
	if err != nil {
		return nil, err
	}
	facts, err := request.Verify(files, options)
	if err != nil {
		return nil, fmt.Errorf("%s is refused: %v", location, err)
	}
	facts.Print(program.out)
	return facts, nil
}

func (program program) verify(arguments []string) error {
	flags := program.flags("verify", "[options] request")
	var trust trust
	trust.register(flags)
	if err := parse(flags, arguments, 1); err != nil {
		return err
	}
	if _, err := program.verified(flags.Arg(0), &trust); err != nil {
		return err
	}
	fmt.Fprintln(program.out, "Verified.")
	return nil
}

func (program program) sign(arguments []string) error {
	flags := program.flags("sign", "-I identity -n principals [options] request")
	var trust trust
	trust.register(flags)
	identity := flags.String("I", "", "the certificate's key `identity`, which sshd logs; required")
	principals := flags.String("n", "", "the user `names` the certificate is valid for, separated by commas; required")
	validity := flags.String("V", "52w", "how `long` the certificate is valid, as in 52w, 90d or 12h")
	output := flags.String("o", "", "the `file` to write the certificate to (default: <name>-cert.pub beside the request)")
	serial := flags.Uint("serial", 0, "the serial `number` of the authority's YubiKey, when several are connected")
	ledgerPath := flags.String("ledger", "", "the `file` that records signed requests (default: cayk-ca/signed.jsonl in the user's configuration folder)")
	if err := parse(flags, arguments, 1); err != nil {
		return err
	}
	issue := issue{identity: *identity, principals: parsePrincipals(*principals), now: program.now()}
	if issue.identity == "" || len(issue.principals) == 0 {
		return usageError{errors.New("sign needs -I identity and -n principals")}
	}
	var err error
	if issue.validity, err = parseValidity(*validity); err != nil {
		return usageError{err}
	}
	if *ledgerPath == "" {
		if *ledgerPath, err = defaultLedgerPath(); err != nil {
			return fmt.Errorf("there is no default place for the ledger, so name one with -ledger: %v", err)
		}
	}
	ledger := ledger{path: *ledgerPath}
	location := flags.Arg(0)
	facts, err := program.verified(location, &trust)
	if err != nil {
		return err
	}
	if *output == "" {
		// Beside the request, where ssh-keygen -s would write it.
		folder := filepath.Dir(location)
		if info, err := os.Stat(location); err == nil && info.IsDir() {
			folder = location
		}
		*output = filepath.Join(folder, facts.Name+"-cert.pub")
	}
	// A request is signed once: the YubiKey gave its attestation a serial number of its own.
	earlier, err := ledger.find(facts.AttestationSerial)
	if err != nil {
		return fmt.Errorf("the ledger can't be read: %v", err)
	}
	if earlier != nil {
		return fmt.Errorf("%s is refused: this request was signed on %s for %s, as %s records",
			location, earlier.Time.Local().Format("2006-01-02 at 15:04"), earlier.Identity, ledger.path)
	}

	authority, err := program.openAuthority(uint32(*serial))
	if err != nil {
		return err
	}
	defer authority.close()
	fmt.Fprintln(program.out, "Signing")
	fmt.Fprintf(program.out, "  Authority: %s %s (%s)\n",
		authority.signer.PublicKey().Type(), ssh.FingerprintSHA256(authority.signer.PublicKey()), authority.name)
	fmt.Fprintf(program.out, "  Identity: %s\n", issue.identity)
	fmt.Fprintf(program.out, "  Principals: %s\n", strings.Join(issue.principals, ", "))
	fmt.Fprintf(program.out, "  Valid until: %s\n", issue.now.Add(issue.validity).Local().Format("2006-01-02 15:04"))
	fmt.Fprintln(program.err, "Enter the YubiKey's PIN if it is asked for, and touch the YubiKey if it blinks.")
	certificate, err := certify(facts, authority.signer, issue)
	if err != nil {
		return fmt.Errorf("the certificate was not signed: %v", describeSigningError(err))
	}

	// The ledger comes first: a certificate that is handed out has always been recorded.
	err = ledger.add(entry{
		Time:              issue.now,
		AttestationSerial: facts.AttestationSerial,
		YubiKeySerial:     facts.YubiKeySerial,
		Slot:              facts.Slot,
		PublicKey:         ssh.FingerprintSHA256(facts.PublicKey),
		AppAttestKeyID:    facts.KeyID,
		AppAttestCounter:  facts.Counter,
		CertificateSerial: certificate.Serial,
		Identity:          issue.identity,
		Principals:        issue.principals,
		ValidBefore:       time.Unix(int64(certificate.ValidBefore), 0).UTC(),
		Authority:         ssh.FingerprintSHA256(authority.signer.PublicKey()),
	})
	if err != nil {
		return fmt.Errorf("the certificate was signed but not saved, since the ledger can't be written: %v", err)
	}
	if err := os.WriteFile(*output, certificateFile(certificate, facts.Comment), 0o644); err != nil {
		return fmt.Errorf("the request is recorded as signed, but its certificate can't be written: %v", err)
	}
	fmt.Fprintf(program.out, "  Certificate serial: %d\n", certificate.Serial)
	fmt.Fprintf(program.out, "Signed. The certificate is %s\n", *output)
	return nil
}

func (program program) publicKey(arguments []string) error {
	flags := program.flags("public-key", "[-serial number]")
	serial := flags.Uint("serial", 0, "the serial `number` of the authority's YubiKey, when several are connected")
	if err := parse(flags, arguments, 0); err != nil {
		return err
	}
	authority, err := program.openAuthority(uint32(*serial))
	if err != nil {
		return err
	}
	defer authority.close()
	line := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(authority.signer.PublicKey())), "\n")
	fmt.Fprintf(program.out, "%s Cayk CA (%s)\n", line, authority.name)
	return nil
}

// askPIN reads the PIN from the terminal, without showing it. It is given to the YubiKey and
// kept nowhere.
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
