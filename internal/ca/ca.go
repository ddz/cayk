// Package ca is the cayk ca command, a certificate authority for Cayk's
// certificate requests.
//
// It verifies a user's request, as docs/user-certificate-request.md
// describes, and has ssh-keygen sign an SSH certificate for its public
// key with the key in PIV slot 9C of a YubiKey. It does the same for a
// host's request, which docs/host-certificate-request.md describes.
package ca

import (
	"crypto/rand"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"github.com/ddz/cayk/internal/ca/request"
)

const usage = `cayk ca is a certificate authority for Cayk's certificate requests.

  cayk ca sign [options] [ssh-keygen's options] request.zip ...
      Verify a request and have ssh-keygen sign a certificate for its public key.
  cayk ca verify [options] request
      Verify a request and print what it attests.
  cayk ca public-key [--device number]
      Print the authority's public key, for sshd's TrustedUserCAKeys.
  cayk ca init [--device number]
      Erase a YubiKey's PIV application and make it an authority, with a new key in slot 9C.

A request is the zip archive Cayk's Save Request… saves. verify also takes a folder holding its
three files. The authority's key is the one in PIV slot 9C of the connected YubiKey.

A request may also be the one cayk host saves for a host key in a TPM. sign then needs -h and
--tpm-ca, and saves not the certificate but a reply that only that TPM opens.
"cayk ca <command> --help" lists a command's options.
`

const signHelp = `
Everything else is given to ssh-keygen as it is, with each request.zip replaced by the public
key inside it: -I for the identity, -n for the principals, -V for the validity, -O for an option
and -h for a host certificate. ssh-keygen(1) describes them. ca passes -U and -s itself, for the
authority's key, and -z, to number the certificates from 0 in the order its ledger records.

  cayk ca sign -I alice@example.com -n alice -V +52w yubikey-12345678-9A.zip

A host's request is signed with -h, in a run without a YubiKey's, and with --tpm-ca naming the
TPM makers' authorities that are trusted. Its certificate is saved only in host-<name>-reply.zip,
for cayk host accept on the host.

  cayk ca sign --tpm-ca makers.pem -h -I web1.example.com -n web1.example.com -V +52w host-web1.example.com.zip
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
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		return 0
	case errors.As(err, new(usageError)):
		fmt.Fprintf(program.err, "cayk ca: %v\n", err)
		return 2
	default:
		fmt.Fprintf(program.err, "cayk ca: %v\n", err)
		return 1
	}
}

// A usageError is a command line that can't be acted on.
type usageError struct{ error }

func (program program) flags(name, arguments string) *flag.FlagSet {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(program.err)
	flags.Usage = func() {
		fmt.Fprintf(program.err, "usage: cayk ca %s %s\n", name, arguments)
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
	tpmCAs           paths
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
	flags := program.flags("verify", "[options] request")
	var trust trust
	trust.register(flags)
	if err := parse(flags, arguments, 1); err != nil {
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

func (program program) sign(arguments []string) error {
	flags := program.flags("sign", "[options] [ssh-keygen's options] request.zip ...")
	var trust trust
	trust.register(flags)
	device := flags.Uint("device", 0, "the serial `number` of the authority's YubiKey, when several are connected")
	ledgerPath := flags.String("ledger", "", "the `file` that records signed requests (default: "+ledgerName+" in the folder named for the authority's YubiKey, in the folder $"+dataVariable+" names or else in the user's data folder)")
	own, passed, err := splitSignArguments(arguments, flags)
	if errors.Is(err, flag.ErrHelp) {
		flags.Usage()
		fmt.Fprint(program.err, signHelp)
		return err
	}
	if err != nil {
		return err
	}
	if err := flags.Parse(own); err != nil {
		return usageError{err}
	}
	requests := 0
	for _, argument := range passed {
		switch {
		case argument == "-s" || argument == "-U" || argument == "-D":
			return usageError{fmt.Errorf("cayk ca sign gives ssh-keygen the authority's key itself, so it takes no %s", argument)}
		case argument == "-z":
			return usageError{errors.New("cayk ca sign numbers the certificates itself, from its ledger, so it takes no -z")}
		case isRequest(argument):
			requests++
		}
	}
	if requests == 0 {
		flags.Usage()
		return usageError{errors.New("sign takes a request, a .zip that Cayk saved")}
	}
	folder, err := os.MkdirTemp("", "cayk-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(folder)

	// Each request is verified, and its place in ssh-keygen's
	// arguments taken by its public key.
	var pendings []*pending
	hosts := 0
	seen := map[string]bool{}
	for index, argument := range passed {
		if !isRequest(argument) {
			continue
		}
		verified := &pending{location: argument}
		var contents []byte
		if isHostRequest(argument) {
			host, facts, err := program.verifiedHost(argument, &trust)
			if err != nil {
				return err
			}
			verified.name, verified.key, verified.host, verified.hostFacts = host.Name, facts.PublicKey, host, facts
			contents = host.PublicKey
			hosts++
		} else {
			files, facts, err := program.verified(argument, &trust)
			if err != nil {
				return err
			}
			if seen[facts.AttestationSerial] {
				return fmt.Errorf("%s is refused: it is the same request as one before it", argument)
			}
			seen[facts.AttestationSerial] = true
			verified.name, verified.key, verified.facts = files.Name, facts.PublicKey, facts
			contents = files.PublicKey
		}
		own := filepath.Join(folder, fmt.Sprint(len(pendings)+1))
		if err := os.Mkdir(own, 0o700); err != nil {
			return err
		}
		verified.publicKey = filepath.Join(own, verified.name+".pub")
		if err := os.WriteFile(verified.publicKey, contents, 0o600); err != nil {
			return err
		}
		passed[index] = verified.publicKey
		pendings = append(pendings, verified)
	}
	if err := checkKinds(passed, hosts, len(pendings)-hosts); err != nil {
		return err
	}

	// The ledger is read only now that the authority's YubiKey is
	// held, and written before it is let go, so no other run reads
	// it in between.
	authority, err := program.openAuthority(uint32(*device))
	if err != nil {
		return err
	}
	defer authority.close()
	if *ledgerPath == "" {
		if *ledgerPath, err = defaultLedgerPath(os.Getenv, runtime.GOOS, authority.yubiKey); err != nil {
			return fmt.Errorf("there is no default place for the ledger, so name one with --ledger: %v", err)
		}
	}
	ledger := ledger{path: *ledgerPath}
	recorded, err := ledger.entries()
	if err != nil {
		return fmt.Errorf("the ledger can't be read: %v", err)
	}
	// A request is signed once: the YubiKey gave its attestation a
	// serial number of its own. A host's request may be signed
	// again, which is how its certificate is renewed.
	for _, request := range pendings {
		if request.facts == nil {
			continue
		}
		if earlier := find(recorded, request.facts.AttestationSerial); earlier != nil {
			return fmt.Errorf("%s is refused: this request was signed on %s for %s, as %s records",
				request.location, earlier.Time.Local().Format("2006-01-02 at 15:04"), earlier.Identity, ledger.path)
		}
	}
	// Certificates are numbered in the order they are signed, from
	// 0.
	first, err := nextSerial(recorded)
	if err != nil {
		return err
	}
	fingerprint := ssh.FingerprintSHA256(authority.signer.PublicKey())
	fmt.Fprintln(program.out, "Signing")
	fmt.Fprintf(program.out, "  Authority: %s %s (%s)\n", authority.signer.PublicKey().Type(), fingerprint, authority.name)
	fmt.Fprintf(program.out, "  Ledger: %s\n", ledger.path)
	fmt.Fprintln(program.err, "Enter the YubiKey's PIN if it is asked for, and touch the YubiKey if it blinks.")
	certificates, err := program.keygenSign(authority, folder, first, passed, pendings)
	if err != nil {
		return err
	}

	for index, request := range pendings {
		certificate := certificates[index]
		signed := entry{
			Time:              program.now(),
			PublicKey:         ssh.FingerprintSHA256(request.key),
			CertificateSerial: certificate.Serial,
			Identity:          certificate.KeyId,
			Principals:        append([]string{}, certificate.ValidPrincipals...),
			Authority:         fingerprint,
		}
		if facts := request.facts; facts != nil {
			signed.AttestationSerial = facts.AttestationSerial
			signed.YubiKeySerial = facts.YubiKeySerial
			signed.Slot = facts.Slot
			signed.AppAttestKeyID = facts.KeyID
			signed.AppAttestCounter = facts.Counter
		} else {
			facts := request.hostFacts
			signed.Host = facts.Comment
			signed.EndorsementKey = facts.EndorsementFingerprint
			signed.TPMClock = &tpmClock{Clock: facts.Clock, ResetCount: facts.ResetCount, RestartCount: facts.RestartCount}
		}
		if certificate.ValidBefore != ssh.CertTimeInfinity {
			until := time.Unix(int64(certificate.ValidBefore), 0).UTC()
			signed.ValidBefore = &until
		}
		// The ledger comes first: a certificate that is handed
		// out has always been recorded.
		if err := ledger.add(signed); err != nil {
			return fmt.Errorf("the certificate for %s was signed but not saved, since the ledger can't be written: %v", request.location, err)
		}
		contents, err := os.ReadFile(certificatePath(request.publicKey))
		if err != nil {
			return fmt.Errorf("%s is recorded as signed, but its certificate can't be read: %v", request.location, err)
		}
		if request.host != nil {
			output, err := writeReply(request, contents)
			if err != nil {
				return fmt.Errorf("%s is recorded as signed, but its reply can't be written: %v", request.location, err)
			}
			fmt.Fprintf(program.out, "Signed. The reply, which only the request's TPM opens, is %s\n", output)
			continue
		}
		// Beside the request, where ssh-keygen would have
		// written it beside the public key.
		output := filepath.Join(filepath.Dir(request.location), filepath.Base(certificatePath(request.publicKey)))
		if err := os.WriteFile(output, contents, 0o644); err != nil {
			return fmt.Errorf("%s is recorded as signed, but its certificate can't be written: %v", request.location, err)
		}
		fmt.Fprintf(program.out, "Signed. The certificate is %s\n", output)
	}
	return nil
}

func (program program) publicKey(arguments []string) error {
	flags := program.flags("public-key", "[--device number]")
	device := flags.Uint("device", 0, "the serial `number` of the authority's YubiKey, when several are connected")
	if err := parse(flags, arguments, 0); err != nil {
		return err
	}
	authority, err := program.openAuthority(uint32(*device))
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
