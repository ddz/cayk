package ca

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/cli"
	"github.com/ddz/cayk/internal/hostrequest"
	"github.com/ddz/cayk/internal/pivkey"
	"github.com/ddz/cayk/internal/userrequest"
)

// sign's options that say what goes in a certificate have the letters
// ssh-keygen gives them, and take what it takes of the forms that are
// used.

// A pending request is one that was verified and awaits its
// certificate.
type pending struct {
	location string
	// name is the request's, as in "yubikey-12345678-9A" or
	// "host-web1", key the key it asks a certificate for, and comment
	// what its public key file says after the key.
	name    string
	key     ssh.PublicKey
	comment string
	// user and facts are a user's request and what it attests.
	user  *userrequest.Files
	facts *userrequest.Facts
	// host and hostFacts are a request for a key in a TPM and what
	// it attests, in place of facts: a host's, or a user's from
	// cayk user --tpm.
	host      *hostrequest.Request
	hostFacts *hostrequest.Facts
}

// forHost says whether the request is answered with a host's
// certificate, and not a user's.
func (request *pending) forHost() bool {
	return request.host != nil && !request.hostFacts.User
}

// The units of -V, in seconds.
var validityUnits = map[byte]int64{'s': 1, 'm': 60, 'h': 60 * 60, 'd': 24 * 60 * 60, 'w': 7 * 24 * 60 * 60}

// parseValidity reads how many seconds a certificate lasts, as
// ssh-keygen's -V has a time from now: "+52w", or "+1d12h". The plus
// may be left out.
func parseValidity(text string) (int64, error) {
	malformed := cli.Usagef("-V is how long the certificate lasts, as in +52w or +12h30m, not %q", text)
	rest := strings.TrimPrefix(text, "+")
	var total int64
	for rest != "" {
		digits := 0
		for digits < len(rest) && rest[digits] >= '0' && rest[digits] <= '9' {
			digits++
		}
		// More digits than this are more time than there is.
		if digits == 0 || digits > 9 {
			return 0, malformed
		}
		// A number with no unit is not taken for seconds, since
		// it is as likely a date.
		if digits == len(rest) || validityUnits[rest[digits]] == 0 {
			return 0, malformed
		}
		count, _ := strconv.ParseInt(rest[:digits], 10, 64)
		total += count * validityUnits[rest[digits]]
		rest = rest[digits+1:]
	}
	if total == 0 {
		return 0, malformed
	}
	return total, nil
}

// What a user's certificate permits unless -O says otherwise, by the
// name -O has for each.
var forwardings = map[string]string{
	"x11-forwarding":   "permit-X11-forwarding",
	"agent-forwarding": "permit-agent-forwarding",
	"port-forwarding":  "permit-port-forwarding",
	"pty":              "permit-pty",
	"user-rc":          "permit-user-rc",
}

// permissions are what a certificate permits and requires: a user's
// permits what ssh-keygen has one permit, a host's nothing, and each -O
// changes that.
func permissions(host bool, options []string) (ssh.Permissions, error) {
	permits := ssh.Permissions{CriticalOptions: map[string]string{}, Extensions: map[string]string{}}
	if !host {
		for _, extension := range forwardings {
			permits.Extensions[extension] = ""
		}
	}
	for _, option := range options {
		name, value, _ := strings.Cut(option, "=")
		switch {
		case option == "clear":
			clear(permits.Extensions)
		case option == "no-touch-required":
			permits.Extensions[option] = ""
		case option == "verify-required":
			permits.CriticalOptions[option] = ""
		case (name == "force-command" || name == "source-address") && value != "":
			permits.CriticalOptions[name] = value
		case strings.HasPrefix(option, "no-") && forwardings[option[3:]] != "":
			delete(permits.Extensions, forwardings[option[3:]])
		case strings.HasPrefix(option, "permit-") && forwardings[option[7:]] != "":
			permits.Extensions[forwardings[option[7:]]] = ""
		default:
			return permits, cli.Usagef("-O takes clear, no-pty and its like, permit-pty and its like, force-command=, source-address=, verify-required or no-touch-required, not %q", option)
		}
	}
	return permits, nil
}

func (program program) sign(arguments []string) error {
	flags := program.flags("sign", "[options] request.zip ...")
	var trust trust
	trust.register(flags)
	device := flags.Uint("device", 0, "the serial `number` of the authority's YubiKey, when several are connected")
	store := storeFlag(flags)
	inTPM := tpmFlag(flags)
	identity := flags.String("I", "", "the certificate's `identity`, which sshd logs")
	principalList := flags.String("n", "", "the `principals` the certificate is valid for, with commas between: user names, or a host's names")
	validity := flags.String("V", "", "the `time` the certificate lasts from now, as in +52w or +12h30m (default: without end)")
	var options paths
	flags.Var(&options, "O", "an `option` of the certificate, as ssh-keygen has them: no-pty, force-command=..., source-address=...; may be repeated")
	if err := cli.Parse(flags, arguments, -1, ""); err != nil {
		return err
	}
	if flags.NArg() == 0 {
		flags.Usage()
		return cli.Usagef("sign takes a request, a .zip that Cayk saved")
	}
	if *identity == "" {
		return cli.Usagef("sign needs -I, the certificate's identity")
	}
	var principals []string
	for _, principal := range strings.Split(*principalList, ",") {
		if principal != "" {
			principals = append(principals, principal)
		}
	}
	// A certificate with no principals would be valid for any.
	if len(principals) == 0 {
		return cli.Usagef("sign needs -n, the principals the certificate is valid for")
	}
	var lasts int64
	if *validity != "" {
		var err error
		if lasts, err = parseValidity(*validity); err != nil {
			return err
		}
	}
	// What -O says is for a user's certificate or a host's alike, so
	// it is checked once for each.
	for _, host := range []bool{false, true} {
		if _, err := permissions(host, options); err != nil {
			return err
		}
	}

	// Every request is verified before the authority's key is asked
	// for.
	var pendings []*pending
	seen := map[string]bool{}
	for _, location := range flags.Args() {
		if isHostRequest(location) {
			host, facts, err := program.verifiedHost(location, &trust)
			if err != nil {
				return err
			}
			pendings = append(pendings, &pending{
				location: location, name: host.Name, key: facts.PublicKey, comment: facts.Comment, host: host, hostFacts: facts,
			})
			continue
		}
		files, facts, err := program.verified(location, &trust)
		if err != nil {
			return err
		}
		if seen[facts.AttestationSerial] {
			return fmt.Errorf("%s is refused: it is the same request as one before it", location)
		}
		seen[facts.AttestationSerial] = true
		pendings = append(pendings, &pending{location: location, name: files.Name, key: facts.PublicKey, comment: facts.Comment, user: files, facts: facts})
	}

	// The ledger is read only now that the authority's YubiKey is
	// held, and written before it is let go, so no other run reads
	// it in between.
	authority, err := program.openKey(*inTPM, *store, uint32(*device))
	if err != nil {
		return err
	}
	defer authority.close()
	folder := filepath.Join(*store, authority.folder)
	if err := prepare(folder); err != nil {
		return err
	}
	ledger := ledger{path: filepath.Join(folder, ledgerName)}
	recorded, err := ledger.entries()
	if err != nil {
		return fmt.Errorf("the ledger can't be read: %v", err)
	}
	// A YubiKey's request is signed once: the YubiKey gave its
	// attestation a serial number of its own. A TPM's request, a
	// host's or a user's, may be signed again, which is how its
	// certificate is renewed.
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
	serial, err := nextSerial(recorded)
	if err != nil {
		return err
	}
	fingerprint := ssh.FingerprintSHA256(authority.signer.PublicKey())
	fmt.Fprintln(program.out, "Signing")
	fmt.Fprintf(program.out, "  Authority: %s %s (%s)\n", authority.signer.PublicKey().Type(), fingerprint, authority.name)
	fmt.Fprintf(program.out, "  Ledger: %s\n", ledger.path)
	if authority.asks != "" {
		fmt.Fprintln(program.err, authority.asks)
	}

	for _, request := range pendings {
		now := program.now()
		certificate := &ssh.Certificate{
			Key:             request.key,
			Serial:          serial,
			CertType:        ssh.UserCert,
			KeyId:           *identity,
			ValidPrincipals: principals,
			ValidBefore:     ssh.CertTimeInfinity,
		}
		if request.forHost() {
			certificate.CertType = ssh.HostCert
		}
		certificate.Permissions, _ = permissions(request.forHost(), options)
		if lasts != 0 {
			// It starts a minute ago, as ssh-keygen has it, for
			// the hosts whose clocks are a little behind.
			certificate.ValidAfter = uint64(now.Add(-time.Minute).Unix())
			certificate.ValidBefore = uint64(now.Unix() + lasts)
		}
		if err := certificate.SignCert(rand.Reader, authority.signer); err != nil {
			return fmt.Errorf("the authority's key did not sign: %v", pivkey.DescribeError(err))
		}
		serial++

		signed := entry{
			Time:              now,
			PublicKey:         ssh.FingerprintSHA256(request.key),
			CertificateSerial: certificate.Serial,
			Identity:          certificate.KeyId,
			Principals:        append([]string{}, principals...),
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
			if facts.User {
				signed.User = facts.Comment
			} else {
				signed.Host = facts.Comment
			}
			signed.EndorsementKey = facts.EndorsementFingerprint
			signed.TPMClock = &tpmClock{Clock: facts.Clock, ResetCount: facts.ResetCount, RestartCount: facts.RestartCount}
		}
		if lasts != 0 {
			until := time.Unix(int64(certificate.ValidBefore), 0).UTC()
			signed.ValidBefore = &until
		}
		// The ledger comes first: a certificate that is handed
		// out has always been recorded.
		if err := ledger.add(signed); err != nil {
			return fmt.Errorf("the certificate for %s was signed but not saved, since the ledger can't be written: %v", request.location, err)
		}

		// One line, as ssh-keygen writes it, with the public key
		// file's comment.
		contents := ssh.MarshalAuthorizedKey(certificate)
		if request.comment != "" {
			contents = []byte(strings.TrimSuffix(string(contents), "\n") + " " + request.comment + "\n")
		}
		if request.host != nil {
			output, err := writeWrapped(request, contents)
			if err != nil {
				return fmt.Errorf("%s is recorded as signed, but its wrapped certificate can't be written: %v", request.location, err)
			}
			fmt.Fprintf(program.out, "Signed. The wrapped certificate, which only the request's TPM opens, is %s\n", output)
			continue
		}
		// A request with no App Attest file is cayk user's, whose
		// certificate goes only to the YubiKey that holds its key.
		if !request.facts.AppAttested {
			output, err := writeWrappedUser(request, contents)
			if err != nil {
				return fmt.Errorf("%s is recorded as signed, but its wrapped certificate can't be written: %v", request.location, err)
			}
			fmt.Fprintf(program.out, "Signed. The wrapped certificate, which only the request's YubiKey opens, is %s\n", output)
			continue
		}
		// Beside the request, named as ssh-keygen names a public
		// key's certificate.
		output := filepath.Join(filepath.Dir(request.location), request.name+"-cert.pub")
		if err := os.WriteFile(output, contents, 0o644); err != nil {
			return fmt.Errorf("%s is recorded as signed, but its certificate can't be written: %v", request.location, err)
		}
		fmt.Fprintf(program.out, "Signed. The certificate is %s\n", output)
	}
	return nil
}

// writeWrappedUser wraps a user's certificate for the key the request
// attests and saves the wrapped certificate beside the request. The
// certificate itself is saved nowhere.
func writeWrappedUser(request *pending, certificate []byte) (string, error) {
	wrapped, err := userrequest.Wrap(request.user, request.facts, certificate)
	if err != nil {
		return "", err
	}
	output := filepath.Join(filepath.Dir(request.location), request.name+userrequest.WrappedCertificateSuffix)
	return output, wrapped.Write(output)
}
