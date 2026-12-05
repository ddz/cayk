package user

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/cli"
)

// Everything cayk user agent prints, and every error it makes itself,
// is here, a function to a message, so that it can be read and changed
// in one place. cayk user config prints the two about a YubiKey it
// finds as well. What other commands share with the agent is not here:
// the errors of opening a YubiKey, of the store, and of asking for a
// PIN, and the help for its options.
//
// The agent is started by a service more often than by hand, and what
// it prints is read in a log: a fact to a line, and nothing for what
// goes as it should while it runs.

// What it starts with, on standard output, in this order.

// printStore is the folder the agent's keys and certificates are in.
func (program program) printStore(folder string) {
	fmt.Fprintf(program.out,
		"Store: %s\n",
		folder)
}

// printNoKeys is a store with no key in it.
func (program program) printNoKeys() {
	fmt.Fprintln(program.out,
		"Keys: none")
}

// printKey is a key in the store, by the name of its files.
func (program program) printKey(name string, key ssh.PublicKey) {
	fmt.Fprintf(program.out,
		"Key: %s %s %s\n",
		name, key.Type(), ssh.FingerprintSHA256(key))
}

// printCertificate is the certificate that is offered for a key. One
// with no end has "never" for its expiration.
func (program program) printCertificate(name string, certificate *ssh.Certificate) {
	expiration := ""

	if certificate.ValidBefore != ssh.CertTimeInfinity {
		e := time.Unix(int64(certificate.ValidBefore), 0)
		expiration = e.UTC().Format(time.RFC3339)
	} else {
		expiration = "never"
	}

	fmt.Fprintf(program.out,
		"Certificate: %s: %s, serial %d, expiration %s\n",
		name, oneLine(certificate.KeyId), certificate.Serial,
		expiration)
}

// oneLine is text from a certificate, which its authority chose, as it
// is safe to write in a comment: on one line.
func oneLine(text string) string {
	return strings.Map(func(character rune) rune {
		if character < ' ' || character == 0x7f {
			return '?'
		}
		return character
	}, text)
}

// printSocket is where the agent answers. It is the last line, and the
// path the last word.
func (program program) printSocket(path string) {
	fmt.Fprintf(program.out,
		"Socket: %s\n",
		path)
}

// What is wrong when it starts, on standard error.

// printCertificateExpired is a key whose certificate has expired, so the
// key is offered alone.
func (program program) printCertificateExpired(name string) {
	fmt.Fprintf(program.err,
		"cayk user: %s: certificate not offered: expired\n",
		name)
}

// printCertificateForAnotherKey is a key whose certificate is for
// another key, so the key is offered alone.
func (program program) printCertificateForAnotherKey(name string) {
	fmt.Fprintf(program.err,
		"cayk user: %s: certificate not offered: for another key\n",
		name)
}

// printYubiKeyNotLookedAt is a connected YubiKey that could not be
// opened to see whether it is new, as when another program holds it.
func (program program) printYubiKeyNotLookedAt(err error) {
	fmt.Fprintf(program.err,
		"cayk user: %v: one program holds a YubiKey at a time\n",
		err)
}

// What happens while it runs, on standard error.

// printKeyKept is a YubiKey that was found connected, and whose key is
// kept and offered from now on. cayk user config prints it too.
func (program program) printKeyKept(serial uint32, key ssh.PublicKey) {
	fmt.Fprintf(program.err,
		"YubiKey %d: kept key %s\n",
		serial, ssh.FingerprintSHA256(key))
}

// printYubiKeyNotOffered is a YubiKey that was found connected and has
// no key to offer. It is said once for a YubiKey. cayk user config
// prints it too.
func (program program) printYubiKeyNotOffered(serial uint32, err error) {
	fmt.Fprintf(program.err,
		"cayk user: YubiKey %d: not offered: %v\n",
		serial, err)
}

// printKeyNotOffered is a key in the store whose YubiKey can't be opened
// or has another key now. It is said when the reason changes.
func (program program) printKeyNotOffered(name string, err error) {
	fmt.Fprintf(program.err,
		"cayk user: %s: not offered: %v\n",
		name, err)
}

// printNotSigned is a signature that was asked for and not made.
func (program program) printNotSigned(err error) {
	fmt.Fprintf(program.err,
		"cayk user: %v\n",
		err)
}

// The errors the agent makes. Whoever asked for a signature is told
// the first four, by ssh as "agent refused operation", and
// printNotSigned prints them. The rest end the agent as it starts.

// errOnlySigns is anything asked of the agent but what it offers, a
// signature with one of its keys, and ssh-add -D.
var errOnlySigns = errors.New("this agent only signs with the keys cayk user keeps")

// errDidNotSign is a YubiKey that refused, as for a wrong PIN or no
// touch, or that was taken out.
func errDidNotSign(serial uint32, err error) error {
	return fmt.Errorf("YubiKey %d did not sign: %v",
		serial, err)
}

// errKeyDoesNotSign is a key that is not one to sign with.
func errKeyDoesNotSign(serial uint32) error {
	return fmt.Errorf("the key in slot %s of YubiKey %d does not sign",
		keySlotName, serial)
}

// errKeyNotForSSH is a key of a type SSH has no name for.
func errKeyNotForSSH(serial uint32, err error) error {
	return fmt.Errorf("the key in slot %s of YubiKey %d is of a type SSH has no encoding for: %v", keySlotName, serial, err)
}

// errAnotherKey is a YubiKey that has made a new key since its key
// was kept.
func errAnotherKey(serial uint32) error {
	return fmt.Errorf("the key now in slot %s of YubiKey %d is another than the one kept for it, which cayk user public-key keeps anew, and a new request asks a certificate for", keySlotName, serial)
}

// errHold is a --hold that is less than no time.
func errHold() error {
	return cli.Usagef("--hold is a time, as in 5m, and not less than 0")
}

// errNoSocket is the agent's socket with nowhere to be.
func errNoSocket() error {
	return errors.New("there is no home folder for the agent's socket, so --socket must name a path")
}

// errCantAnswer is the agent's socket that can't be made.
func errCantAnswer(path string, err error) error {
	return fmt.Errorf("the agent can't answer on %s: %v", path, err)
}
