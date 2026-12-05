package user

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/ddz/cayk/internal/cli"
	"github.com/ddz/cayk/internal/pivkey"
	"github.com/ddz/cayk/internal/sshagent"
)

// cayk user agent is an SSH agent for the keys cayk user keeps. It
// offers each key in the store, with its certificate once it has one,
// and signs with the key on the YubiKey it is named for.
//
// It reads the store whenever it is asked what it holds, so a key or a
// certificate that is kept while it runs is offered from then on. And
// it looks first at the YubiKeys that are connected, and keeps the key
// of one it has no key of, so that a YubiKey is offered with nothing
// run for it beforehand.
//
// It offers a key only once it has the YubiKey open and has seen that
// key in its slot, as yubikey-agent does: what it offers, it can sign
// with. It holds a YubiKey from then on, until it has gone unused for a
// while or it is told to let go, by ssh-add -D or a hangup signal,
// since one program holds a YubiKey at a time.

// The agent's socket, in the store unless told otherwise.
const socketName = "agent.sock"

// How long the agent keeps a YubiKey it has offered or signed with
// unless told otherwise. While it does, a slot whose PIN policy is once asks for
// no PIN again.
const defaultHold = 5 * time.Minute

// defaultSocket is where the agent answers unless told otherwise:
// with a user's other sockets, where the XDG Base Directory
// Specification has them, or in the store when there is no such
// place, as on a Mac.
func defaultSocket(store string) string {
	if runtime := os.Getenv("XDG_RUNTIME_DIR"); filepath.IsAbs(runtime) {
		return filepath.Join(runtime, "cayk", "user-"+socketName)
	}
	if store == "" {
		return ""
	}
	return filepath.Join(store, socketName)
}

// A held YubiKey is one the agent has open, with its key ready to
// sign.
type held struct {
	card   card
	signer ssh.Signer
	// release lets go of the YubiKey once it has gone unused.
	release *time.Timer
}

// A userAgent is an SSH agent that holds what is in the store.
type userAgent struct {
	program program
	store   *store
	hold    time.Duration

	// mutex is held for a whole signature, so that one YubiKey is
	// asked for one touch at a time.
	mutex sync.Mutex
	held  map[uint32]*held
	// passed are the YubiKeys that were found to have no key to
	// offer, which is said once for each.
	passed map[uint32]bool
	// unreached is why each key in the store was not offered when
	// it was last asked for, which is said when it changes.
	unreached map[string]string

	// offered is what was last offered, for whoever asks while a
	// signature is being made, and offering guards it.
	offering sync.Mutex
	offered  []*agent.Key
}

var errOnlySigns = errors.New("this agent only signs with the keys cayk user keeps")

// serialOf is the serial number of the YubiKey a key in the store is
// on, which its name holds, as in "yubikey-12345678-9A".
func serialOf(name string) (uint32, bool) {
	var serial uint32
	if _, err := fmt.Sscanf(name, "yubikey-%d-"+keySlotName, &serial); err != nil || name != requestName(serial) {
		return 0, false
	}
	return serial, true
}

// find looks at the YubiKeys that are connected, for one the store has
// no key of. The caller holds the mutex.
func (keys *userAgent) find() []error {
	return keys.program.find(keys.store, keys.passed)
}

// find looks at the YubiKeys that are connected, and keeps the public
// key of each that the store has none of, as cayk user public-key
// would. A YubiKey whose key is kept already is asked its serial number
// and no more. It returns what it could not open, which a YubiKey that
// another program holds is among.
//
// A YubiKey with no key to offer is looked at again the next time,
// since it may have made one, and said once: passed are the ones that
// were said.
func (program program) find(store *store, passed map[uint32]bool) []error {
	return program.eachCard(func(card card, serial uint32) {
		name := requestName(serial)
		if _, err := os.Stat(store.publicKeyFile(name)); err == nil {
			return
		}
		pass := func(err error) {
			if !passed[serial] {
				fmt.Fprintf(program.err, "cayk user: YubiKey %d is not offered: %v\n", serial, err)
			}
			passed[serial] = true
		}
		_, key, err := attestedKey(card, serial)
		if err != nil {
			pass(err)
			return
		}
		comment, _ := program.comment("", serial)
		if err := program.keepKey(store, serial, publicKeyLine(key, comment)); err != nil {
			pass(err)
			return
		}
		fmt.Fprintf(program.err, "Found YubiKey %d, whose key in slot %s is kept as %s and offered from now on.\n", serial, keySlotName, store.publicKeyFile(name))
	})
}

// usable are the keys in the store that the agent can sign with: the
// ones whose key can be read, and that are named for a YubiKey.
func (keys *userAgent) usable() ([]keptKey, error) {
	found, err := keys.store.keys()
	if err != nil {
		return nil, err
	}
	var usable []keptKey
	for _, key := range found {
		if _, named := serialOf(key.name); named && key.key != nil {
			usable = append(usable, key)
		}
	}
	return usable, nil
}

// offered is the certificate the agent offers for a key now, or nil: a
// key has none until one is imported, and one that has expired is not
// offered.
func (key keptKey) offered(now time.Time) *ssh.Certificate {
	if key.certificate == nil || key.certificate.expired(now) {
		return nil
	}
	return key.certificate.certificate
}

// List offers each key whose YubiKey is connected and has that key in
// its slot now, after its certificate when it has one that is valid
// now. It opens each such YubiKey to see, and holds it from then on.
//
// While a signature is being made, which may be waiting for a touch,
// it opens nothing and offers what it last did: whoever asks is not
// kept waiting for that.
func (keys *userAgent) List() ([]*agent.Key, error) {
	if !keys.mutex.TryLock() {
		keys.offering.Lock()
		defer keys.offering.Unlock()
		return keys.offered, nil
	}
	defer keys.mutex.Unlock()
	keys.find()
	usable, err := keys.usable()
	if err != nil {
		return nil, err
	}
	now := keys.program.now()
	var identities []*agent.Key
	for _, key := range usable {
		serial, _ := serialOf(key.name)
		yubiKey, err := keys.open(serial, key.key)
		if err != nil {
			// Said when it changes, and not each time ssh
			// asks.
			if keys.unreached[key.name] != err.Error() {
				fmt.Fprintf(keys.program.err, "cayk user: %s is not offered: %v\n", key.name, err)
			}
			keys.unreached[key.name] = err.Error()
			continue
		}
		delete(keys.unreached, key.name)
		keys.keep(serial, yubiKey)
		comment := key.comment
		if comment == "" {
			comment = key.name
		}
		if certificate := key.offered(now); certificate != nil {
			identities = append(identities, &agent.Key{Format: certificate.Type(), Blob: certificate.Marshal(), Comment: comment})
		}
		identities = append(identities, &agent.Key{Format: key.key.Type(), Blob: key.key.Marshal(), Comment: comment})
	}
	keys.offering.Lock()
	keys.offered = identities
	keys.offering.Unlock()
	return identities, nil
}

func (keys *userAgent) Sign(wanted ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	usable, err := keys.usable()
	if err != nil {
		return nil, err
	}
	// ssh names the certificate when it signs in with one, and the
	// signature is the key's either way. The key comes as the bytes
	// the client sent.
	if parsed, err := ssh.ParsePublicKey(wanted.Marshal()); err == nil {
		wanted = parsed
	}
	if certificate, isCertificate := wanted.(*ssh.Certificate); isCertificate {
		wanted = certificate.Key
	}
	for _, key := range usable {
		if !bytes.Equal(wanted.Marshal(), key.key.Marshal()) {
			continue
		}
		serial, _ := serialOf(key.name)
		signature, err := keys.sign(serial, key.key, data)
		if err != nil {
			fmt.Fprintf(keys.program.err, "cayk user: %v\n", err)
		}
		return signature, err
	}
	return nil, errOnlySigns
}

// The flags choose among an RSA key's algorithms, which these keys have
// none of.
func (keys *userAgent) SignWithFlags(key ssh.PublicKey, data []byte, _ agent.SignatureFlags) (*ssh.Signature, error) {
	return keys.Sign(key, data)
}

func (keys *userAgent) Add(agent.AddedKey) error   { return errOnlySigns }
func (keys *userAgent) Remove(ssh.PublicKey) error { return errOnlySigns }

// RemoveAll is what ssh-add -D asks. The agent has no keys to remove,
// and lets go of every YubiKey, as yubikey-agent does, so that another
// program can open one. It opens them again when it is next asked what
// it offers.
func (keys *userAgent) RemoveAll() error {
	keys.letGo("ssh-add -D asked")
	return nil
}

func (keys *userAgent) Lock([]byte) error              { return errOnlySigns }
func (keys *userAgent) Unlock([]byte) error            { return errOnlySigns }
func (keys *userAgent) Signers() ([]ssh.Signer, error) { return nil, errOnlySigns }
func (keys *userAgent) Extension(string, []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}

// sign signs with the key in slot 9A of a YubiKey, which must be the
// key a certificate is for.
func (keys *userAgent) sign(serial uint32, key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	keys.mutex.Lock()
	defer keys.mutex.Unlock()
	yubiKey, err := keys.open(serial, key)
	if err != nil {
		return nil, err
	}
	// The YubiKey's blinking is what says that it waits for a
	// touch. Nothing else does, where whoever signs in is: a
	// window that asks for nothing to be entered was more in the
	// way than of use.
	fmt.Fprintf(keys.program.err, "Signing with YubiKey %d: touch it if it blinks.\n", serial)
	signature, err := yubiKey.signer.Sign(rand.Reader, data)
	if err != nil {
		// A YubiKey that was taken out, or that refused, is
		// opened anew the next time.
		keys.release(serial, yubiKey)
		return nil, fmt.Errorf("YubiKey %d did not sign: %v", serial, pivkey.DescribeError(err))
	}
	keys.keep(serial, yubiKey)
	return signature, nil
}

// keep holds a YubiKey that was just offered or signed with for as
// long as the agent holds one, counted from now, or lets go of it at
// once when that is no time. The caller holds the mutex.
func (keys *userAgent) keep(serial uint32, yubiKey *held) {
	if yubiKey.release != nil {
		yubiKey.release.Stop()
	}
	if keys.hold <= 0 {
		keys.release(serial, yubiKey)
		return
	}
	yubiKey.release = time.AfterFunc(keys.hold, func() {
		keys.mutex.Lock()
		defer keys.mutex.Unlock()
		keys.release(serial, yubiKey)
	})
}

// open is the YubiKey with the given serial number, held already or
// opened now. The caller holds the mutex.
func (keys *userAgent) open(serial uint32, key ssh.PublicKey) (*held, error) {
	if yubiKey := keys.held[serial]; yubiKey != nil {
		// One that was taken out since answers nothing, and is
		// opened anew if it is back.
		_, err := yubiKey.card.AttestationCertificate()
		if err == nil && bytes.Equal(yubiKey.signer.PublicKey().Marshal(), key.Marshal()) {
			return yubiKey, nil
		}
		keys.release(serial, yubiKey)
	}
	card, _, err := keys.program.open(serial)
	if err != nil {
		return nil, err
	}
	yubiKey, err := keys.signer(card, serial, key)
	if err != nil {
		card.Close()
		return nil, err
	}
	keys.held[serial] = yubiKey
	return yubiKey, nil
}

// signer is an open YubiKey with the key now in its slot 9A, which
// must be the one the certificate is for.
func (keys *userAgent) signer(card card, serial uint32, key ssh.PublicKey) (*held, error) {
	_, attested, err := attest(card, serial)
	if err != nil {
		return nil, err
	}
	private, err := privateKey(card, serial, attested, keys.program.agentPIN)
	if err != nil {
		return nil, err
	}
	signing, signs := private.(crypto.Signer)
	if !signs {
		return nil, fmt.Errorf("the key in slot %s of YubiKey %d does not sign", keySlotName, serial)
	}
	signer, err := ssh.NewSignerFromSigner(signing)
	if err != nil {
		return nil, fmt.Errorf("the key in slot %s of YubiKey %d is of a type SSH has no encoding for: %v", keySlotName, serial, err)
	}
	if !bytes.Equal(signer.PublicKey().Marshal(), key.Marshal()) {
		return nil, fmt.Errorf("the key now in slot %s of YubiKey %d is another than the one kept for it, which cayk user public-key keeps anew, and a new request asks a certificate for", keySlotName, serial)
	}
	return &held{card: card, signer: signer}, nil
}

// release lets go of a YubiKey, if it is still the one held. The caller
// holds the mutex.
func (keys *userAgent) release(serial uint32, yubiKey *held) {
	if keys.held[serial] != yubiKey {
		return
	}
	if yubiKey.release != nil {
		yubiKey.release.Stop()
	}
	yubiKey.card.Close()
	delete(keys.held, serial)
}

// releaseAll lets go of every YubiKey, once whoever is signing has
// finished, and returns how many it held.
func (keys *userAgent) releaseAll() int {
	keys.mutex.Lock()
	defer keys.mutex.Unlock()
	held := len(keys.held)
	for serial, yubiKey := range keys.held {
		keys.release(serial, yubiKey)
	}
	return held
}

// letGo lets go of every YubiKey because it was asked to, and says so.
func (keys *userAgent) letGo(why string) {
	switch held := keys.releaseAll(); held {
	case 0:
		fmt.Fprintf(keys.program.err, "No YubiKey is held to let go of, which %s.\n", why)
	case 1:
		fmt.Fprintf(keys.program.err, "Let go of the YubiKey, since %s. It is opened again when the agent is next asked what it offers.\n", why)
	default:
		fmt.Fprintf(keys.program.err, "Let go of %d YubiKeys, since %s. They are opened again when the agent is next asked what it offers.\n", held, why)
	}
}

func (program program) agent(arguments []string) error {
	flags := program.flags("agent", "[options]")
	store := storeFlag(flags)
	socket := socketFlag(flags)
	hold := flags.Duration("hold", defaultHold, "the `time` the agent keeps a YubiKey it offered or signed with, as in 5m or 30s, in which no other program can open it and a slot whose PIN policy is once asks for no PIN again; 0 lets go after every use")
	if err := cli.Parse(flags, arguments, 0, "no arguments"); err != nil {
		return err
	}
	if *hold < 0 {
		return cli.Usagef("--hold is a time, as in 5m, and not less than 0")
	}
	path, err := socketPath(*socket, store)
	if err != nil {
		return err
	}
	keys := &userAgent{program: program, store: store, hold: *hold, held: map[uint32]*held{}, passed: map[uint32]bool{}, unreached: map[string]string{}}
	// A YubiKey that can't be looked at is said now, and each time
	// the agent is started, not each time ssh asks.
	for _, err := range keys.find() {
		fmt.Fprintf(program.err, "cayk user: %v. One program holds a YubiKey at a time, and a YubiKey that another holds is not looked at\n", err)
	}
	// What is wrong with the store is said now, not to the first ssh
	// that asks.
	usable, err := keys.usable()
	if err != nil {
		return err
	}

	listener, err := sshagent.Listen(path, 0o700)
	if err != nil {
		return fmt.Errorf("the agent can't answer on %s: %v", path, err)
	}
	defer os.Remove(path)
	defer listener.Close()
	defer keys.releaseAll()
	defer program.hangup(func() { keys.letGo("a hangup signal asked") })()
	go sshagent.Serve(listener, keys)

	fmt.Fprintf(program.out, "Agent for the keys and certificates in %s\n", store.folder)
	if len(usable) == 0 {
		fmt.Fprintln(program.out, "  None yet: a YubiKey that is connected while the agent runs is offered from then on, if it has a key in slot "+keySlotName)
	}
	now := program.now()
	for _, key := range usable {
		what := "certificate and key"
		switch {
		case key.offered(now) != nil:
		case key.certificate != nil:
			what = "key alone, since its certificate has expired"
		case key.other != nil:
			what = "key alone, since its certificate is for another key"
		default:
			what = "key alone, with no certificate yet"
		}
		fmt.Fprintf(program.out, "  %s: %s %s, %s\n", key.name, key.key.Type(), ssh.FingerprintSHA256(key.key), what)
	}
	fmt.Fprintf(program.out, "Answering on %s\n", path)
	fmt.Fprintln(program.out, "ssh reaches it once its configuration names it, or SSH_AUTH_SOCK does:")
	fmt.Fprintf(program.out, "  %s\n", configLine("IdentityAgent", path))
	program.wait()
	return nil
}

// socketFlag gives a command the option that says where the agent's
// socket is.
func socketFlag(flags *flag.FlagSet) *string {
	return flags.String("socket", "", "the `path` of the agent's socket (default: $XDG_RUNTIME_DIR/cayk/user-agent.sock, or agent.sock in the store)")
}

// socketPath is the agent's socket as ssh is to be told of it, which
// takes the path as it is written, from wherever it is started.
func socketPath(socket string, store *store) (string, error) {
	if socket == "" {
		if socket = defaultSocket(store.folder); socket == "" {
			return "", errors.New("there is no home folder for the agent's socket, so --socket must name a path")
		}
	}
	return filepath.Abs(socket)
}

// configLine is a line of ssh's configuration with one argument, a
// path. A path with a space in it is one argument only in quotes.
func configLine(keyword, path string) string {
	if strings.ContainsAny(path, " \t") {
		path = `"` + path + `"`
	}
	return keyword + " " + path
}

var _ agent.ExtendedAgent = (*userAgent)(nil)
