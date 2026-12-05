package user

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"errors"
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

// cayk user agent is an SSH agent for the keys cayk user has
// certificates for. It offers each certificate in the store with its
// key, and signs with the key on the YubiKey the certificate is for.
//
// It reads the store whenever it is asked what it holds, so a
// certificate that is imported while it runs is offered from then on.
// It opens a YubiKey only to sign, and lets go of it once it has gone
// unused for a while, since one program holds a YubiKey at a time.

// The agent's socket, in the store unless told otherwise.
const socketName = "agent.sock"

// How long the agent keeps a YubiKey it has signed with unless told
// otherwise. While it does, a slot whose PIN policy is once asks for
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
	// touch is whether the slot's policy has a use of the key wait
	// for a touch, and asksOnce and asksAlways whether it asks for the PIN
	// once, or every time.
	touch, asksOnce, asksAlways bool
	// used is whether the key has signed, or tried to, since the
	// YubiKey was opened.
	used bool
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
	// endNotice takes down the notice that a YubiKey waits for a
	// touch, while one is shown.
	endNotice func()
}

var errOnlySigns = errors.New("this agent only signs with the keys cayk user has certificates for")

// serialOf is the serial number of the YubiKey a certificate in the
// store is for, which its name holds, as in "yubikey-12345678-9A".
func serialOf(name string) (uint32, bool) {
	var serial uint32
	if _, err := fmt.Sscanf(name, "yubikey-%d-"+keySlotName, &serial); err != nil || name != requestName(serial) {
		return 0, false
	}
	return serial, true
}

// usable are the certificates in the store that the agent can sign
// for: the ones that are certificates, and named for a YubiKey.
func (keys *userAgent) usable() ([]kept, error) {
	found, err := keys.store.certificates()
	if err != nil {
		return nil, err
	}
	var usable []kept
	for _, kept := range found {
		if _, named := serialOf(kept.name); named && kept.err == nil {
			usable = append(usable, kept)
		}
	}
	return usable, nil
}

// List offers each certificate that is valid now, and then its key.
// The key of a certificate that has expired is offered alone.
func (keys *userAgent) List() ([]*agent.Key, error) {
	usable, err := keys.usable()
	if err != nil {
		return nil, err
	}
	now := keys.program.now()
	var identities []*agent.Key
	for _, kept := range usable {
		comment := kept.comment
		if comment == "" {
			comment = kept.name
		}
		if !kept.expired(now) {
			identities = append(identities, &agent.Key{Format: kept.certificate.Type(), Blob: kept.certificate.Marshal(), Comment: comment})
		}
		key := kept.certificate.Key
		identities = append(identities, &agent.Key{Format: key.Type(), Blob: key.Marshal(), Comment: comment})
	}
	return identities, nil
}

func (keys *userAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	usable, err := keys.usable()
	if err != nil {
		return nil, err
	}
	// ssh names the certificate when it signs in with one, and the
	// signature is the key's either way.
	wanted := key.Marshal()
	for _, kept := range usable {
		if !bytes.Equal(wanted, kept.certificate.Marshal()) && !bytes.Equal(wanted, kept.certificate.Key.Marshal()) {
			continue
		}
		serial, _ := serialOf(kept.name)
		signature, err := keys.sign(serial, kept.certificate.Key, data)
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

func (keys *userAgent) Add(agent.AddedKey) error       { return errOnlySigns }
func (keys *userAgent) Remove(ssh.PublicKey) error     { return errOnlySigns }
func (keys *userAgent) RemoveAll() error               { return errOnlySigns }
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
	fmt.Fprintf(keys.program.err, "Signing with YubiKey %d: touch it if it blinks.\n", serial)
	// A YubiKey that is about to ask for its PIN is touched after
	// that, and the notice waits until then, so that two things are
	// not asked at once.
	asksFirst := yubiKey.asksAlways || (yubiKey.asksOnce && !yubiKey.used)
	if yubiKey.touch && !asksFirst {
		keys.notice(serial)
	}
	yubiKey.used = true
	signature, err := yubiKey.signer.Sign(rand.Reader, data)
	keys.noticeDone()
	if err != nil {
		// A YubiKey that was taken out, or that refused, is
		// opened anew the next time.
		keys.release(serial, yubiKey)
		return nil, fmt.Errorf("YubiKey %d did not sign: %v", serial, pivkey.DescribeError(err))
	}
	if keys.hold <= 0 {
		keys.release(serial, yubiKey)
		return signature, nil
	}
	if yubiKey.release != nil {
		yubiKey.release.Stop()
	}
	yubiKey.release = time.AfterFunc(keys.hold, func() {
		keys.mutex.Lock()
		defer keys.mutex.Unlock()
		keys.release(serial, yubiKey)
	})
	return signature, nil
}

// notice tells whoever uses the agent, wherever they are, that a
// YubiKey waits for a touch. The caller holds the mutex.
func (keys *userAgent) notice(serial uint32) {
	keys.noticeDone()
	keys.endNotice = keys.program.notify(fmt.Sprintf("Touch YubiKey %d, if it blinks, to sign with its key", serial))
}

func (keys *userAgent) noticeDone() {
	if keys.endNotice != nil {
		keys.endNotice()
		keys.endNotice = nil
	}
}

// open is the YubiKey with the given serial number, held already or
// opened now. The caller holds the mutex.
func (keys *userAgent) open(serial uint32, key ssh.PublicKey) (*held, error) {
	if yubiKey := keys.held[serial]; yubiKey != nil {
		if bytes.Equal(yubiKey.signer.PublicKey().Marshal(), key.Marshal()) {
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
	touch := attested.TouchPolicy != 1
	// The YubiKey asks for its PIN when the key is used, which is
	// while it signs, with the mutex held.
	ask := func(serial uint32) (string, error) {
		keys.noticeDone()
		pin, err := keys.program.agentPIN(serial)
		if err == nil && touch {
			keys.notice(serial)
		}
		return pin, err
	}
	private, err := privateKey(card, serial, attested, ask)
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
		return nil, fmt.Errorf("the key now in slot %s of YubiKey %d is another than the one its certificate is for, which a new request asks a certificate for", keySlotName, serial)
	}
	return &held{card: card, signer: signer, touch: touch, asksOnce: attested.PINPolicy == 2, asksAlways: attested.PINPolicy > 2}, nil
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
// finished.
func (keys *userAgent) releaseAll() {
	keys.mutex.Lock()
	defer keys.mutex.Unlock()
	for serial, yubiKey := range keys.held {
		keys.release(serial, yubiKey)
	}
}

func (program program) agent(arguments []string) error {
	flags := program.flags("agent", "[options]")
	store := storeFlag(flags)
	socket := flags.String("socket", "", "the `path` of the agent's socket (default: $XDG_RUNTIME_DIR/cayk/user-agent.sock, or agent.sock in the store)")
	hold := flags.Duration("hold", defaultHold, "the `time` the agent keeps a YubiKey it signed with, as in 5m or 30s, in which no other program can open it and a slot whose PIN policy is once asks for no PIN again; 0 lets go after every signature")
	if err := cli.Parse(flags, arguments, 0, "no arguments"); err != nil {
		return err
	}
	if *hold < 0 {
		return cli.Usagef("--hold is a time, as in 5m, and not less than 0")
	}
	if *socket == "" {
		if *socket = defaultSocket(store.folder); *socket == "" {
			return errors.New("there is no home folder for the agent's socket, so --socket must name a path")
		}
	}
	// ssh takes the path as it is written, from wherever it is
	// started.
	path, err := filepath.Abs(*socket)
	if err != nil {
		return err
	}
	keys := &userAgent{program: program, store: store, hold: *hold, held: map[uint32]*held{}}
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
	go sshagent.Serve(listener, keys)

	fmt.Fprintf(program.out, "Agent for the keys and certificates in %s\n", store.folder)
	if len(usable) == 0 {
		fmt.Fprintln(program.out, "  None yet: what cayk user import keeps is offered from then on")
	}
	now := program.now()
	for _, kept := range usable {
		what := "certificate and key"
		if kept.expired(now) {
			what = "key alone, since its certificate has expired"
		}
		fmt.Fprintf(program.out, "  %s: %s %s, %s\n", kept.name, kept.certificate.Key.Type(), ssh.FingerprintSHA256(kept.certificate.Key), what)
	}
	fmt.Fprintf(program.out, "Answering on %s\n", path)
	fmt.Fprintln(program.out, "ssh reaches it once its configuration names it, or SSH_AUTH_SOCK does:")
	fmt.Fprintf(program.out, "  %s\n", configLine("IdentityAgent", path))
	program.wait()
	return nil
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
