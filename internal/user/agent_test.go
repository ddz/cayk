package user

import (
	"bytes"
	"crypto/elliptic"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/ddz/cayk/internal/userrequest/userrequesttest"
)

// A synced buffer is one the agent writes while a test reads.
type synced struct {
	mutex  sync.Mutex
	buffer bytes.Buffer
}

func (synced *synced) Write(written []byte) (int, error) {
	synced.mutex.Lock()
	defer synced.mutex.Unlock()
	return synced.buffer.Write(written)
}

func (synced *synced) String() string {
	synced.mutex.Lock()
	defer synced.mutex.Unlock()
	return synced.buffer.String()
}

// A running agent, and a client of it.
type running struct {
	agent.ExtendedAgent
	out, err synced
	// stop stops the agent and returns its exit status.
	stop func() int
	// hangup is what a hangup signal has the agent do.
	hangup func()
}

// startAgent runs cayk user agent against a made-up YubiKey, whose PIN
// is given as typed whenever it is asked for, until the test ends or
// stop is called.
func startAgent(t *testing.T, yubiKey *fakeCard, pin, store string, more ...string) *running {
	t.Helper()
	// A socket's path is short, which a test's own folder is not.
	folder, err := os.MkdirTemp("", "cayk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(folder) })
	socket := filepath.Join(folder, "agent.sock")

	running := &running{}
	stopping, stopped := make(chan struct{}), make(chan int, 1)
	program := program{
		out: &running.out,
		err: &running.err,
		openCard: func(serial uint32) (card, uint32, error) {
			if yubiKey == nil || yubiKey.away || serial != userrequesttest.Serial {
				return nil, 0, errors.New("that YubiKey is not connected")
			}
			yubiKey.opens++
			yubiKey.closed = false
			return yubiKey, userrequesttest.Serial, nil
		},
		// A YubiKey the agent holds is not one to look at, as one
		// program holds a YubiKey at a time.
		eachCard: func(visit func(card card, serial uint32)) []error {
			if yubiKey == nil || yubiKey.away || (yubiKey.opens > 0 && !yubiKey.isClosed()) {
				return nil
			}
			yubiKey.looks++
			visit(yubiKey, userrequesttest.Serial)
			return nil
		},
		askPIN:   func(uint32) (string, error) { return "", errors.New("the agent asked on the terminal") },
		agentPIN: func(uint32) (string, error) { return pin, nil },
		now:      time.Now,
		wait:     func() { <-stopping },
		hangup: func(do func()) func() {
			running.hangup = do
			return func() {}
		},
	}
	go func() {
		stopped <- program.run(append([]string{"agent", "--store", store, "--socket", socket}, more...))
	}()
	var once sync.Once
	running.stop = func() int {
		once.Do(func() { close(stopping) })
		status := <-stopped
		stopped <- status
		return status
	}
	t.Cleanup(func() { running.stop() })

	deadline := time.Now().Add(5 * time.Second)
	for {
		connection, err := net.Dial("unix", socket)
		if err == nil {
			t.Cleanup(func() { connection.Close() })
			running.ExtendedAgent = agent.NewClient(connection)
			return running
		}
		select {
		case status := <-stopped:
			stopped <- status
			t.Fatalf("the agent ended with status %d: %s", status, running.err.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("the agent does not answer: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// identity is one of what the agent offers, as a key.
func identity(t *testing.T, offered *agent.Key) ssh.PublicKey {
	t.Helper()
	key, err := ssh.ParsePublicKey(offered.Blob)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestTheAgentOffersACertificateAndSignsWithTheYubiKey(t *testing.T) {
	store := t.TempDir()
	card := newCard(t, elliptic.P384())
	keepFor(t, store, requestName9A, time.Now().Add(time.Hour), card)
	running := startAgent(t, card, rightPIN, store)

	offered, err := running.List()
	if err != nil {
		t.Fatal(err)
	}
	// The certificate, then its key, once the YubiKey was opened
	// and seen to have that key, which asks for no PIN.
	if len(offered) != 2 || offered[0].Format != ssh.CertAlgoECDSA384v01 || offered[1].Format != ssh.KeyAlgoECDSA384 {
		t.Fatalf("it offers %v", offered)
	}
	if card.opens != 1 || card.prompts != 0 || card.closed {
		t.Errorf("to list what it offers, the YubiKey was opened %d times and asked for its PIN %d times, and let go: %v", card.opens, card.prompts, card.closed)
	}
	certificate := identity(t, offered[0]).(*ssh.Certificate)
	plain := identity(t, offered[1])
	if !bytes.Equal(certificate.Key.Marshal(), plain.Marshal()) {
		t.Error("the key offered is not the certificate's")
	}

	// A signature asked for by the certificate, as ssh asks, and one
	// by the key: each is the key's.
	for _, by := range []ssh.PublicKey{certificate, plain} {
		data := []byte("what ssh would have signed")
		signature, err := running.Sign(by, data)
		if err != nil {
			t.Fatal(err)
		}
		if err := plain.Verify(data, signature); err != nil {
			t.Errorf("the signature does not verify: %v", err)
		}
	}
	// The YubiKey is kept from when it was listed, so its PIN is
	// asked for once, and not on a terminal.
	if card.opens != 1 || card.prompts != 1 || card.closed {
		t.Errorf("the YubiKey was opened %d times and asked for its PIN %d times, and let go: %v", card.opens, card.prompts, card.closed)
	}
	if !strings.Contains(running.err.String(), "YubiKey 12345678: opened\nYubiKey 12345678: signing\n") {
		t.Errorf("nothing said a touch may be asked for: %s", running.err.String())
	}
	for _, want := range []string{"Store: " + store + "\n", "Key: " + requestName9A + " ecdsa-sha2-nistp384 SHA256:", "Certificate: " + requestName9A + ": alice@example.com, serial 9, until ", "Socket: "} {
		if !strings.Contains(running.out.String(), want) {
			t.Errorf("the output lacks %q: %s", want, running.out.String())
		}
	}

	if status := running.stop(); status != 0 {
		t.Errorf("it ended with status %d: %s", status, running.err.String())
	}
	if !card.closed {
		t.Error("the YubiKey was not let go of when the agent stopped")
	}
}

func TestTheAgentOffersAKeyBeforeItHasACertificate(t *testing.T) {
	store := t.TempDir()
	card := keepKeyAlone(t, store, requestName9A)
	running := startAgent(t, card, rightPIN, store)

	offered, err := running.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(offered) != 1 || offered[0].Format != ssh.KeyAlgoECDSA256 || card.opens != 1 {
		t.Fatalf("it offers %v, and opened the YubiKey %d times", offered, card.opens)
	}
	plain := identity(t, offered[0])
	data := []byte("what ssh would have signed")
	signature, err := running.Sign(plain, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := plain.Verify(data, signature); err != nil {
		t.Errorf("the signature does not verify: %v", err)
	}
	if !strings.Contains(running.out.String(), "Certificate: "+requestName9A+": none\n") {
		t.Errorf("the output does not say there is no certificate: %s", running.out.String())
	}

	// A certificate that is imported while the agent runs is offered
	// from then on, and one for another key is not.
	keepFor(t, store, requestName9A, time.Now().Add(time.Hour), card)
	if offered, err := running.List(); err != nil || len(offered) != 2 || offered[0].Format != ssh.CertAlgoECDSA256v01 {
		t.Errorf("with a certificate it offers %v: %v", offered, err)
	}
	keepFor(t, store, requestName9A, time.Now().Add(time.Hour), newCard(t, elliptic.P256()))
	if err := os.WriteFile(filepath.Join(store, requestName9A+".pub"), ssh.MarshalAuthorizedKey(plain), 0o644); err != nil {
		t.Fatal(err)
	}
	if offered, err := running.List(); err != nil || len(offered) != 1 || offered[0].Format != ssh.KeyAlgoECDSA256 {
		t.Errorf("with a certificate for another key it offers %v: %v", offered, err)
	}
}

func TestTheAgentFindsAYubiKeyThatIsConnected(t *testing.T) {
	store := filepath.Join(t.TempDir(), "store")
	card := newCard(t, elliptic.P256())
	// It has no key in slot 9A yet.
	card.noKey = true
	running := startAgent(t, card, rightPIN, store)

	for range 2 {
		if offered, err := running.List(); err != nil || len(offered) != 0 {
			t.Fatalf("it offers %v: %v", offered, err)
		}
	}
	if said := strings.Count(running.err.String(), "YubiKey 12345678: not offered"); said != 1 {
		t.Errorf("it said %d times that the YubiKey has no key: %s", said, running.err.String())
	}

	// Once it has made one, the key is kept and offered, with
	// nothing run for it.
	card.noKey = false
	offered, err := running.List()
	if err != nil || len(offered) != 1 || offered[0].Comment != "Authentication 9A (YubiKey 12345678)" {
		t.Fatalf("it offers %v: %v", offered, err)
	}
	key, _ := ssh.NewPublicKey(card.yubiKey.Key.Public())
	kept, err := os.ReadFile(filepath.Join(store, requestName9A+".pub"))
	if err != nil || string(kept) != string(publicKeyLine(key, "Authentication 9A (YubiKey 12345678)")) {
		t.Errorf("it kept %q: %v", kept, err)
	}
	if !strings.Contains(running.err.String(), "YubiKey 12345678: key kept as ") {
		t.Errorf("nothing said it was found: %s", running.err.String())
	}
	plain := identity(t, offered[0])
	signature, err := running.Sign(plain, []byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	if err := plain.Verify([]byte("data"), signature); err != nil {
		t.Errorf("the signature does not verify: %v", err)
	}
	// A YubiKey whose key is kept is asked no more than who it is.
	attested := card.attests
	if _, err := running.List(); err != nil || card.attests != attested {
		t.Errorf("it had the YubiKey attest again: %v", err)
	}
}

func TestTheAgentFindsAYubiKeyWhenItStarts(t *testing.T) {
	store := filepath.Join(t.TempDir(), "store")
	running := startAgent(t, newCard(t, elliptic.P384()), rightPIN, store)

	if !strings.Contains(running.out.String(), "Key: "+requestName9A+" ecdsa-sha2-nistp384 SHA256:") || !strings.Contains(running.out.String(), "Certificate: "+requestName9A+": none\n") {
		t.Errorf("it does not say it offers the YubiKey's key: %s", running.out.String())
	}
}

func TestTheAgentLetsGoOfTheYubiKey(t *testing.T) {
	sign := func(t *testing.T, running *running) {
		t.Helper()
		offered, err := running.List()
		if err != nil || len(offered) == 0 {
			t.Fatalf("it offers %v: %v", offered, err)
		}
		if _, err := running.Sign(identity(t, offered[0]), []byte("data")); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("after every use when it holds for no time", func(t *testing.T) {
		store := t.TempDir()
		card := newCard(t, elliptic.P256())
		keepFor(t, store, requestName9A, time.Time{}, card)
		running := startAgent(t, card, rightPIN, store, "--hold", "0")

		sign(t, running)
		if !card.closed {
			t.Error("the YubiKey is still held")
		}
		sign(t, running)

		// Each is a listing and then a signature.
		if card.opens != 4 || card.prompts != 2 {
			t.Errorf("the YubiKey was opened %d times and asked for its PIN %d times", card.opens, card.prompts)
		}
	})
	t.Run("once it has gone unused", func(t *testing.T) {
		store := t.TempDir()
		card := newCard(t, elliptic.P256())
		keepFor(t, store, requestName9A, time.Time{}, card)
		running := startAgent(t, card, rightPIN, store, "--hold", "50ms")

		sign(t, running)

		deadline := time.Now().Add(5 * time.Second)
		for {
			if card.isClosed() {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the YubiKey is still held")
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
}

// keptKeyOf is the public key the store keeps for the YubiKey.
func keptKeyOf(t *testing.T, store string) ssh.PublicKey {
	t.Helper()
	line, err := os.ReadFile(filepath.Join(store, requestName9A+".pub"))
	if err != nil {
		t.Fatal(err)
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey(line)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestTheAgentLetsGoWhenItIsToldTo(t *testing.T) {
	store := t.TempDir()
	card := newCard(t, elliptic.P256())
	keepFor(t, store, requestName9A, time.Now().Add(time.Hour), card)
	running := startAgent(t, card, rightPIN, store)
	held := func(t *testing.T) ssh.PublicKey {
		t.Helper()
		offered, err := running.List()
		if err != nil || len(offered) != 2 {
			t.Fatalf("it offers %v: %v", offered, err)
		}
		if card.isClosed() {
			t.Fatal("the YubiKey is not held once its key is offered")
		}
		return identity(t, offered[0])
	}

	// As ssh-add -D asks, which removes no key: the same are
	// offered when it is next asked, with the YubiKey opened anew.
	held(t)
	if err := running.RemoveAll(); err != nil {
		t.Fatalf("ssh-add -D was refused: %v", err)
	}
	if !card.isClosed() {
		t.Error("the YubiKey is still held after ssh-add -D")
	}
	if _, err := running.Sign(held(t), []byte("data")); err != nil {
		t.Fatal(err)
	}

	// And at a hangup signal.
	running.hangup()
	if !card.isClosed() {
		t.Error("the YubiKey is still held after a hangup signal")
	}
	held(t)
	if card.opens != 3 {
		t.Errorf("the YubiKey was opened %d times", card.opens)
	}
	for _, want := range []string{"YubiKey 12345678: released (ssh-add -D)\n", "YubiKey 12345678: released (hangup signal)\n"} {
		if !strings.Contains(running.err.String(), want) {
			t.Errorf("the agent did not say %q: %s", want, running.err.String())
		}
	}

	// A YubiKey that is taken out while it is held is offered no
	// more, and is again once it is back.
	card.away = true
	if offered, err := running.List(); err != nil || len(offered) != 0 {
		t.Errorf("with the YubiKey taken out it offers %v: %v", offered, err)
	}
	card.away = false
	held(t)
	if !strings.Contains(running.err.String(), "YubiKey 12345678: released (no longer answers with its key)\n") {
		t.Errorf("the agent said %s", running.err.String())
	}

	// With none held, there is none to let go of.
	running.hangup()
	running.hangup()
	if !strings.Contains(running.err.String(), "YubiKeys: none held (hangup signal)\n") {
		t.Errorf("the agent said %s", running.err.String())
	}
}

func TestWhatTheAgentDoesNotSign(t *testing.T) {
	t.Run("with a key it does not offer", func(t *testing.T) {
		store := t.TempDir()
		card := newCard(t, elliptic.P256())
		keepFor(t, store, requestName9A, time.Time{}, card)
		running := startAgent(t, card, rightPIN, store)

		_, err := running.Sign(newAuthority(t).signer.PublicKey(), []byte("data"))

		if err == nil || card.opens != 0 {
			t.Errorf("it signed, or opened the YubiKey %d times: %v", card.opens, err)
		}
	})
	t.Run("with a YubiKey whose key is another", func(t *testing.T) {
		store := t.TempDir()
		keepFor(t, store, requestName9A, time.Time{}, newCard(t, elliptic.P256()))
		other := newCard(t, elliptic.P256())
		running := startAgent(t, other, rightPIN, store)

		// It is not offered, and not signed with by whoever asks
		// all the same.
		offered, err := running.List()
		if err != nil || len(offered) != 0 {
			t.Errorf("it offers %v: %v", offered, err)
		}
		_, err = running.Sign(keptKeyOf(t, store), []byte("data"))

		if err == nil || !strings.Contains(running.err.String(), requestName9A+": not offered: the key now in slot 9A of YubiKey 12345678 is another than the one kept for it") {
			t.Errorf("it signed, or did not say why not: %v: %s", err, running.err.String())
		}
		if !other.closed || other.prompts != 0 {
			t.Errorf("the YubiKey is held: %v, and was asked for its PIN %d times", !other.closed, other.prompts)
		}
	})
	t.Run("with the wrong PIN", func(t *testing.T) {
		store := t.TempDir()
		card := newCard(t, elliptic.P256())
		keepFor(t, store, requestName9A, time.Time{}, card)
		running := startAgent(t, card, "000000", store)
		offered, _ := running.List()

		_, err := running.Sign(identity(t, offered[0]), []byte("data"))

		if err == nil || !strings.Contains(running.err.String(), "the PIN is wrong: 2 tries are left") {
			t.Errorf("it signed, or did not say why not: %v: %s", err, running.err.String())
		}
		if !card.closed {
			t.Error("the YubiKey is still held")
		}
	})
	t.Run("with a YubiKey that is not connected", func(t *testing.T) {
		store := t.TempDir()
		keepFor(t, store, requestName9A, time.Time{}, newCard(t, elliptic.P256()))
		running := startAgent(t, nil, rightPIN, store)

		offered, err := running.List()
		if err != nil || len(offered) != 0 {
			t.Errorf("it offers %v: %v", offered, err)
		}
		// Why not is said once, and not each time ssh asks.
		running.List()
		_, err = running.Sign(keptKeyOf(t, store), []byte("data"))

		if err == nil || strings.Count(running.err.String(), requestName9A+": not offered: ") != 1 || !strings.Contains(running.err.String(), "is not connected") {
			t.Errorf("it signed, or did not say why not once: %v: %s", err, running.err.String())
		}
	})
	t.Run("and what it does not do", func(t *testing.T) {
		running := startAgent(t, nil, rightPIN, t.TempDir())

		if err := running.Remove(newAuthority(t).signer.PublicKey()); err == nil {
			t.Error("it removed a key")
		}
		if err := running.Lock([]byte("a passphrase")); err == nil {
			t.Error("it was locked")
		}
	})
}

func TestTheAgentOffersWhatIsKeptWhenItIsAsked(t *testing.T) {
	store := t.TempDir()
	card := newCard(t, elliptic.P256())
	// The YubiKey is not connected yet, so the agent finds none.
	card.away = true
	running := startAgent(t, card, rightPIN, store)

	if offered, err := running.List(); err != nil || len(offered) != 0 {
		t.Fatalf("with nothing kept it offers %v: %v", offered, err)
	}
	if !strings.Contains(running.out.String(), "Keys: none\n") {
		t.Errorf("it did not say it holds nothing: %s", running.out.String())
	}

	// A certificate that has expired: its key is offered alone, and
	// not before the YubiKey is connected.
	keepFor(t, store, requestName9A, time.Now().Add(-time.Hour), card)
	if offered, err := running.List(); err != nil || len(offered) != 0 {
		t.Fatalf("with no YubiKey connected it offers %v: %v", offered, err)
	}
	card.away = false
	offered, err := running.List()
	if err != nil || len(offered) != 1 || offered[0].Format != ssh.KeyAlgoECDSA256 {
		t.Fatalf("with an expired certificate it offers %v: %v", offered, err)
	}

	// One that is imported while the agent runs, in its place.
	keepFor(t, store, requestName9A, time.Now().Add(time.Hour), card)
	// A file that is not a certificate, and one for no YubiKey, are
	// passed over.
	if err := os.WriteFile(filepath.Join(store, "yubikey-22222222-9A-cert.pub"), []byte("not a certificate\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	keep(t, store, "somebody-elses", time.Time{})
	offered, err = running.List()
	if err != nil || len(offered) != 2 || offered[0].Format != ssh.CertAlgoECDSA256v01 {
		t.Fatalf("with a new certificate it offers %v: %v", offered, err)
	}
	if offered[0].Comment != requestName9A {
		t.Errorf("its comment is %q", offered[0].Comment)
	}
}

func TestTheAgentsSocket(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", "")
	if got := defaultSocket("/home/alice/.local/share/cayk/user"); got != "/home/alice/.local/share/cayk/user/agent.sock" {
		t.Errorf("with no XDG_RUNTIME_DIR it is %s", got)
	}
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/1000")
	if got := defaultSocket("/home/alice/.local/share/cayk/user"); got != "/run/user/1000/cayk/user-agent.sock" {
		t.Errorf("with XDG_RUNTIME_DIR it is %s", got)
	}

	// The socket is its owner's alone, and gone once the agent
	// stops.
	store := t.TempDir()
	running := startAgent(t, nil, rightPIN, store)
	fields := strings.Fields(running.out.String())
	socket := fields[len(fields)-1]
	info, err := os.Stat(socket)
	if err != nil || info.Mode().Perm() != 0o600 || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("the socket is %v: %v", info, err)
	}
	running.stop()
	if _, err := os.Stat(socket); !errors.Is(err, os.ErrNotExist) {
		t.Error("the socket was left behind")
	}
}
