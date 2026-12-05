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
	// events are what the agent asked and showed whoever uses it,
	// in order.
	events events
	// refusing are what refuses the signature a notice was shown
	// for, one for each notice.
	refusing chan func()
}

type events struct {
	mutex  sync.Mutex
	events []string
}

func (events *events) add(event string) {
	events.mutex.Lock()
	defer events.mutex.Unlock()
	events.events = append(events.events, event)
}

// peek is what happened since take was last called.
func (events *events) peek() string {
	events.mutex.Lock()
	defer events.mutex.Unlock()
	return strings.Join(events.events, ", ")
}

// take is what happened since it was last called.
func (events *events) take() string {
	events.mutex.Lock()
	defer events.mutex.Unlock()
	taken := strings.Join(events.events, ", ")
	events.events = nil
	return taken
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

	// What refuses at a notice is kept for the test that does, and
	// the newest is enough.
	running := &running{refusing: make(chan func(), 16)}
	stopping, stopped := make(chan struct{}), make(chan int, 1)
	program := program{
		out: &running.out,
		err: &running.err,
		openCard: func(serial uint32) (card, uint32, error) {
			if yubiKey == nil || serial != userrequesttest.Serial {
				return nil, 0, errors.New("that YubiKey is not connected")
			}
			yubiKey.opens++
			yubiKey.closed = false
			return yubiKey, userrequesttest.Serial, nil
		},
		// A YubiKey the agent holds is not one to look at, as one
		// program holds a YubiKey at a time.
		eachCard: func(visit func(card card, serial uint32)) []error {
			if yubiKey == nil || (yubiKey.opens > 0 && !yubiKey.isClosed()) {
				return nil
			}
			yubiKey.looks++
			visit(yubiKey, userrequesttest.Serial)
			return nil
		},
		askPIN: func(uint32) (string, error) { return "", errors.New("the agent asked on the terminal") },
		agentPIN: func(uint32) (string, error) {
			running.events.add("PIN")
			return pin, nil
		},
		notify: func(message string, refused func()) func() {
			running.events.add("notice: " + message)
			select {
			case running.refusing <- refused:
			default:
			}
			return func() { running.events.add("notice taken down") }
		},
		now:  time.Now,
		wait: func() { <-stopping },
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
	// The certificate, then its key, and no YubiKey opened to say
	// so.
	if len(offered) != 2 || offered[0].Format != ssh.CertAlgoECDSA384v01 || offered[1].Format != ssh.KeyAlgoECDSA384 {
		t.Fatalf("it offers %v", offered)
	}
	if card.opens != 0 {
		t.Error("the YubiKey was opened to list what is kept")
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
	// The YubiKey is kept between them, so its PIN is asked for
	// once, and not on a terminal.
	if card.opens != 1 || card.prompts != 1 || card.closed {
		t.Errorf("the YubiKey was opened %d times and asked for its PIN %d times, and let go: %v", card.opens, card.prompts, card.closed)
	}
	if !strings.Contains(running.err.String(), "Signing with YubiKey 12345678: touch it if it blinks.") {
		t.Errorf("nothing said a touch may be asked for: %s", running.err.String())
	}
	for _, want := range []string{requestName9A + ": ecdsa-sha2-nistp384 SHA256:", "certificate and key", "IdentityAgent "} {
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
	if len(offered) != 1 || offered[0].Format != ssh.KeyAlgoECDSA256 || card.opens != 0 {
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
	if !strings.Contains(running.out.String(), "key alone, with no certificate yet") {
		t.Errorf("the output does not say there is no certificate: %s", running.out.String())
	}

	// A certificate that is imported while the agent runs is offered
	// from then on, and one for another key is not.
	keepFor(t, store, requestName9A, time.Now().Add(time.Hour), card)
	if offered, err := running.List(); err != nil || len(offered) != 2 || offered[0].Format != ssh.CertAlgoECDSA256v01 {
		t.Errorf("with a certificate it offers %v: %v", offered, err)
	}
	keepKeyAlone(t, store, requestName9A)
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
	if said := strings.Count(running.err.String(), "YubiKey 12345678 is not offered"); said != 1 {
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
	if !strings.Contains(running.err.String(), "Found YubiKey 12345678") {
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

	if !strings.Contains(running.out.String(), requestName9A+": ecdsa-sha2-nistp384 SHA256:") || !strings.Contains(running.out.String(), "key alone, with no certificate yet") {
		t.Errorf("it does not say it offers the YubiKey's key: %s", running.out.String())
	}
}

func TestTheAgentSaysWhenAYubiKeyWaitsForATouch(t *testing.T) {
	store := t.TempDir()
	card := newCard(t, elliptic.P256())
	keepFor(t, store, requestName9A, time.Now().Add(time.Hour), card)
	running := startAgent(t, card, rightPIN, store)
	offered, err := running.List()
	if err != nil || len(offered) == 0 {
		t.Fatalf("it offers %v: %v", offered, err)
	}
	const notice = "notice: Sign with YubiKey 12345678? Touch it to sign, or refuse here."

	// The PIN is asked for before anything says to touch, so that
	// two things are not asked at once.
	if _, err := running.Sign(identity(t, offered[0]), []byte("data")); err != nil {
		t.Fatal(err)
	}
	if happened, want := running.events.take(), "PIN, "+notice+", notice taken down"; happened != want {
		t.Errorf("the first signature: %s, and not %s", happened, want)
	}
	// A YubiKey that is held asks for no PIN.
	if _, err := running.Sign(identity(t, offered[0]), []byte("data")); err != nil {
		t.Fatal(err)
	}
	if happened, want := running.events.take(), notice+", notice taken down"; happened != want {
		t.Errorf("the second signature: %s, and not %s", happened, want)
	}

	// A wrong PIN leaves no notice up.
	running.stop()
	wrong := startAgent(t, card, "000000", store)
	if _, err := wrong.Sign(identity(t, offered[0]), []byte("data")); err == nil {
		t.Fatal("it signed with a wrong PIN")
	}
	if happened, want := wrong.events.take(), "PIN, "+notice+", notice taken down"; happened != want {
		t.Errorf("a wrong PIN: %s, and not %s", happened, want)
	}
}

func TestASignatureIsRefusedAtTheNotice(t *testing.T) {
	store := t.TempDir()
	card := newCard(t, elliptic.P256())
	card.touched = make(chan struct{})
	keepFor(t, store, requestName9A, time.Now().Add(time.Hour), card)
	running := startAgent(t, card, rightPIN, store)
	offered, err := running.List()
	if err != nil || len(offered) == 0 {
		t.Fatalf("it offers %v: %v", offered, err)
	}
	by := identity(t, offered[0])

	// The YubiKey waits for a touch that does not come, and the
	// answer at the notice is no.
	answered := make(chan error, 1)
	go func() {
		_, err := running.Sign(by, []byte("data"))
		answered <- err
	}()
	refuse := <-running.refusing
	refuse()
	select {
	case err := <-answered:
		if err == nil {
			t.Fatal("it signed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the agent waits for the YubiKey still")
	}
	if happened := running.events.take(); !strings.HasSuffix(happened, "notice taken down") {
		t.Errorf("after the refusal: %s", happened)
	}
	if !strings.Contains(running.err.String(), "was refused where it was asked for") {
		t.Errorf("the agent said %q", running.err.String())
	}
	if card.isClosed() {
		t.Error("the YubiKey was let go of while it waits")
	}
	// It is still listed while the YubiKey waits.
	if again, err := running.List(); err != nil || len(again) != len(offered) {
		t.Errorf("while the YubiKey waits it offers %v: %v", again, err)
	}

	// Once the YubiKey waits no more, it is let go of, and the next
	// signature opens it anew and is made.
	close(card.touched)
	if _, err := running.Sign(by, []byte("data")); err != nil {
		t.Fatal(err)
	}
	if card.opens != 2 {
		t.Errorf("the YubiKey was opened %d times", card.opens)
	}
}

func TestTheNoticeIsShownForAYubiKeyThatHasItsPINStill(t *testing.T) {
	store := t.TempDir()
	card := newCard(t, elliptic.P256())
	card.keepsPIN = true
	keepFor(t, store, requestName9A, time.Now().Add(time.Hour), card)
	running := startAgent(t, card, rightPIN, store, "--hold", "0")
	offered, err := running.List()
	if err != nil || len(offered) == 0 {
		t.Fatalf("it offers %v: %v", offered, err)
	}
	by := identity(t, offered[0])
	if _, err := running.Sign(by, []byte("data")); err != nil {
		t.Fatal(err)
	}
	running.events.take()

	// The YubiKey is opened anew, so the PIN is expected, and is
	// not asked for. The touch is waited for all the same.
	card.touched = make(chan struct{})
	answered := make(chan error, 1)
	go func() {
		_, err := running.Sign(by, []byte("data"))
		answered <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for running.events.peek() == "" {
		if time.Now().After(deadline) {
			t.Fatal("no notice was shown")
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(card.touched)
	if err := <-answered; err != nil {
		t.Fatal(err)
	}
	const want = "notice: Sign with YubiKey 12345678? Touch it to sign, or refuse here., notice taken down"
	if happened := running.events.take(); happened != want {
		t.Errorf("the second signature: %s, and not %s", happened, want)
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
	t.Run("after every signature when it holds for no time", func(t *testing.T) {
		store := t.TempDir()
		card := newCard(t, elliptic.P256())
		keepFor(t, store, requestName9A, time.Time{}, card)
		running := startAgent(t, card, rightPIN, store, "--hold", "0")

		sign(t, running)
		if !card.closed {
			t.Error("the YubiKey is still held")
		}
		sign(t, running)

		if card.opens != 2 || card.prompts != 2 {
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
		offered, _ := running.List()

		_, err := running.Sign(identity(t, offered[0]), []byte("data"))

		if err == nil || !strings.Contains(running.err.String(), "another than the one kept for it") {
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
		offered, _ := running.List()

		_, err := running.Sign(identity(t, offered[0]), []byte("data"))

		if err == nil || !strings.Contains(running.err.String(), "is not connected") {
			t.Errorf("it signed, or did not say why not: %v: %s", err, running.err.String())
		}
	})
	t.Run("and what it does not do", func(t *testing.T) {
		running := startAgent(t, nil, rightPIN, t.TempDir())

		if err := running.RemoveAll(); err == nil {
			t.Error("it removed its keys")
		}
		if err := running.Lock([]byte("a passphrase")); err == nil {
			t.Error("it was locked")
		}
	})
}

func TestTheAgentOffersWhatIsKeptWhenItIsAsked(t *testing.T) {
	store := t.TempDir()
	card := newCard(t, elliptic.P256())
	// No YubiKey is connected, so the agent finds none.
	running := startAgent(t, nil, rightPIN, store)

	if offered, err := running.List(); err != nil || len(offered) != 0 {
		t.Fatalf("with nothing kept it offers %v: %v", offered, err)
	}
	if !strings.Contains(running.out.String(), "None yet") {
		t.Errorf("it did not say it holds nothing: %s", running.out.String())
	}

	// A certificate that has expired: its key is offered alone.
	keepFor(t, store, requestName9A, time.Now().Add(-time.Hour), card)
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
