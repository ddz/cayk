package host

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2/transport"
	"golang.org/x/crypto/ssh"

	"github.com/ddz/cayk/internal/hostrequest"
	"github.com/ddz/cayk/internal/tpmattest"
)

// shortFolder is a folder whose path is short enough for a socket's,
// which a test's own folder is not.
func shortFolder(t *testing.T) string {
	t.Helper()
	folder, err := os.MkdirTemp("", "cayk")
	check(t, err)
	t.Cleanup(func() { os.RemoveAll(folder) })
	return folder
}

// A synced buffer is one that sshd writes to while a test reads it.
// os/exec copies what a command prints in a goroutine of its own, for
// as long as the command runs.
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

// A running agent is cayk host agent on a host, from when it answers
// until it is stopped.
type running struct {
	out, err bytes.Buffer
	stop     chan struct{}
	ended    chan int
}

// start runs cayk host agent in a folder, and returns once it has
// written what sshd reads there. A test that expects it to end instead
// reads its status from ended.
func (host *host) start(runtime string) *running {
	host.t.Helper()
	agent := &running{stop: make(chan struct{}), ended: make(chan int, 1)}
	program := program{
		out:     &agent.out,
		err:     &agent.err,
		openTPM: func() (transport.TPMCloser, error) { return kept{host.tpm}, nil },
		wait:    func() { <-agent.stop },
	}
	directives := filepath.Join(runtime, directivesName)
	os.Remove(directives)
	go func() { agent.ended <- program.run([]string{"agent", "--store", host.data, "--directory", runtime}) }()
	for attempt := 0; ; attempt++ {
		if _, err := os.Stat(directives); err == nil {
			return agent
		}
		select {
		case status := <-agent.ended:
			agent.ended <- status
			return agent
		case <-time.After(10 * time.Millisecond):
		}
		if attempt == 500 {
			host.t.Fatalf("the agent never wrote %s: %s", directives, agent.err.String())
		}
	}
}

// end stops the agent, which is to end well.
func (host *host) end(agent *running) {
	host.t.Helper()
	close(agent.stop)
	if status := <-agent.ended; status != 0 {
		host.t.Errorf("agent ended with %d: %s", status, agent.err.String())
	}
	host.nothingLoaded("agent")
}

func TestAgentWritesWhatSSHDReads(t *testing.T) {
	host := newHostWithKey(t)
	host.store(tpmattest.ECCEndorsement.Certificate, host.certifyEndorsement(tpmattest.ECCEndorsement))
	runtime := shortFolder(t)
	socket := filepath.Join(runtime, socketName)
	publicKeyFile := filepath.Join(runtime, publicKeyName)
	certificateFile := filepath.Join(runtime, hostCertificateName)
	// configure starts the agent and returns the directives it wrote.
	configure := func() (string, *running) {
		t.Helper()
		agent := host.start(runtime)
		written, err := os.ReadFile(filepath.Join(runtime, directivesName))
		check(t, err)
		host.end(agent)
		return string(written), agent
	}

	// Before there is a certificate, sshd is given the key alone.
	directives, without := configure()
	for _, want := range []string{"Store: " + host.data + "\n", "Key: " + host.hostKey.Type() + " " + ssh.FingerprintSHA256(host.hostKey) + "\n", "Socket: " + socket + "\n", "Configuration: " + filepath.Join(runtime, directivesName) + "\n"} {
		if !strings.Contains(without.out.String(), want) {
			t.Errorf("the agent printed %q, which lacks %q", without.out.String(), want)
		}
	}
	for _, want := range []string{"HostKey " + publicKeyFile + "\n", "HostKeyAgent " + socket + "\n", "# No certificate has been imported"} {
		if !strings.Contains(directives, want) {
			t.Errorf("the agent wrote %q, which lacks %q", directives, want)
		}
	}
	if strings.Contains(directives, "HostCertificate") {
		t.Errorf("the agent names a certificate there is none of: %q", directives)
	}
	saved, err := os.ReadFile(publicKeyFile)
	check(t, err)
	if !bytes.Equal(saved, ssh.MarshalAuthorizedKey(host.hostKey)) {
		t.Errorf("the public key that was saved is %q", saved)
	}

	authority := newAuthority(t, host.maker)
	location := host.request()
	certificate := authority.certificate(host.hostKey, ssh.HostCert)
	if status := host.run("import", authority.wrapFor(location, certificate)); status != 0 {
		t.Fatalf("import ended with %d: %s", status, host.err.String())
	}
	directives, with := configure()
	if !strings.Contains(directives, "HostCertificate "+certificateFile+"\n") {
		t.Errorf("the agent wrote %q, which names no certificate", directives)
	}
	if !strings.Contains(with.out.String(), "Certificate: "+testHostName+", serial ") {
		t.Errorf("the agent printed %q, which says nothing of the certificate", with.out.String())
	}
	saved, err = os.ReadFile(certificateFile)
	check(t, err)
	if !bytes.Equal(saved, certificate) {
		t.Error("the certificate that was saved is not the one the authority signed")
	}

	// A certificate that has expired since it was imported is not
	// offered, nor left where the last start put it, and sshd is
	// still given the key.
	expired := &ssh.Certificate{
		Key:             host.hostKey,
		CertType:        ssh.HostCert,
		KeyId:           testHostName,
		ValidPrincipals: []string{testHostName},
		ValidAfter:      uint64(time.Now().Add(-2 * time.Hour).Unix()),
		ValidBefore:     uint64(time.Now().Add(-time.Hour).Unix()),
	}
	check(t, expired.SignCert(rand.Reader, authority.signer))
	request, err := hostrequest.Read(location)
	check(t, err)
	facts, err := authority.verify(request)
	check(t, err)
	wrapped, err := hostrequest.Wrap(request, facts, ssh.MarshalAuthorizedKey(expired), rand.Reader)
	check(t, err)
	check(t, (&store{host.data}).saveCertificate(wrapped))
	directives, agent := configure()
	if strings.Contains(directives, "HostCertificate") || !strings.Contains(directives, "# The certificate that was imported is not offered") || !strings.Contains(directives, "HostKey ") {
		t.Errorf("the agent with an expired certificate wrote %q", directives)
	}
	if strings.Contains(agent.out.String(), "Certificate:") {
		t.Errorf("the agent with an expired certificate printed %q", agent.out.String())
	}
	if !strings.Contains(agent.err.String(), "cayk host: certificate not offered: ") || !strings.Contains(agent.err.String(), "expired") {
		t.Errorf("the agent with an expired certificate said %q", agent.err.String())
	}
	if _, err := os.Stat(certificateFile); err == nil {
		t.Error("the certificate of the last start was left for sshd")
	}

	// A path with a space in it is quoted, and one sshd could not
	// be given is refused.
	spaced := filepath.Join(runtime, "run time")
	agent = host.start(spaced)
	written, err := os.ReadFile(filepath.Join(spaced, directivesName))
	check(t, err)
	host.end(agent)
	if !strings.Contains(string(written), `HostKey "`+filepath.Join(spaced, publicKeyName)+`"`+"\n") {
		t.Errorf("the agent with a space in its folder wrote %q", written)
	}
	if status := host.run("agent", "--directory", "a\nPermitRootLogin yes"); status != 2 {
		t.Errorf("agent with a line break in its folder ended with %d", status)
	}
}

// sshd itself, configured with nothing but what the agent writes,
// offers the host certificate and proves it holds the key by a
// signature the agent has the TPM make.
func TestSSHDOffersTheCertificateThroughTheAgent(t *testing.T) {
	sshd, err := exec.LookPath("sshd")
	if err != nil {
		t.Skip("there is no sshd on the path")
	}
	host := newHostWithKey(t)
	host.store(tpmattest.ECCEndorsement.Certificate, host.certifyEndorsement(tpmattest.ECCEndorsement))
	authority := newAuthority(t, host.maker)
	certificate := authority.certificate(host.hostKey, ssh.HostCert)
	if status := host.run("import", authority.wrapFor(host.request(), certificate)); status != 0 {
		t.Fatalf("import ended with %d: %s", status, host.err.String())
	}

	// The agent, which holds the TPM for as long as sshd runs.
	runtime := shortFolder(t)
	agent := host.start(runtime)
	defer host.end(agent)
	included := filepath.Join(runtime, directivesName)

	// A port nobody has, for a moment at least.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	address := listener.Addr().String()
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()

	// sshd is told where to listen and to include the directives,
	// and of no host key of its own.
	configuration := filepath.Join(runtime, "sshd_config")
	check(t, os.WriteFile(configuration, []byte(fmt.Sprintf("ListenAddress 127.0.0.1\nPort %d\nPidFile none\nUsePAM no\nInclude %s\n", port, included)), 0o600))
	var log synced
	daemon := exec.Command(sshd, "-D", "-e", "-f", configuration)
	daemon.Stdout, daemon.Stderr = &log, &log
	check(t, daemon.Start())
	exited := make(chan error, 1)
	go func() { exited <- daemon.Wait() }()
	defer func() {
		daemon.Process.Kill()
		<-exited
	}()

	// The client asks for a certificate, and takes only this
	// authority's. It has no way to sign in, which comes after the
	// host has shown its key.
	var offered ssh.PublicKey
	checker := &ssh.CertChecker{
		IsHostAuthority: func(key ssh.PublicKey, _ string) bool {
			return bytes.Equal(key.Marshal(), authority.signer.PublicKey().Marshal())
		},
	}
	client := &ssh.ClientConfig{
		User:              "nobody",
		HostKeyAlgorithms: []string{ssh.CertAlgoECDSA384v01},
		HostKeyCallback: func(_ string, remote net.Addr, key ssh.PublicKey) error {
			offered = key
			return checker.CheckHostKey(net.JoinHostPort(testHostName, fmt.Sprint(port)), remote, key)
		},
		Timeout: 5 * time.Second,
	}
	for attempt := 0; ; attempt++ {
		connection, err := ssh.Dial("tcp", address, client)
		// On a Mac, sshd puts each connection in a sandbox, which
		// it can't do from inside the one Nix builds in.
		if strings.Contains(log.String(), "sandbox initialization failed") {
			t.Skip("sshd can't make its sandbox inside the one this test runs in")
		}
		if err == nil {
			connection.Close()
			t.Fatal("sshd let a client in that can't sign in")
		}
		if offered != nil {
			// The key exchange was done, so the signature
			// verified, and the callback took the
			// certificate, if what failed is signing in.
			if !strings.Contains(err.Error(), "unable to authenticate") {
				t.Fatalf("the client refused the host: %v\n%s", err, log.String())
			}
			break
		}
		select {
		case <-exited:
			t.Fatalf("sshd ended: %s", log.String())
		case <-time.After(50 * time.Millisecond):
		}
		if attempt == 100 {
			t.Fatalf("sshd never answered: %v\n%s", err, log.String())
		}
	}
	// sshd has nothing to say against the files it was given.
	for _, complaint := range []string{"UNPROTECTED", "Unable to load host key", "ignored"} {
		if strings.Contains(log.String(), complaint) {
			t.Errorf("sshd said:\n%s", log.String())
			break
		}
	}
	if !bytes.Equal(offered.Marshal(), mustParse(t, certificate).Marshal()) {
		t.Errorf("sshd offered %s, not the certificate the authority signed", offered.Type())
	}
}

func mustParse(t *testing.T, line []byte) ssh.PublicKey {
	t.Helper()
	key, _, _, _, err := ssh.ParseAuthorizedKey(line)
	check(t, err)
	return key
}
