// Package sshagent is what cayk host agent and cayk user agent share of
// being an SSH agent: the socket, and answering on it.
package sshagent

import (
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/crypto/ssh/agent"
)

// Listen makes an agent's socket at path, which only its owner connects
// to. The folder is made with the given mode if it is not there. A
// socket that was left there by an agent that is gone is replaced.
func Listen(path string, folderMode fs.FileMode) (net.Listener, error) {
	// A longer path fails with an error that does not say why.
	if longest := len(syscall.RawSockaddrUnix{}.Path) - 1; len(path) > longest {
		return nil, fmt.Errorf("a socket's path is at most %d bytes here, and this is %d: name a shorter one", longest, len(path))
	}
	if err := os.MkdirAll(filepath.Dir(path), folderMode); err != nil {
		return nil, err
	}
	if info, err := os.Stat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s is there already, and is not a socket", path)
		}
		if answering, err := net.Dial("unix", path); err == nil {
			answering.Close()
			return nil, fmt.Errorf("another agent is answering on %s", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		listener.Close()
		return nil, err
	}
	return listener, nil
}

// Serve answers every connection to listener as keys, until the
// listener is closed.
func Serve(listener net.Listener, keys agent.Agent) {
	for {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer connection.Close()
			agent.ServeAgent(keys, connection)
		}()
	}
}
