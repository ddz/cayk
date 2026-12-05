package pivkey

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

// An agent is not the program whose terminal its user is at, and may
// have no terminal at all. So it asks as OpenSSH's own agent does, with
// a program that $SSH_ASKPASS names, which asks wherever the user is:
// in a window, most often.
//
// The program is run with one argument, what to ask. It prints the
// answer, which ends at the end of the first line, and exits with
// status 0. Any other status is no answer. $SSH_ASKPASS_PROMPT tells it
// what kind of question it is: not set, for one with an answer to
// enter, or "none", for a notice with nothing to answer, which is shown
// until the program is stopped. OpenSSH has a third, "confirm", for a
// yes or a no, which nothing here asks.
//
// $SSH_ASKPASS_REQUIRE says when the program is used. "never" is not at
// all: the agent asks on its own terminal. "force" is always, with the
// ssh-askpass that is found in $PATH when $SSH_ASKPASS names none.
// Otherwise the program $SSH_ASKPASS names is used when it names one,
// and the terminal when it does not.
//
// OpenSSH uses the program only when $DISPLAY or $WAYLAND_DISPLAY is
// set, unless it is forced. That is not asked here, since a Mac sets
// neither: naming a program is enough. A display does count when there
// is neither a program named nor a terminal, and then ssh-askpass is
// tried, as OpenSSH's agent would.

const (
	askpassVariable = "SSH_ASKPASS"
	requireVariable = "SSH_ASKPASS_REQUIRE"
	promptVariable  = "SSH_ASKPASS_PROMPT"
	// What is run when the program is to be used and none is named.
	defaultAskpass = "ssh-askpass"
)

// askpass is the program that asks, or "" when the terminal does.
func askpass() string {
	named := os.Getenv(askpassVariable)
	switch strings.ToLower(os.Getenv(requireVariable)) {
	case "never":
		return ""
	case "force":
		if named == "" {
			return defaultAskpass
		}
	}
	return named
}

// hasDisplay says whether there is a display for a program to ask on,
// by what OpenSSH goes by.
func hasDisplay() bool {
	return os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""
}

// command is the program, run to ask or to say one thing. kind is what
// $SSH_ASKPASS_PROMPT is for it, and "" is not set: one that this
// program was started with is another question's.
func command(program, message, kind string) *exec.Cmd {
	command := exec.Command(program, message)
	for _, variable := range os.Environ() {
		if !strings.HasPrefix(variable, promptVariable+"=") {
			command.Env = append(command.Env, variable)
		}
	}
	if kind != "" {
		command.Env = append(command.Env, promptVariable+"="+kind)
	}
	// What the program has to say for itself is said with what the
	// agent says.
	command.Stderr = os.Stderr
	return command
}

// AskPINUnattended asks for the PIN as an agent does: with the program
// $SSH_ASKPASS names, and on the terminal when there is no such
// program, or $SSH_ASKPASS_REQUIRE is never.
func AskPINUnattended(serial uint32) (string, error) {
	program := askpass()
	if program == "" {
		pin, err := AskPIN(serial)
		if err == nil || !errors.Is(err, errNoTerminal) {
			return pin, err
		}
		if strings.EqualFold(os.Getenv(requireVariable), "never") {
			return "", fmt.Errorf("%v, and $%s is never, so no program asks for it either", err, requireVariable)
		}
		if !hasDisplay() {
			return "", fmt.Errorf("%v, and $%s names no program to ask with", err, askpassVariable)
		}
		program = defaultAskpass
	}
	answer, err := command(program, fmt.Sprintf("PIN for YubiKey %d: ", serial), "").Output()
	if err != nil {
		var status *exec.ExitError
		if errors.As(err, &status) {
			return "", fmt.Errorf("no PIN was entered: %s, which $%s has ask for it, was dismissed or could not ask (%v)", program, askpassVariable, err)
		}
		return "", fmt.Errorf("%s, which $%s has ask for the PIN, can't be run: %v", program, askpassVariable, err)
	}
	// The answer is the first line, as OpenSSH takes it.
	pin, _, _ := strings.Cut(string(answer), "\n")
	pin, _, _ = strings.Cut(pin, "\r")
	// An empty PIN would still cost one of the tries.
	if pin == "" {
		return "", errors.New("no PIN was entered")
	}
	return pin, nil
}

// Notify has the program show a notice with nothing to answer, a
// YubiKey waiting for a touch being one, and returns what takes the
// notice down. With no program, there is no notice, and nothing to take
// down: what the agent prints says as much on its terminal.
func Notify(message string) (stop func()) {
	program := askpass()
	if program == "" {
		return func() {}
	}
	notice := command(program, message, "none")
	if err := notice.Start(); err != nil {
		return func() {}
	}
	return func() {
		// The program has gone already if whoever read the notice
		// dismissed it.
		notice.Process.Signal(syscall.SIGTERM)
		notice.Wait()
	}
}
