package pivkey

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// program writes a shell script for $SSH_ASKPASS to name, which
// records what it was asked and how in a file beside it, and then does
// what the rest of the script says.
func program(t *testing.T, rest string) (path, record string) {
	t.Helper()
	folder := t.TempDir()
	path, record = filepath.Join(folder, "askpass"), filepath.Join(folder, "asked")
	script := "#!/bin/sh\nprintf '%s|%s' \"$1\" \"${SSH_ASKPASS_PROMPT-not set}\" > '" + record + "'\n" + rest + "\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return path, record
}

// noTerminal is whether this test has no terminal, as in nix build.
func noTerminal() bool {
	terminal, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return true
	}
	terminal.Close()
	return false
}

func environment(t *testing.T, askpass, require string) {
	t.Helper()
	t.Setenv("SSH_ASKPASS", askpass)
	t.Setenv("SSH_ASKPASS_REQUIRE", require)
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "")
}

func TestThePINIsAskedForWithAskpass(t *testing.T) {
	path, record := program(t, `printf '246810\r\nand more\n'`)
	for _, require := range []string{"", "prefer", "force", "FORCE"} {
		environment(t, path, require)
		// A hint this program was started with is not this question's.
		t.Setenv("SSH_ASKPASS_PROMPT", "confirm")
		pin, err := AskPINUnattended(12345678)
		if err != nil {
			t.Fatalf("with SSH_ASKPASS_REQUIRE=%q: %v", require, err)
		}
		// The answer is the first line.
		if pin != "246810" {
			t.Errorf("with SSH_ASKPASS_REQUIRE=%q the PIN is %q", require, pin)
		}
		asked, _ := os.ReadFile(record)
		if string(asked) != "PIN for YubiKey 12345678: |not set" {
			t.Errorf("with SSH_ASKPASS_REQUIRE=%q it was asked %q", require, asked)
		}
	}
}

func TestAnAskpassThatGivesNoPIN(t *testing.T) {
	for name, test := range map[string]struct{ script, want string }{
		"dismissed":       {"exit 1", "was dismissed or could not ask"},
		"an empty answer": {"echo", "no PIN was entered"},
	} {
		t.Run(name, func(t *testing.T) {
			path, _ := program(t, test.script)
			environment(t, path, "")
			if pin, err := AskPINUnattended(1); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("it gave %q and said %v", pin, err)
			}
		})
	}
	t.Run("no such program", func(t *testing.T) {
		environment(t, filepath.Join(t.TempDir(), "none"), "")
		if _, err := AskPINUnattended(1); err == nil || !strings.Contains(err.Error(), "can't be run") {
			t.Errorf("it said %v", err)
		}
	})
	t.Run("forced, with none named", func(t *testing.T) {
		environment(t, "", "force")
		t.Setenv("PATH", t.TempDir())
		if _, err := AskPINUnattended(1); err == nil || !strings.Contains(err.Error(), "ssh-askpass") {
			t.Errorf("it said %v", err)
		}
	})
}

func TestAskpassIsNotUsedWhenItIsNeverTo(t *testing.T) {
	if !noTerminal() {
		t.Skip("there is a terminal, which would be asked for a PIN")
	}
	path, record := program(t, "echo 246810")
	environment(t, path, "never")
	if _, err := AskPINUnattended(1); err == nil || !strings.Contains(err.Error(), "SSH_ASKPASS_REQUIRE is never") {
		t.Errorf("it said %v", err)
	}
	if _, err := os.Stat(record); err == nil {
		t.Error("the program was run")
	}
	if stop := Notify("a notice", nil); stop == nil {
		t.Error("there is nothing to call")
	} else {
		stop()
	}
	if _, err := os.Stat(record); err == nil {
		t.Error("the program was run for a notice")
	}

	// With no program named either, and no display for one.
	environment(t, "", "")
	if _, err := AskPINUnattended(1); err == nil || !strings.Contains(err.Error(), "$SSH_ASKPASS names no program") {
		t.Errorf("it said %v", err)
	}
}

func TestANoticeIsShownUntilItIsTakenDown(t *testing.T) {
	path, record := program(t, "exec sleep 60")
	environment(t, path, "")
	started := time.Now()
	stop := Notify("Touch YubiKey 1", func() { t.Error("a notice that was taken down was taken as refused") })
	deadline := time.Now().Add(5 * time.Second)
	for {
		asked, _ := os.ReadFile(record)
		if string(asked) == "Touch YubiKey 1|confirm" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the program was told %q", asked)
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop()
	if time.Since(started) > 30*time.Second {
		t.Error("the notice was not taken down until it ended by itself")
	}

	// One that was dismissed already, and a program that is not there.
	gone, _ := program(t, "exit 0")
	environment(t, gone, "")
	Notify("a notice", nil)()
	environment(t, filepath.Join(t.TempDir(), "none"), "")
	Notify("a notice", nil)()
}

func TestANoticeIsWhereASignatureIsRefused(t *testing.T) {
	// A no is any status but 0.
	no, _ := program(t, "exit 1")
	environment(t, no, "")
	refused := make(chan bool, 1)
	stop := Notify("Touch YubiKey 1", func() { refused <- true })
	select {
	case <-refused:
	case <-time.After(5 * time.Second):
		t.Error("a no was not taken as a refusal")
	}
	stop()

	// A yes takes the notice down and refuses nothing.
	yes, record := program(t, "exit 0")
	environment(t, yes, "")
	stop = Notify("Touch YubiKey 1", func() { t.Error("a yes was taken as a refusal") })
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(record); err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	stop()
}
