// Package cli is what cayk ca and cayk host share of reading a command
// line and ending with a status.
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
)

// A usageError is a command line that can't be acted on.
type usageError struct{ error }

// Usagef is an error that says a command line can't be acted on.
func Usagef(format string, values ...any) error {
	return usageError{fmt.Errorf(format, values...)}
}

// What help is filled to, for a terminal of 80 columns.
const fillColumn = 72

// fill breaks text into lines that start with indent and end by
// fillColumn, where words allow.
func fill(text, indent string) string {
	var filled strings.Builder
	line := indent
	for _, word := range strings.Fields(text) {
		if line != indent && len(line)+1+len(word) > fillColumn {
			filled.WriteString(line + "\n")
			line = indent
		}
		if line != indent {
			line += " "
		}
		line += word
	}
	return filled.String() + line + "\n"
}

// Flags are the options of one command of a program, as "request" is of
// "cayk host". arguments says what the command takes, for its usage,
// which lists each option as it is written, a word with two dashes and
// a letter with one, and what it means, filled.
func Flags(err io.Writer, program, command, arguments string) *flag.FlagSet {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(err)
	flags.Usage = func() {
		fmt.Fprint(err, fill(fmt.Sprintf("usage: %s %s %s", program, command, arguments), ""))
		flags.VisitAll(func(option *flag.Flag) {
			value, meaning := flag.UnquoteUsage(option)
			name := "--" + option.Name
			if len(option.Name) == 1 {
				name = "-" + option.Name
			}
			if value != "" {
				name += " " + value
			}
			// Some options say what they are without one, in
			// words of their own.
			if option.DefValue != "" && option.DefValue != "false" && option.DefValue != "0" && !strings.Contains(meaning, "(default") {
				meaning += fmt.Sprintf(" (default: %s)", option.DefValue)
			}
			fmt.Fprintf(err, "  %s\n%s", name, fill(meaning, "      "))
		})
	}
	return flags
}

// Parse reads a command's options, and checks that as many arguments
// follow them as it takes, which what describes. A count below zero is
// any number.
func Parse(flags *flag.FlagSet, arguments []string, count int, what string) error {
	if err := flags.Parse(arguments); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usageError{err}
	}
	if count >= 0 && flags.NArg() != count {
		flags.Usage()
		return Usagef("%s takes %s, after its options", flags.Name(), what)
	}
	return nil
}

// Status says what went wrong with a command, if anything did, and
// gives the status to exit with: 2 for a command line that can't be
// acted on, and 1 for anything else.
func Status(out io.Writer, program string, err error) int {
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return 0
	case errors.As(err, new(usageError)):
		fmt.Fprintf(out, "%s: %v\n", program, err)
		return 2
	default:
		fmt.Fprintf(out, "%s: %v\n", program, err)
		return 1
	}
}
