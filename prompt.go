package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/term"
)

// Prompter asks the user for input. Prompts go to the terminal, not stdout,
// so 'siren secrets get NAME | cmd' still works.
type Prompter interface {
	Password(prompt string) (string, error)
	Choose(title string, options []string) (int, error)
}

type ttyPrompter struct{}

var errNoTTY = errors.New("no terminal available for prompts (in scripts, run 'siren unlock RECIPIENT' first and pass -p/-c)")

func openTTY() (*os.File, error) {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errNoTTY
	}
	return f, nil
}

func (ttyPrompter) Password(prompt string) (string, error) {
	tty, err := openTTY()
	if err != nil {
		return "", err
	}
	defer tty.Close()
	fmt.Fprint(tty, prompt)
	b, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(tty)
	return string(b), err
}

func (ttyPrompter) Choose(title string, options []string) (int, error) {
	tty, err := openTTY()
	if err != nil {
		return -1, err
	}
	defer tty.Close()
	fmt.Fprintln(tty, title)
	for i, o := range options {
		fmt.Fprintf(tty, "  %2d) %s\n", i+1, o)
	}
	rd := bufio.NewReader(tty)
	for range 3 {
		fmt.Fprintf(tty, "choose 1-%d: ", len(options))
		line, err := rd.ReadString('\n')
		if n, convErr := strconv.Atoi(strings.TrimSpace(line)); convErr == nil && n >= 1 && n <= len(options) {
			return n - 1, nil
		}
		if err != nil {
			return -1, err
		}
		fmt.Fprintln(tty, "invalid choice")
	}
	return -1, errors.New("no valid choice made")
}
