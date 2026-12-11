// Command siren stores client-side, post-quantum age-encrypted secrets in Doppler.
//
// Secrets are encrypted locally to an age ML-KEM-768 + X25519 hybrid recipient
// key and only the ciphertext is sent to Doppler. The recipient's name is kept
// in the Doppler secret note as "Siren: <recipient>".
package main

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/term"
)

const version = "0.1.0"

func main() {
	app, err := newDefaultApp()
	if err == nil {
		err = app.Run(os.Args[1:])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "siren:", err)
		os.Exit(1)
	}
}

func newDefaultApp() (*App, error) {
	home := os.Getenv("SIREN_HOME")
	if home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("cannot find home directory: %w", err)
		}
		home = filepath.Join(h, ".siren")
	}
	return &App{
		Home:        home,
		Env:         os.Getenv,
		Stdin:       os.Stdin,
		Stdout:      os.Stdout,
		Stderr:      os.Stderr,
		StdoutIsTTY: term.IsTerminal(int(os.Stdout.Fd())),
		Prompt:      ttyPrompter{},
		HTTP:        &http.Client{Timeout: 20 * time.Second},
		ScryptLogN:  18,
	}, nil
}
