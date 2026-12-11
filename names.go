package main

import (
	"fmt"
	"regexp"
	"strings"
)

const (
	notePrefix       = "Siren: "
	maxSecretNameLen = 128
)

var (
	// Opinionated subset of Doppler's rules: upper case, digits, underscores, starts with a letter.
	secretNameRe    = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	nonSecretNameRe = regexp.MustCompile(`[^A-Z0-9]+`)
	// Recipient names end up in env var names (cached_<sid>_<recipient>) and file names.
	recipientNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	sessionIDRe     = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

// Names the Doppler CLI flags as dangerous to inject into a process environment.
var dangerousNames = map[string]bool{
	"PROMPT_COMMAND": true, "LD_PRELOAD": true, "LD_LIBRARY_PATH": true, "WINDIR": true,
	"USERPROFILE": true, "DYLD_INSERT_LIBRARIES": true, "PERL5OPT": true, "PYTHONWARNINGS": true,
	"BROWSER": true, "HOSTNAME": true, "PHPRC": true, "NODE_VERSION": true, "NODE_OPTIONS": true,
}

func validateSecretName(name string) error {
	if len(name) > maxSecretNameLen {
		return fmt.Errorf("secret name %q is longer than %d characters", name, maxSecretNameLen)
	}
	if !secretNameRe.MatchString(name) {
		msg := fmt.Sprintf("invalid secret name %q: use upper-case letters, digits and underscores, starting with a letter", name)
		if s := suggestSecretName(name); s != "" {
			msg += fmt.Sprintf(" (did you mean %s?)", s)
		}
		return fmt.Errorf("%s", msg)
	}
	if strings.HasPrefix(name, "DOPPLER_") {
		return fmt.Errorf("secret names starting with DOPPLER_ are reserved by Doppler")
	}
	if dangerousNames[name] {
		return fmt.Errorf("%s is unsafe to inject into a process environment; pick another name", name)
	}
	return nil
}

func suggestSecretName(s string) string {
	out := strings.Trim(nonSecretNameRe.ReplaceAllString(strings.ToUpper(s), "_"), "_")
	if !secretNameRe.MatchString(out) || out == s {
		return ""
	}
	return out
}

func validateRecipientName(name string) error {
	if !recipientNameRe.MatchString(name) {
		return fmt.Errorf("invalid recipient name %q: use 1-32 lower-case letters, digits and underscores, starting with a letter", name)
	}
	return nil
}

func sirenNote(recipient string) string { return notePrefix + recipient }

// parseSirenNote returns the recipient named in a "Siren: <recipient>" note.
func parseSirenNote(note string) (string, bool) {
	note = strings.TrimSpace(note)
	if !strings.HasPrefix(note, notePrefix) {
		return "", false
	}
	r := strings.TrimSpace(strings.TrimPrefix(note, notePrefix))
	if !recipientNameRe.MatchString(r) {
		return "", false
	}
	return r, true
}
