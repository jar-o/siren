package main

// Session password cache.
//
// ~/.siren/sessions/<sid> holds a random pad (hex). The shell environment holds
// cached_<sid>_<recipient> = hex(password, NUL-padded on the right, XOR keystream).
// Neither half alone reveals the password: the env var is inherited by child
// processes, while the pad file is only readable by the user.
//
// The keystream is derived from the pad per recipient (SHA-512 of pad,
// recipient, counter) rather than using the pad directly, so two cached
// passwords in one session are never XOR'd against the same bytes.

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const padSize = 128

func (a *App) sessionsDir() string       { return filepath.Join(a.Home, "sessions") }
func (a *App) padPath(sid string) string { return filepath.Join(a.sessionsDir(), sid) }

func cacheVarName(sid, recipient string) string { return "cached_" + sid + "_" + recipient }

// sessionID returns the current shell's session id, or "" if there is none.
func (a *App) sessionID() string {
	sid := a.Env("SIREN_SESSION")
	if sessionIDRe.MatchString(sid) {
		return sid
	}
	return ""
}

func (a *App) readPad(sid string) ([]byte, error) {
	b, err := os.ReadFile(a.padPath(sid))
	if err != nil {
		return nil, err
	}
	pad, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(pad) != padSize {
		return nil, fmt.Errorf("session file %s is corrupted", a.padPath(sid))
	}
	return pad, nil
}

func (a *App) ensurePad(sid string) ([]byte, error) {
	pad, err := a.readPad(sid)
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		return pad, err
	}
	if err := a.ensureHome(); err != nil {
		return nil, err
	}
	pad = make([]byte, padSize)
	if _, err := rand.Read(pad); err != nil {
		return nil, err
	}
	if err := writeFileExcl(a.padPath(sid), []byte(hex.EncodeToString(pad)+"\n"), 0o600); err != nil {
		return nil, err
	}
	return pad, nil
}

func keystream(pad []byte, recipient string) []byte {
	out := make([]byte, 0, padSize+sha512.Size)
	for ctr := byte(0); len(out) < padSize; ctr++ {
		h := sha512.New()
		h.Write(pad)
		h.Write([]byte{0})
		h.Write([]byte(recipient))
		h.Write([]byte{0, ctr})
		out = h.Sum(out)
	}
	return out[:padSize]
}

func obfuscate(pad []byte, recipient, password string) (string, error) {
	if len(password) > padSize || strings.ContainsRune(password, 0) {
		return "", errors.New("password cannot be cached (too long or contains NUL)")
	}
	buf := make([]byte, padSize)
	copy(buf, password)
	ks := keystream(pad, recipient)
	for i := range buf {
		buf[i] ^= ks[i]
	}
	return hex.EncodeToString(buf), nil
}

func deobfuscate(pad []byte, recipient, value string) (string, error) {
	buf, err := hex.DecodeString(value)
	if err != nil || len(buf) != padSize {
		return "", errors.New("malformed cached value")
	}
	ks := keystream(pad, recipient)
	for i := range buf {
		buf[i] ^= ks[i]
	}
	return string(bytes.TrimRight(buf, "\x00")), nil
}

// cachedPassword returns the password cached for recipient in this session, if any.
func (a *App) cachedPassword(recipient string) string {
	sid := a.sessionID()
	if sid == "" {
		return ""
	}
	v := a.Env(cacheVarName(sid, recipient))
	if v == "" {
		return ""
	}
	pad, err := a.readPad(sid)
	if err != nil {
		return ""
	}
	pw, err := deobfuscate(pad, recipient, v)
	if err != nil {
		return ""
	}
	return pw
}

// cachePassword exports cached_<sid>_<recipient> to the calling shell. explicit
// is true for 'siren unlock', which may print exports to stdout for eval.
func (a *App) cachePassword(recipient, password string, explicit bool) error {
	if a.Env("SIREN_EXPORT_FILE") == "" && !explicit {
		a.cacheHint()
		return nil
	}
	var lines []string
	sid := a.sessionID()
	if sid == "" {
		var err error
		if sid, err = randomHex(8); err != nil {
			return err
		}
		lines = append(lines, "export SIREN_SESSION="+sid)
	}
	pad, err := a.ensurePad(sid)
	if err != nil {
		return err
	}
	val, err := obfuscate(pad, recipient, password)
	if err != nil {
		return err
	}
	lines = append(lines, "export "+cacheVarName(sid, recipient)+"="+val)
	return a.emit(lines)
}

// emit hands shell statements to the shell function (via SIREN_EXPORT_FILE) or
// prints them for eval.
func (a *App) emit(lines []string) error {
	text := strings.Join(lines, "\n") + "\n"
	if path := a.Env("SIREN_EXPORT_FILE"); path != "" {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			return fmt.Errorf("cannot write SIREN_EXPORT_FILE: %w", err)
		}
		defer f.Close()
		_, err = f.WriteString(text)
		return err
	}
	_, err := fmt.Fprint(a.Stdout, text)
	return err
}

func (a *App) cacheHint() {
	if a.hinted {
		return
	}
	a.hinted = true
	fmt.Fprintln(a.Stderr, `tip: to cache unlocked passwords for this shell, add  eval "$(siren shell-init)"  to your shell rc file`)
}

const shellFunc = `# siren shell integration: lets siren cache unlocked passwords in this shell.
siren() {
  local __siren_x __siren_rc
  __siren_x="$(mktemp "${TMPDIR:-/tmp}/siren.XXXXXXXX")" || return 1
  SIREN_EXPORT_FILE="$__siren_x" %s "$@"
  __siren_rc=$?
  [ -s "$__siren_x" ] && . "$__siren_x"
  rm -f "$__siren_x"
  return $__siren_rc
}
`

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
