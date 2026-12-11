package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"filippo.io/age"
	"filippo.io/age/armor"
)

const (
	armorHeader       = "-----BEGIN AGE ENCRYPTED FILE-----"
	pqRecipientPrefix = "age1pq1"
	pubSuffix         = ".pub"
	keySuffix         = ".key.age"
	minPasswordLen    = 12
	maxPasswordLen    = padSize
	maxSecretSize     = 64 << 10
)

var (
	errRecipientNotFound = errors.New("recipient not found")
	errWrongPassword     = errors.New("incorrect password")
)

type recipient struct {
	Name        string
	PublicKey   string // age1pq1...
	HasIdentity bool   // the password-protected private key is on this machine
}

func (a *App) recipientsDir() string     { return filepath.Join(a.Home, "recipients") }
func (a *App) pubPath(name string) string { return filepath.Join(a.recipientsDir(), name+pubSuffix) }
func (a *App) keyPath(name string) string { return filepath.Join(a.recipientsDir(), name+keySuffix) }

// hybridRecipient parses a recipient and rejects anything that isn't post-quantum.
func hybridRecipient(s string) (*age.HybridRecipient, error) {
	if !strings.HasPrefix(s, pqRecipientPrefix) {
		return nil, fmt.Errorf("recipient key is not post-quantum (expected %s...); siren only encrypts to ML-KEM-768 + X25519 hybrid keys", pqRecipientPrefix)
	}
	return age.ParseHybridRecipient(s)
}

func (a *App) loadRecipient(name string) (*recipient, error) {
	b, err := os.ReadFile(a.pubPath(name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errRecipientNotFound
	}
	if err != nil {
		return nil, err
	}
	pk := strings.TrimSpace(string(b))
	if _, err := hybridRecipient(pk); err != nil {
		return nil, fmt.Errorf("recipient %s: %w", name, err)
	}
	_, err = os.Stat(a.keyPath(name))
	return &recipient{Name: name, PublicKey: pk, HasIdentity: err == nil}, nil
}

func (a *App) recipientNames() ([]string, error) {
	entries, err := os.ReadDir(a.recipientsDir())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if n, ok := strings.CutSuffix(e.Name(), pubSuffix); ok && recipientNameRe.MatchString(n) {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return names, nil
}

// createRecipient generates a post-quantum identity, stores the private key
// encrypted with the password (scrypt, local only) and the public key in clear.
func (a *App) createRecipient(name, password string) (*recipient, error) {
	if err := a.ensureHome(); err != nil {
		return nil, err
	}
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		return nil, err
	}
	sr, err := age.NewScryptRecipient(password)
	if err != nil {
		return nil, err
	}
	sr.SetWorkFactor(a.ScryptLogN)

	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	w, err := age.Encrypt(aw, sr)
	if err != nil {
		return nil, err
	}
	if _, err := io.WriteString(w, id.String()+"\n"); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	if err := aw.Close(); err != nil {
		return nil, err
	}

	pub := id.Recipient().String()
	if err := writeFileExcl(a.keyPath(name), buf.Bytes(), 0o600); err != nil {
		return nil, err
	}
	if err := writeFileExcl(a.pubPath(name), []byte(pub+"\n"), 0o644); err != nil {
		os.Remove(a.keyPath(name))
		return nil, err
	}
	return &recipient{Name: name, PublicKey: pub, HasIdentity: true}, nil
}

// unlockIdentity decrypts a recipient's private key with its password.
func (a *App) unlockIdentity(name, password string) (*age.HybridIdentity, error) {
	rec, err := a.loadRecipient(name)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(a.keyPath(name))
	if err != nil {
		return nil, fmt.Errorf("no private key for recipient %s: %w", name, err)
	}
	si, err := age.NewScryptIdentity(password)
	if err != nil {
		return nil, errWrongPassword
	}
	r, err := age.Decrypt(armor.NewReader(bytes.NewReader(data)), si)
	if err != nil {
		return nil, errWrongPassword
	}
	raw, err := io.ReadAll(io.LimitReader(r, 64<<10))
	if err != nil {
		return nil, fmt.Errorf("key file for %s is corrupted: %w", name, err)
	}
	id, err := parseIdentityFile(string(raw))
	if err != nil {
		return nil, fmt.Errorf("key file for %s does not hold a post-quantum identity: %w", name, err)
	}
	if id.Recipient().String() != rec.PublicKey {
		return nil, fmt.Errorf("private and public key files for %s do not match", name)
	}
	return id, nil
}

// parseIdentityFile accepts age-keygen output: '#' comments and blank lines are
// skipped, and exactly one post-quantum identity must remain.
func parseIdentityFile(s string) (*age.HybridIdentity, error) {
	var keys []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			keys = append(keys, line)
		}
	}
	if len(keys) != 1 {
		return nil, fmt.Errorf("expected exactly one identity, found %d", len(keys))
	}
	return age.ParseHybridIdentity(keys[0])
}

func checkNewPassword(pw string) error {
	switch {
	case utf8.RuneCountInString(pw) < minPasswordLen:
		return fmt.Errorf("password must be at least %d characters", minPasswordLen)
	case len(pw) > maxPasswordLen:
		return fmt.Errorf("password must be at most %d bytes", maxPasswordLen)
	case strings.ContainsRune(pw, 0):
		return errors.New("password must not contain NUL characters")
	}
	return nil
}

// encryptSecret encrypts to a single post-quantum recipient and returns armored ciphertext.
func encryptSecret(publicKey string, plaintext []byte) (string, error) {
	r, err := hybridRecipient(publicKey)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	w, err := age.Encrypt(aw, r)
	if err != nil {
		return "", err
	}
	if _, err := w.Write(plaintext); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	if err := aw.Close(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// decryptSecret only accepts a hybrid identity, so ciphertext wrapped for a
// password (scrypt) or a classic X25519 key cannot be decrypted.
func decryptSecret(ciphertext string, id *age.HybridIdentity) ([]byte, error) {
	if !looksEncrypted(&ciphertext) {
		return nil, errors.New("value is not age-encrypted")
	}
	r, err := age.Decrypt(armor.NewReader(strings.NewReader(ciphertext)), id)
	if err != nil {
		return nil, err
	}
	pt, err := io.ReadAll(io.LimitReader(r, maxSecretSize+1))
	if err != nil {
		return nil, err
	}
	if len(pt) > maxSecretSize {
		return nil, errors.New("decrypted secret is too large")
	}
	return pt, nil
}

func looksEncrypted(raw *string) bool {
	return raw != nil && strings.HasPrefix(strings.TrimSpace(*raw), armorHeader)
}

func randomSecret() ([]byte, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return []byte(base64.RawURLEncoding.EncodeToString(b)), nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func writeFileExcl(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}
