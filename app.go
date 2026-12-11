package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"

	"filippo.io/age"
)

type App struct {
	Home        string
	Env         func(string) string
	Stdin       io.Reader
	Stdout      io.Writer
	Stderr      io.Writer
	StdoutIsTTY bool
	Prompt      Prompter
	HTTP        *http.Client
	ScryptLogN  int // work factor for the local password-protected key files

	hinted bool
}

const usage = `siren - keep client-side, post-quantum age-encrypted secrets in Doppler

Usage:
  siren secrets list                             list secrets and which are siren-encrypted
  siren secrets set NAME [SECRET|-] [RECIPIENT]  encrypt SECRET to RECIPIENT, store as NAME
  siren secrets get NAME                         fetch NAME and decrypt it locally
  siren unlock RECIPIENT                         cache RECIPIENT's password for this shell
  siren lock                                     forget cached passwords for this shell
  siren recipients                               list local recipient keys
  siren setup                                    choose the Doppler project and config
  siren shell-init                               print the shell function used for caching

Flags:
  -p, --project PROJECT   use this Doppler project for one command (not saved)
  -c, --config CONFIG     use this Doppler config, e.g. dev (not saved)
  -r, --recipient NAME    recipient for 'secrets set'
  -f, --force             let 'secrets set' overwrite a secret siren didn't create

SECRET omitted: a random 256-bit secret is generated. SECRET "-": read from stdin.
RECIPIENT omitted: the default recipient is used, or a new one is created.
A recipient that doesn't exist yet is created; you choose its password.

Password caching needs the shell function:   eval "$(siren shell-init)"
or a one-off:                                 eval "$(siren unlock RECIPIENT)"

Environment:
  DOPPLER_TOKEN      Doppler personal, service-account or service token (required)
  DOPPLER_API_HOST   API base URL (default https://api.doppler.com)
  SIREN_HOME         state directory (default ~/.siren)
`

type opts struct {
	project, config, recipient string
	force, help                bool
	args                       []string
}

func parseArgs(argv []string) (opts, error) {
	var o opts
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		if arg == "--" {
			o.args = append(o.args, argv[i+1:]...)
			break
		}
		if arg == "-" || !strings.HasPrefix(arg, "-") {
			o.args = append(o.args, arg)
			continue
		}
		name, val, hasVal := strings.Cut(strings.TrimLeft(arg, "-"), "=")
		switch name {
		case "p", "project", "c", "config", "r", "recipient":
			if !hasVal {
				if i+1 >= len(argv) {
					return o, fmt.Errorf("flag %s needs a value", arg)
				}
				i++
				val = argv[i]
			}
			switch name[0] {
			case 'p':
				o.project = val
			case 'c':
				o.config = val
			case 'r':
				o.recipient = val
			}
		case "f", "force":
			o.force = true
		case "h", "help":
			o.help = true
		default:
			return o, fmt.Errorf("unknown flag %s (use -- before a secret that starts with '-', or pass it via stdin)", arg)
		}
	}
	return o, nil
}

func (a *App) Run(argv []string) error {
	o, err := parseArgs(argv)
	if err != nil {
		return err
	}
	if o.help || len(o.args) == 0 {
		fmt.Fprint(a.Stdout, usage)
		return nil
	}
	cmd, rest := o.args[0], o.args[1:]
	switch cmd {
	case "secrets":
		if len(rest) == 0 {
			return errors.New("usage: siren secrets list|set|get ...")
		}
		switch rest[0] {
		case "list", "ls":
			return a.secretsList(o, rest[1:])
		case "set":
			return a.secretsSet(o, rest[1:])
		case "get":
			return a.secretsGet(o, rest[1:])
		}
		return fmt.Errorf("unknown command: secrets %s", rest[0])
	case "unlock":
		return a.unlock(rest)
	case "lock":
		return a.lock(rest)
	case "recipients":
		return a.recipients(rest)
	case "setup":
		return a.setup(o, rest)
	case "shell-init":
		return a.shellInit(rest)
	case "help":
		fmt.Fprint(a.Stdout, usage)
		return nil
	case "version":
		fmt.Fprintln(a.Stdout, "siren", version)
		return nil
	}
	return fmt.Errorf("unknown command %q (see 'siren help')", cmd)
}

// ---- secrets ----

func (a *App) secretsList(o opts, args []string) error {
	if len(args) != 0 {
		return errors.New("usage: siren secrets list")
	}
	d, err := a.doppler()
	if err != nil {
		return err
	}
	t, err := a.resolveTarget(d, o, false)
	if err != nil {
		return err
	}
	secrets, err := d.secrets(t)
	if err != nil {
		return err
	}
	var names []string
	for n := range secrets {
		if !strings.HasPrefix(n, "DOPPLER_") {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	fmt.Fprintf(a.Stderr, "secrets in %s\n", t)
	if len(names) == 0 {
		fmt.Fprintln(a.Stderr, "(none)")
		return nil
	}
	tw := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tSIREN RECIPIENT\tLOCAL KEY")
	for _, n := range names {
		s := secrets[n]
		r, ok := parseSirenNote(s.Note)
		switch {
		case !ok:
			fmt.Fprintf(tw, "%s\t-\t\n", n)
		case !looksEncrypted(s.Raw):
			fmt.Fprintf(tw, "%s\t%s\tINVALID: note says siren but value is not age-encrypted\n", n, r)
		default:
			fmt.Fprintf(tw, "%s\t%s\t%s\n", n, r, a.localKeyStatus(r))
		}
	}
	return tw.Flush()
}

func (a *App) localKeyStatus(name string) string {
	rec, err := a.loadRecipient(name)
	switch {
	case err != nil:
		return "missing"
	case rec.HasIdentity:
		return "yes"
	default:
		return "public key only"
	}
}

func (a *App) secretsSet(o opts, args []string) error {
	if len(args) < 1 || len(args) > 3 {
		return errors.New("usage: siren secrets set NAME [SECRET|-] [RECIPIENT]")
	}
	name := args[0]
	if err := validateSecretName(name); err != nil {
		return err
	}
	recipientName := o.recipient
	if len(args) == 3 {
		if recipientName != "" && recipientName != args[2] {
			return errors.New("recipient given both as an argument and with -r")
		}
		recipientName = args[2]
	}
	if recipientName != "" {
		if err := validateRecipientName(recipientName); err != nil {
			return err
		}
	}

	var secret []byte
	var err error
	generated := false
	switch {
	case len(args) < 2:
		secret, err = randomSecret()
		generated = true
	case args[1] == "-":
		secret, err = readSecret(a.Stdin)
	default:
		secret = []byte(args[1])
		fmt.Fprintln(a.Stderr, "warning: a secret given as an argument can end up in shell history; use '-' to read it from stdin")
	}
	if err != nil {
		return err
	}
	if len(secret) == 0 {
		return errors.New("secret is empty")
	}
	if len(secret) > maxSecretSize {
		return fmt.Errorf("secret is larger than %d bytes", maxSecretSize)
	}

	s, err := a.loadSettings()
	if err != nil {
		return err
	}
	if recipientName == "" {
		recipientName = s.DefaultRecipient
	}
	if recipientName == "" {
		suffix, err := randomHex(4)
		if err != nil {
			return err
		}
		recipientName = "r_" + suffix
	}
	rec, err := a.loadRecipient(recipientName)
	newRecipient := errors.Is(err, errRecipientNotFound)
	if err != nil && !newRecipient {
		return err
	}

	// Check Doppler before creating any keys.
	d, err := a.doppler()
	if err != nil {
		return err
	}
	t, err := a.resolveTarget(d, o, false)
	if err != nil {
		return err
	}
	existing, err := d.secrets(t, name)
	if err != nil {
		return err
	}
	if cur, ok := existing[name]; ok {
		prev, isSiren := parseSirenNote(cur.Note)
		if !isSiren && !o.force {
			return fmt.Errorf("%s already exists in %s and was not created by siren; use --force to replace it", name, t)
		}
		if isSiren && prev != recipientName {
			fmt.Fprintf(a.Stderr, "re-encrypting %s: recipient %s -> %s\n", name, prev, recipientName)
		}
	}

	if newRecipient {
		fmt.Fprintf(a.Stderr, "creating recipient %s (post-quantum ML-KEM-768 + X25519 key)\n", recipientName)
		pw, err := a.newPassword(recipientName)
		if err != nil {
			return err
		}
		if rec, err = a.createRecipient(recipientName, pw); err != nil {
			return err
		}
		if s.DefaultRecipient == "" {
			// Reload: resolveTarget may have saved a project/config since s was read.
			if s, err = a.loadSettings(); err != nil {
				return err
			}
			s.DefaultRecipient = recipientName
			if err := a.saveSettings(s); err != nil {
				return err
			}
			fmt.Fprintf(a.Stderr, "%s is now the default recipient\n", recipientName)
		}
		if err := a.cachePassword(recipientName, pw, false); err != nil {
			fmt.Fprintln(a.Stderr, "warning: could not cache password:", err)
		}
	}

	ct, err := encryptSecret(rec.PublicKey, secret)
	if err != nil {
		return err
	}
	if err := d.setSecret(t, name, ct); err != nil {
		return err
	}
	if err := d.setNote(t, name, sirenNote(recipientName)); err != nil {
		return fmt.Errorf("%s was stored encrypted, but setting its note failed (rerun to retry): %w", name, err)
	}
	what := "secret"
	if generated {
		what = "random 256-bit secret"
	}
	fmt.Fprintf(a.Stderr, "set %s in %s: %s encrypted to %s (ML-KEM-768 + X25519)\n", name, t, what, recipientName)
	return nil
}

func readSecret(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxSecretSize+2))
	if err != nil {
		return nil, err
	}
	b = bytes.TrimSuffix(b, []byte("\n"))
	b = bytes.TrimSuffix(b, []byte("\r"))
	return b, nil
}

func (a *App) secretsGet(o opts, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: siren secrets get NAME")
	}
	name := args[0]
	if err := validateSecretName(name); err != nil {
		return err
	}
	d, err := a.doppler()
	if err != nil {
		return err
	}
	t, err := a.resolveTarget(d, o, false)
	if err != nil {
		return err
	}
	secrets, err := d.secrets(t, name)
	if err != nil {
		return err
	}
	s, ok := secrets[name]
	if !ok {
		return fmt.Errorf("%s not found in %s", name, t)
	}
	r, ok := parseSirenNote(s.Note)
	if !ok {
		return fmt.Errorf("%s is not a siren secret (its note isn't %q)", name, notePrefix+"<recipient>")
	}
	if !looksEncrypted(s.Raw) {
		return fmt.Errorf("%s is marked as a siren secret but its value is not age-encrypted; refusing to output it", name)
	}
	rec, err := a.loadRecipient(r)
	if errors.Is(err, errRecipientNotFound) {
		return fmt.Errorf("%s is encrypted to recipient %s, which has no key in %s", name, r, a.recipientsDir())
	}
	if err != nil {
		return err
	}
	if !rec.HasIdentity {
		return fmt.Errorf("only the public key of recipient %s is on this machine; its private key is needed to decrypt", r)
	}
	id, err := a.identity(r)
	if err != nil {
		return err
	}
	pt, err := decryptSecret(*s.Raw, id)
	if err != nil {
		return fmt.Errorf("cannot decrypt %s with local recipient %s (was it encrypted to a different key?): %w", name, r, err)
	}
	if _, err := a.Stdout.Write(pt); err != nil {
		return err
	}
	if a.StdoutIsTTY && !bytes.HasSuffix(pt, []byte("\n")) {
		fmt.Fprintln(a.Stdout)
	}
	return nil
}

// ---- passwords ----

// identity unlocks a recipient's private key, using the session cache if possible.
func (a *App) identity(name string) (*age.HybridIdentity, error) {
	if pw := a.cachedPassword(name); pw != "" {
		if id, err := a.unlockIdentity(name, pw); err == nil {
			return id, nil
		}
	}
	pw, id, err := a.promptUnlock(name)
	if err != nil {
		return nil, err
	}
	if err := a.cachePassword(name, pw, false); err != nil {
		fmt.Fprintln(a.Stderr, "warning: could not cache password:", err)
	}
	return id, nil
}

func (a *App) promptUnlock(name string) (string, *age.HybridIdentity, error) {
	for range 3 {
		pw, err := a.Prompt.Password(fmt.Sprintf("password for recipient %s: ", name))
		if err != nil {
			return "", nil, err
		}
		id, err := a.unlockIdentity(name, pw)
		if err == nil {
			return pw, id, nil
		}
		if !errors.Is(err, errWrongPassword) {
			return "", nil, err
		}
		fmt.Fprintln(a.Stderr, "incorrect password")
	}
	return "", nil, fmt.Errorf("could not unlock recipient %s", name)
}

func (a *App) newPassword(name string) (string, error) {
	for range 3 {
		pw, err := a.Prompt.Password(fmt.Sprintf("new password for recipient %s (min %d chars): ", name, minPasswordLen))
		if err != nil {
			return "", err
		}
		if err := checkNewPassword(pw); err != nil {
			fmt.Fprintln(a.Stderr, err)
			continue
		}
		again, err := a.Prompt.Password("repeat password: ")
		if err != nil {
			return "", err
		}
		if again != pw {
			fmt.Fprintln(a.Stderr, "passwords don't match")
			continue
		}
		return pw, nil
	}
	return "", errors.New("no password set")
}

// ---- session commands ----

func (a *App) unlock(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: siren unlock RECIPIENT")
	}
	name := args[0]
	if err := validateRecipientName(name); err != nil {
		return err
	}
	if a.Env("SIREN_EXPORT_FILE") == "" && a.StdoutIsTTY {
		return fmt.Errorf("unlock has to change your shell's environment; run\n  eval \"$(siren unlock %s)\"\nor load the shell function once:  eval \"$(siren shell-init)\"", name)
	}
	rec, err := a.loadRecipient(name)
	if errors.Is(err, errRecipientNotFound) {
		return fmt.Errorf("no recipient named %s (see 'siren recipients')", name)
	}
	if err != nil {
		return err
	}
	if !rec.HasIdentity {
		return fmt.Errorf("only the public key of recipient %s is on this machine; nothing to unlock", name)
	}
	if pw := a.cachedPassword(name); pw != "" {
		if _, err := a.unlockIdentity(name, pw); err == nil {
			fmt.Fprintf(a.Stderr, "%s is already unlocked in this session\n", name)
			return nil
		}
	}
	pw, _, err := a.promptUnlock(name)
	if err != nil {
		return err
	}
	if err := a.cachePassword(name, pw, true); err != nil {
		return err
	}
	fmt.Fprintf(a.Stderr, "unlocked %s for this shell session\n", name)
	return nil
}

func (a *App) lock(args []string) error {
	if len(args) != 0 {
		return errors.New("usage: siren lock")
	}
	sid := a.sessionID()
	if sid == "" {
		fmt.Fprintln(a.Stderr, "no siren session in this shell")
		return nil
	}
	if err := os.Remove(a.padPath(sid)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	var lines []string
	names, _ := a.recipientNames()
	for _, n := range names {
		if a.Env(cacheVarName(sid, n)) != "" {
			lines = append(lines, "unset "+cacheVarName(sid, n))
		}
	}
	lines = append(lines, "unset SIREN_SESSION")
	if a.Env("SIREN_EXPORT_FILE") != "" || !a.StdoutIsTTY {
		if err := a.emit(lines); err != nil {
			return err
		}
	}
	fmt.Fprintln(a.Stderr, "locked: this session's cached passwords can no longer be decoded")
	return nil
}

func (a *App) shellInit(args []string) error {
	if len(args) != 0 {
		return errors.New("usage: siren shell-init")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	_, err = fmt.Fprintf(a.Stdout, shellFunc, shellQuote(exe))
	return err
}

// ---- recipients / setup ----

func (a *App) recipients(args []string) error {
	if len(args) != 0 {
		return errors.New("usage: siren recipients")
	}
	names, err := a.recipientNames()
	if err != nil {
		return err
	}
	if len(names) == 0 {
		fmt.Fprintln(a.Stderr, "no recipients yet; 'siren secrets set NAME' creates one")
		return nil
	}
	s, err := a.loadSettings()
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tDEFAULT\tPRIVATE KEY\tPUBLIC KEY")
	for _, n := range names {
		rec, err := a.loadRecipient(n)
		if err != nil {
			fmt.Fprintf(tw, "%s\t\t\terror: %v\n", n, err)
			continue
		}
		def, priv := "", "no"
		if n == s.DefaultRecipient {
			def = "*"
		}
		if rec.HasIdentity {
			priv = "yes"
		}
		pk := rec.PublicKey
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s...%s\n", n, def, priv, pk[:20], pk[len(pk)-8:])
	}
	return tw.Flush()
}

func (a *App) setup(o opts, args []string) error {
	if len(args) != 0 {
		return errors.New("usage: siren setup")
	}
	d, err := a.doppler()
	if err != nil {
		return err
	}
	_, err = a.resolveTarget(d, o, true)
	return err
}

// resolveTarget picks the Doppler project/config: flags, then saved settings,
// then an interactive choice from what the API reports (which is saved).
func (a *App) resolveTarget(d *doppler, o opts, forceSelect bool) (target, error) {
	if d.serviceToken() {
		if o.project != "" || o.config != "" || forceSelect {
			fmt.Fprintln(a.Stderr, "note: DOPPLER_TOKEN is a service token, which is tied to one project and config; selection doesn't apply")
		}
		return target{}, nil
	}
	s, err := a.loadSettings()
	if err != nil {
		return target{}, err
	}
	if o.project != "" || o.config != "" {
		t := target{Project: o.project, Config: o.config}
		if t.Project == "" {
			t.Project = s.Project
		}
		if t.Config == "" && t.Project == s.Project {
			t.Config = s.Config
		}
		if t.Project == "" {
			if t.Project, err = a.pickProject(d); err != nil {
				return target{}, err
			}
		}
		if t.Config == "" {
			if t.Config, err = a.pickConfig(d, t.Project); err != nil {
				return target{}, err
			}
		}
		return t, nil
	}
	if !forceSelect && s.Project != "" && s.Config != "" {
		return target{Project: s.Project, Config: s.Config}, nil
	}
	p, err := a.pickProject(d)
	if err != nil {
		return target{}, err
	}
	c, err := a.pickConfig(d, p)
	if err != nil {
		return target{}, err
	}
	s.Project, s.Config = p, c
	if err := a.saveSettings(s); err != nil {
		return target{}, err
	}
	t := target{Project: p, Config: c}
	fmt.Fprintf(a.Stderr, "using %s (saved; change with 'siren setup')\n", t)
	return t, nil
}

func (a *App) pickProject(d *doppler) (string, error) {
	ps, err := d.projects()
	if err != nil {
		return "", err
	}
	if len(ps) == 0 {
		return "", errors.New("this token can't see any Doppler projects")
	}
	if len(ps) == 1 {
		fmt.Fprintf(a.Stderr, "using the only project, %s\n", ps[0].key())
		return ps[0].key(), nil
	}
	opts := make([]string, len(ps))
	for i, p := range ps {
		opts[i] = p.key()
		if p.Name != "" && p.Name != p.key() {
			opts[i] += "  (" + p.Name + ")"
		}
	}
	i, err := a.Prompt.Choose("Doppler project:", opts)
	if err != nil {
		return "", err
	}
	return ps[i].key(), nil
}

func (a *App) pickConfig(d *doppler, projectKey string) (string, error) {
	cs, err := d.configs(projectKey)
	if err != nil {
		return "", err
	}
	if len(cs) == 0 {
		return "", fmt.Errorf("project %s has no configs", projectKey)
	}
	if len(cs) == 1 {
		fmt.Fprintf(a.Stderr, "using the only config, %s\n", cs[0].Name)
		return cs[0].Name, nil
	}
	opts := make([]string, len(cs))
	for i, c := range cs {
		opts[i] = fmt.Sprintf("%s  (environment %s)", c.Name, c.Environment)
	}
	i, err := a.Prompt.Choose(fmt.Sprintf("config in %s:", projectKey), opts)
	if err != nil {
		return "", err
	}
	return cs[i].Name, nil
}

// ---- local state ----

type settings struct {
	Project          string `json:"project,omitempty"`
	Config           string `json:"config,omitempty"`
	DefaultRecipient string `json:"default_recipient,omitempty"`
}

func (a *App) settingsPath() string { return filepath.Join(a.Home, "config.json") }

func (a *App) loadSettings() (settings, error) {
	var s settings
	b, err := os.ReadFile(a.settingsPath())
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return s, fmt.Errorf("%s: %w", a.settingsPath(), err)
	}
	return s, nil
}

func (a *App) saveSettings(s settings) error {
	if err := a.ensureHome(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := a.settingsPath() + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, a.settingsPath())
}

func (a *App) ensureHome() error {
	for _, dir := range []string{a.Home, a.recipientsDir(), a.sessionsDir()} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	return nil
}
