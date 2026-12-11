package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
)

// ---- stub Doppler API ----

type stubSecret struct{ Value, Note string }

type stubDoppler struct {
	mu       sync.Mutex
	token    string
	projects []map[string]any
	configs  map[string][]map[string]any
	secrets  map[string]map[string]*stubSecret // "project/config" -> name -> secret
	bodies   []string
	queries  []url.Values
}

func newStub(t *testing.T, token string) (*stubDoppler, *httptest.Server) {
	s := &stubDoppler{
		token: token,
		projects: []map[string]any{
			{"id": "other", "slug": "other", "name": "Other"},
			{"id": "service1", "slug": "service1", "name": "Service 1"},
		},
		configs: map[string][]map[string]any{
			"service1": {
				{"name": "dev", "environment": "dev", "root": true},
				{"name": "prd", "environment": "prd", "root": true},
			},
		},
		secrets: map[string]map[string]*stubSecret{},
	}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return s, srv
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func (s *stubDoppler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+s.token {
		writeJSON(w, 401, map[string]any{"messages": []string{"Invalid Auth token"}, "success": false})
		return
	}
	body, _ := io.ReadAll(r.Body)
	s.bodies = append(s.bodies, string(body))
	q := r.URL.Query()
	s.queries = append(s.queries, q)
	key := q.Get("project") + "/" + q.Get("config")
	if s.secrets[key] == nil {
		s.secrets[key] = map[string]*stubSecret{}
	}
	cfg := s.secrets[key]

	switch {
	case r.Method == "GET" && r.URL.Path == "/v3/projects":
		writeJSON(w, 200, map[string]any{"projects": s.projects})
	case r.Method == "GET" && r.URL.Path == "/v3/configs":
		writeJSON(w, 200, map[string]any{"configs": s.configs[q.Get("project")]})
	case r.Method == "GET" && r.URL.Path == "/v3/configs/config/secrets":
		want := map[string]bool{}
		if f := q.Get("secrets"); f != "" {
			for _, n := range strings.Split(f, ",") {
				want[n] = true
			}
		}
		out := map[string]any{}
		if len(want) == 0 {
			out["DOPPLER_CONFIG"] = map[string]any{"raw": q.Get("config"), "computed": q.Get("config"), "note": ""}
		}
		for n, sec := range cfg {
			if len(want) == 0 || want[n] {
				out[n] = map[string]any{"raw": sec.Value, "computed": sec.Value, "note": sec.Note}
			}
		}
		writeJSON(w, 200, map[string]any{"secrets": out, "success": true})
	case r.Method == "POST" && r.URL.Path == "/v3/configs/config/secrets":
		var in struct {
			Secrets map[string]string `json:"secrets"`
		}
		json.Unmarshal(body, &in)
		for n, v := range in.Secrets {
			if cur, ok := cfg[n]; ok {
				cur.Value = v
			} else {
				cfg[n] = &stubSecret{Value: v}
			}
		}
		writeJSON(w, 200, map[string]any{"secrets": map[string]any{}, "success": true})
	case r.Method == "POST" && r.URL.Path == "/v3/configs/config/secrets/note":
		var in struct{ Secret, Note string }
		json.Unmarshal(body, &in)
		sec, ok := cfg[in.Secret]
		if !ok {
			writeJSON(w, 404, map[string]any{"messages": []string{"Could not find requested secret"}, "success": false})
			return
		}
		sec.Note = in.Note
		writeJSON(w, 200, in)
	default:
		writeJSON(w, 404, map[string]any{"messages": []string{"not found"}})
	}
}

// ---- harness ----

type fakePrompter struct {
	passwords []string
	choices   []int
}

func (f *fakePrompter) Password(p string) (string, error) {
	if len(f.passwords) == 0 {
		return "", fmt.Errorf("unexpected password prompt %q", p)
	}
	pw := f.passwords[0]
	f.passwords = f.passwords[1:]
	return pw, nil
}

func (f *fakePrompter) Choose(title string, options []string) (int, error) {
	if len(f.choices) == 0 {
		return -1, fmt.Errorf("unexpected choice prompt %q %v", title, options)
	}
	c := f.choices[0]
	f.choices = f.choices[1:]
	return c, nil
}

type harness struct {
	t       *testing.T
	app     *App
	env     map[string]string
	prompt  *fakePrompter
	wrapper bool // simulate the shell function from 'siren shell-init'
	stderr  string
}

func newHarness(t *testing.T, srv *httptest.Server, token string) *harness {
	h := &harness{t: t, env: map[string]string{"DOPPLER_TOKEN": token, "DOPPLER_API_HOST": srv.URL}, prompt: &fakePrompter{}, wrapper: true}
	h.app = &App{
		Home:       filepath.Join(t.TempDir(), ".siren"),
		Env:        func(k string) string { return h.env[k] },
		Prompt:     h.prompt,
		HTTP:       srv.Client(),
		ScryptLogN: 10, // fast for tests
	}
	return h
}

func (h *harness) run(stdin string, args ...string) (string, error) {
	h.t.Helper()
	var out, errb bytes.Buffer
	h.app.Stdin, h.app.Stdout, h.app.Stderr = strings.NewReader(stdin), &out, &errb
	h.app.hinted = false
	var exportFile string
	if h.wrapper {
		exportFile = filepath.Join(h.t.TempDir(), "exports")
		os.WriteFile(exportFile, nil, 0o600)
		h.env["SIREN_EXPORT_FILE"] = exportFile
	} else {
		delete(h.env, "SIREN_EXPORT_FILE")
	}
	err := h.app.Run(args)
	h.stderr = errb.String()
	if exportFile != "" {
		b, _ := os.ReadFile(exportFile)
		h.apply(string(b))
	}
	return out.String(), err
}

// apply mimics the shell sourcing export/unset lines.
func (h *harness) apply(script string) {
	for _, line := range strings.Split(strings.TrimSpace(script), "\n") {
		if kv, ok := strings.CutPrefix(line, "export "); ok {
			k, v, _ := strings.Cut(kv, "=")
			h.env[k] = v
		} else if k, ok := strings.CutPrefix(line, "unset "); ok {
			delete(h.env, k)
		}
	}
}

func (h *harness) must(stdin string, args ...string) string {
	h.t.Helper()
	out, err := h.run(stdin, args...)
	if err != nil {
		h.t.Fatalf("siren %v: %v\nstderr: %s", args, err, h.stderr)
	}
	return out
}

const pw = "correct horse battery"

// ---- tests ----

func TestEndToEnd(t *testing.T) {
	stub, srv := newStub(t, "dp.pt.test")
	h := newHarness(t, srv, "dp.pt.test")
	stub.secrets["service1/dev"] = map[string]*stubSecret{"PLAIN": {Value: "not-secret"}}

	// First use: pick project 2 (service1), config 1 (dev); create recipient alice.
	h.prompt.choices = []int{1, 0}
	h.prompt.passwords = []string{pw, pw}
	h.must("", "secrets", "set", "API_KEY", "hunter2-value", "alice")

	s, _ := h.app.loadSettings()
	if s.Project != "service1" || s.Config != "dev" || s.DefaultRecipient != "alice" {
		t.Fatalf("settings not saved: %+v", s)
	}
	stored := stub.secrets["service1/dev"]["API_KEY"]
	if stored.Note != "Siren: alice" {
		t.Fatalf("note = %q", stored.Note)
	}
	assertPQCiphertext(t, stored.Value)
	for _, b := range stub.bodies {
		if strings.Contains(b, "hunter2-value") || strings.Contains(b, pw) {
			t.Fatalf("plaintext or password sent to Doppler: %s", b)
		}
	}
	assertMode(t, h.app.keyPath("alice"), 0o600)
	assertMode(t, h.app.settingsPath(), 0o600)

	// Creating alice cached her password: get works without a prompt.
	sid := h.env["SIREN_SESSION"]
	if !sessionIDRe.MatchString(sid) || h.env[cacheVarName(sid, "alice")] == "" {
		t.Fatalf("password not cached in env: %v", h.env)
	}
	assertMode(t, h.app.padPath(sid), 0o600)
	if got := h.must("", "secrets", "get", "API_KEY"); got != "hunter2-value" {
		t.Fatalf("get = %q", got)
	}

	// list marks siren secrets and leaves others alone.
	out := h.must("", "secrets", "list")
	if !regexpMatch(`API_KEY\s+alice\s+yes`, out) || !regexpMatch(`PLAIN\s+-`, out) || strings.Contains(out, "DOPPLER_CONFIG") {
		t.Fatalf("list output:\n%s", out)
	}
	if strings.Contains(out, "hunter2") || strings.Contains(out, "not-secret") {
		t.Fatalf("list printed values:\n%s", out)
	}

	// Without the cache: wrong password, then right one.
	delete(h.env, cacheVarName(sid, "alice"))
	h.prompt.passwords = []string{"wrong password!!", pw}
	if got := h.must("", "secrets", "get", "API_KEY"); got != "hunter2-value" {
		t.Fatalf("get after prompt = %q", got)
	}
	if !strings.Contains(h.stderr, "incorrect password") || h.env[cacheVarName(sid, "alice")] == "" {
		t.Fatalf("expected retry and re-cache; stderr=%s", h.stderr)
	}

	// Existing recipient: set needs no password (public key only). Stdin secret, newline trimmed.
	h.must("from-stdin\n", "secrets", "set", "DB_PASS", "-")
	if got := h.must("", "secrets", "get", "DB_PASS"); got != "from-stdin" {
		t.Fatalf("stdin secret = %q", got)
	}

	// Random secret to the default recipient.
	h.must("", "secrets", "set", "GEN_SECRET")
	if got := h.must("", "secrets", "get", "GEN_SECRET"); len(got) != 43 {
		t.Fatalf("random secret = %q", got)
	}

	// Refuse to clobber a non-siren secret unless forced.
	if _, err := h.run("", "secrets", "set", "PLAIN", "x"); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("expected refusal, got %v", err)
	}
	h.must("", "secrets", "set", "PLAIN", "replaced", "--force")
	if got := h.must("", "secrets", "get", "PLAIN"); got != "replaced" {
		t.Fatalf("forced = %q", got)
	}

	// get refuses non-siren values.
	stub.secrets["service1/dev"]["OTHER"] = &stubSecret{Value: "plain"}
	if _, err := h.run("", "secrets", "get", "OTHER"); err == nil || !strings.Contains(err.Error(), "not a siren secret") {
		t.Fatalf("expected not-siren error, got %v", err)
	}

	// lock: pad file removed and env cleared; next get prompts again.
	h.must("", "lock")
	if _, err := os.Stat(h.app.padPath(sid)); !os.IsNotExist(err) {
		t.Fatalf("pad file still exists")
	}
	if h.env["SIREN_SESSION"] != "" || h.env[cacheVarName(sid, "alice")] != "" {
		t.Fatalf("env not cleared: %v", h.env)
	}
	h.prompt.passwords = []string{pw}
	h.must("", "secrets", "get", "API_KEY")

	// Per-command overrides don't change saved settings.
	h.must("", "secrets", "list", "-c", "prd")
	if s2, _ := h.app.loadSettings(); s2.Config != "dev" {
		t.Fatalf("flag override was saved: %+v", s2)
	}
}

func TestUnlockEvalWithoutShellFunction(t *testing.T) {
	_, srv := newStub(t, "dp.pt.test")
	h := newHarness(t, srv, "dp.pt.test")
	h.prompt.choices = []int{1, 0}
	h.prompt.passwords = []string{pw, pw}
	h.must("", "secrets", "set", "K", "v", "bob")

	h.wrapper = false
	h.env = map[string]string{"DOPPLER_TOKEN": "dp.pt.test", "DOPPLER_API_HOST": srv.URL}

	// Without the wrapper, get prompts and can't cache, so it hints.
	h.prompt.passwords = []string{pw}
	h.must("", "secrets", "get", "K")
	if !strings.Contains(h.stderr, "shell-init") {
		t.Fatalf("expected hint, stderr=%s", h.stderr)
	}

	// unlock on a terminal refuses and explains eval.
	h.app.StdoutIsTTY = true
	if _, err := h.run("", "unlock", "bob"); err == nil || !strings.Contains(err.Error(), "eval") {
		t.Fatalf("expected eval guidance, got %v", err)
	}

	// eval "$(siren unlock bob)"
	h.app.StdoutIsTTY = false
	h.prompt.passwords = []string{pw}
	h.apply(h.must("", "unlock", "bob"))
	if h.env["SIREN_SESSION"] == "" {
		t.Fatalf("unlock did not export a session")
	}
	if got := h.must("", "secrets", "get", "K"); got != "v" {
		t.Fatalf("get after unlock = %q", got)
	}
}

func TestRejectsNonPQRecipient(t *testing.T) {
	_, srv := newStub(t, "dp.pt.test")
	h := newHarness(t, srv, "dp.pt.test")
	h.app.ensureHome()
	classic, _ := age.GenerateX25519Identity()
	os.WriteFile(h.app.pubPath("legacy"), []byte(classic.Recipient().String()+"\n"), 0o644)
	h.prompt.choices = []int{1, 0}
	_, err := h.run("", "secrets", "set", "K", "v", "legacy")
	if err == nil || !strings.Contains(err.Error(), "not post-quantum") {
		t.Fatalf("expected PQ rejection, got %v", err)
	}
}

func TestRejectsPasswordEncryptedValue(t *testing.T) {
	stub, srv := newStub(t, "dp.pt.test")
	h := newHarness(t, srv, "dp.pt.test")
	h.prompt.choices = []int{1, 0}
	h.prompt.passwords = []string{pw, pw}
	h.must("", "secrets", "set", "K", "v", "alice")

	// Someone stores a scrypt (password) encrypted value with a siren note.
	sr, _ := age.NewScryptRecipient(pw)
	sr.SetWorkFactor(10)
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	w, _ := age.Encrypt(aw, sr)
	io.WriteString(w, "sneaky")
	w.Close()
	aw.Close()
	stub.secrets["service1/dev"]["K"].Value = buf.String()

	if _, err := h.run("", "secrets", "get", "K"); err == nil || !strings.Contains(err.Error(), "cannot decrypt") {
		t.Fatalf("expected decrypt refusal, got %v", err)
	}
}

func TestServiceTokenSkipsSelection(t *testing.T) {
	stub, srv := newStub(t, "dp.st.test")
	h := newHarness(t, srv, "dp.st.test")
	h.prompt.passwords = []string{pw, pw}
	h.must("", "secrets", "set", "K", "v", "alice")
	for _, q := range stub.queries {
		if q.Get("project") != "" || q.Get("config") != "" {
			t.Fatalf("service token request carried project/config: %v", q)
		}
	}
	if got := h.must("", "secrets", "get", "K"); got != "v" {
		t.Fatalf("get = %q", got)
	}
}

func TestRequiresToken(t *testing.T) {
	_, srv := newStub(t, "dp.pt.test")
	h := newHarness(t, srv, "")
	if _, err := h.run("", "secrets", "list"); err == nil || !strings.Contains(err.Error(), "DOPPLER_TOKEN") {
		t.Fatalf("expected token error, got %v", err)
	}
	h.env["DOPPLER_TOKEN"] = "dp.pt.test"
	h.env["DOPPLER_API_HOST"] = "http://api.example.com"
	if _, err := h.run("", "secrets", "list"); err == nil || !strings.Contains(err.Error(), "non-HTTPS") {
		t.Fatalf("expected https error, got %v", err)
	}
}

func TestObfuscation(t *testing.T) {
	pad := bytes.Repeat([]byte{0xA5}, padSize)
	v1, err := obfuscate(pad, "alice", pw)
	if err != nil {
		t.Fatal(err)
	}
	v2, _ := obfuscate(pad, "bob", pw)
	if v1 == v2 {
		t.Fatal("same password for two recipients produced the same cached value")
	}
	if len(v1) != padSize*2 {
		t.Fatalf("cached value length %d", len(v1))
	}
	if got, _ := deobfuscate(pad, "alice", v1); got != pw {
		t.Fatalf("roundtrip = %q", got)
	}
	other := bytes.Repeat([]byte{0x5A}, padSize)
	if got, _ := deobfuscate(other, "alice", v1); got == pw {
		t.Fatal("wrong pad recovered the password")
	}
	if _, err := obfuscate(pad, "alice", strings.Repeat("x", padSize+1)); err == nil {
		t.Fatal("over-long password accepted")
	}
}

func TestNames(t *testing.T) {
	for name, ok := range map[string]bool{
		"API_KEY": true, "A1": true, "api_key": false, "1KEY": false, "_KEY": false,
		"KEY-1": false, "DOPPLER_X": false, "LD_PRELOAD": false, "": false,
	} {
		if err := validateSecretName(name); (err == nil) != ok {
			t.Errorf("validateSecretName(%q) = %v", name, err)
		}
	}
	if err := validateSecretName("api-key"); err == nil || !strings.Contains(err.Error(), "API_KEY") {
		t.Errorf("expected suggestion, got %v", err)
	}
	for name, ok := range map[string]bool{"alice": true, "r_1a2b": true, "Alice": false, "a-b": false, "1a": false} {
		if err := validateRecipientName(name); (err == nil) != ok {
			t.Errorf("validateRecipientName(%q) = %v", name, err)
		}
	}
	if r, ok := parseSirenNote("  Siren: alice "); !ok || r != "alice" {
		t.Errorf("parseSirenNote = %q %v", r, ok)
	}
	if _, ok := parseSirenNote("Siren: ../../etc"); ok {
		t.Error("accepted unsafe recipient in note")
	}
}

// ---- helpers ----

func assertPQCiphertext(t *testing.T, armored string) {
	t.Helper()
	raw, err := io.ReadAll(armor.NewReader(strings.NewReader(armored)))
	if err != nil {
		t.Fatalf("stored value is not armored age: %v", err)
	}
	header, _, _ := bytes.Cut(raw, []byte("\n---"))
	if !bytes.Contains(header, []byte("\n-> mlkem768x25519 ")) {
		t.Fatalf("ciphertext is not ML-KEM-768+X25519:\n%s", header)
	}
	if bytes.Contains(header, []byte("-> scrypt")) || bytes.Contains(header, []byte("-> X25519")) {
		t.Fatalf("ciphertext has a non-PQ stanza:\n%s", header)
	}
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != want {
		t.Fatalf("%s mode %v, want %v", path, fi.Mode().Perm(), want)
	}
}

func regexpMatch(pattern, s string) bool {
	return regexpMust(pattern).MatchString(s)
}

func regexpMust(p string) *regexp.Regexp { return regexp.MustCompile(p) }

func TestParseIdentityFile(t *testing.T) {
	id, _ := age.GenerateHybridIdentity()
	keygenOutput := "# created: 2026-12-11T00:00:00Z\n# public key: " + id.Recipient().String() + "\n" + id.String() + "\n"
	got, err := parseIdentityFile(keygenOutput)
	if err != nil || got.String() != id.String() {
		t.Fatalf("age-keygen output not accepted: %v", err)
	}
	classic, _ := age.GenerateX25519Identity()
	if _, err := parseIdentityFile(classic.String()); err == nil {
		t.Fatal("classic X25519 identity accepted")
	}
	if _, err := parseIdentityFile(id.String() + "\n" + id.String()); err == nil {
		t.Fatal("multiple identities accepted")
	}
}
