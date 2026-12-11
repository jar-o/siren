package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const defaultAPIHost = "https://api.doppler.com"

type doppler struct {
	base  string
	token string
	http  *http.Client
}

// target is a Doppler project + config. Both are empty for service tokens,
// which are already scoped to one config.
type target struct{ Project, Config string }

func (t target) String() string {
	if t.Project == "" && t.Config == "" {
		return "the service token's config"
	}
	return t.Project + "/" + t.Config
}

func (t target) query() url.Values {
	q := url.Values{}
	if t.Project != "" {
		q.Set("project", t.Project)
	}
	if t.Config != "" {
		q.Set("config", t.Config)
	}
	return q
}

type project struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

func (p project) key() string {
	if p.ID != "" {
		return p.ID
	}
	return p.Slug
}

type configInfo struct {
	Name        string `json:"name"`
	Environment string `json:"environment"`
	Root        bool   `json:"root"`
	Locked      bool   `json:"locked"`
}

type secretValue struct {
	Raw  *string `json:"raw"`
	Note string  `json:"note"`
}

type apiError struct {
	Status   int
	Messages []string
}

func (e *apiError) Error() string {
	if len(e.Messages) > 0 {
		return fmt.Sprintf("Doppler API: %s (HTTP %d)", strings.Join(e.Messages, "; "), e.Status)
	}
	return fmt.Sprintf("Doppler API: HTTP %d", e.Status)
}

func (a *App) doppler() (*doppler, error) {
	token := strings.TrimSpace(a.Env("DOPPLER_TOKEN"))
	if token == "" {
		return nil, errors.New("DOPPLER_TOKEN is not set (use a personal or service-account token so projects can be listed)")
	}
	base := strings.TrimRight(a.Env("DOPPLER_API_HOST"), "/")
	if base == "" {
		base = defaultAPIHost
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid DOPPLER_API_HOST %q", base)
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname())) {
		return nil, fmt.Errorf("refusing non-HTTPS API host %s", base)
	}
	return &doppler{base: base, token: token, http: a.HTTP}, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (d *doppler) serviceToken() bool { return strings.HasPrefix(d.token, "dp.st.") }

func (d *doppler) call(method, path string, q url.Values, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	u := d.base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequest(method, u, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+d.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "siren/"+version)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := d.http.Do(req)
	if err != nil {
		return fmt.Errorf("Doppler API request failed: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			Messages []string `json:"messages"`
		}
		_ = json.Unmarshal(data, &e)
		return &apiError{Status: resp.StatusCode, Messages: e.Messages}
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("unexpected Doppler API response: %w", err)
		}
	}
	return nil
}

const perPage = 100

func (d *doppler) projects() ([]project, error) {
	var all []project
	for page := 1; page <= 100; page++ {
		var resp struct {
			Projects []project `json:"projects"`
		}
		q := url.Values{"page": {strconv.Itoa(page)}, "per_page": {strconv.Itoa(perPage)}}
		if err := d.call(http.MethodGet, "/v3/projects", q, nil, &resp); err != nil {
			return nil, err
		}
		all = append(all, resp.Projects...)
		if len(resp.Projects) < perPage {
			break
		}
	}
	return all, nil
}

func (d *doppler) configs(projectKey string) ([]configInfo, error) {
	var all []configInfo
	for page := 1; page <= 100; page++ {
		var resp struct {
			Configs []configInfo `json:"configs"`
		}
		q := url.Values{"project": {projectKey}, "page": {strconv.Itoa(page)}, "per_page": {strconv.Itoa(perPage)}}
		if err := d.call(http.MethodGet, "/v3/configs", q, nil, &resp); err != nil {
			return nil, err
		}
		all = append(all, resp.Configs...)
		if len(resp.Configs) < perPage {
			break
		}
	}
	return all, nil
}

// secrets returns the config's secrets (optionally only the named ones), including notes.
func (d *doppler) secrets(t target, names ...string) (map[string]secretValue, error) {
	q := t.query()
	q.Set("include_dynamic_secrets", "false")
	if len(names) > 0 {
		q.Set("secrets", strings.Join(names, ","))
	}
	var resp struct {
		Secrets map[string]secretValue `json:"secrets"`
	}
	if err := d.call(http.MethodGet, "/v3/configs/config/secrets", q, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Secrets, nil
}

func (d *doppler) setSecret(t target, name, value string) error {
	body := map[string]any{"secrets": map[string]string{name: value}}
	return d.call(http.MethodPost, "/v3/configs/config/secrets", t.query(), body, nil)
}

func (d *doppler) setNote(t target, name, note string) error {
	body := map[string]string{"secret": name, "note": note}
	return d.call(http.MethodPost, "/v3/configs/config/secrets/note", t.query(), body, nil)
}
