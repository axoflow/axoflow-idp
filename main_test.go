// Copyright © 2026 Axoflow
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/axoflow/axoflow-idp/internal/codestore"
	"github.com/axoflow/axoflow-idp/internal/resettoken"
	"github.com/axoflow/axoflow-idp/internal/routes"
	"github.com/axoflow/axoflow-idp/internal/session"
	"github.com/axoflow/axoflow-idp/internal/tokenstore"
	"github.com/axoflow/axoflow-idp/pkg/keychain"
	"github.com/axoflow/axoflow-idp/pkg/oidc"
	"github.com/axoflow/axoflow-idp/pkg/user"
)

// TestBaseUrlPrefixDerivation drives LoadConfig + Validate end to end: the
// trailing-slash trim, the derived prefix, and the rejection of baseUrl paths
// that would otherwise register mux patterns no request can ever match (the
// mux path-cleans and redirects incoming requests, the patterns stay verbatim)
// or that would panic HandleFunc at startup ("{" is wildcard syntax).
func TestBaseUrlPrefixDerivation(t *testing.T) {
	tests := []struct {
		baseUrl string
		prefix  string
		wantErr bool
	}{
		{baseUrl: "https://host", prefix: ""},
		{baseUrl: "https://host/", prefix: ""},
		{baseUrl: "https://host/idp", prefix: "/idp"},
		{baseUrl: "https://host/idp/", prefix: "/idp"},
		{baseUrl: "https://host/a/b", prefix: "/a/b"},
		{baseUrl: "https://host//idp", wantErr: true},
		{baseUrl: "https://host/idp/../admin", wantErr: true},
		{baseUrl: "https://host/./idp", wantErr: true},
		{baseUrl: "https://host/idp{x}", wantErr: true},
		{baseUrl: "https://host/my%20idp", wantErr: true},
		{baseUrl: "https://host/idp?x=1", wantErr: true},
		{baseUrl: "https://host/idp#frag", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.baseUrl, func(t *testing.T) {
			raw, err := json.Marshal(map[string]any{
				"baseUrl":    tc.baseUrl,
				"clients":    []map[string]string{{"id": "c", "redirectUri": "https://rp/cb", "clientSecret": "s"}},
				"signingKey": map[string]any{"generateIfMissing": true},
			})
			if err != nil {
				t.Fatalf("marshal config: %v", err)
			}
			cfgPath := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			t.Setenv("CONFIG", cfgPath)

			cfg, err := LoadConfig()
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}

			err = cfg.Validate()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Validate() accepted %q, want an error", tc.baseUrl)
				}
				return
			}
			if err != nil {
				t.Fatalf("Validate() rejected %q: %v", tc.baseUrl, err)
			}

			parsed, err := url.Parse(cfg.BaseUrl)
			if err != nil {
				t.Fatalf("parse validated baseUrl: %v", err)
			}
			if parsed.Path != tc.prefix {
				t.Errorf("derived prefix = %q, want %q", parsed.Path, tc.prefix)
			}
		})
	}
}

func TestValidateClientSecret(t *testing.T) {
	tests := []struct {
		name    string
		secret  string
		wantErr bool
	}{
		{name: "set", secret: "s"},
		{name: "missing", secret: "", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config{
				BaseUrl: "https://host",
				Clients: []oidc.Client{{Id: "c", RedirectUri: "https://rp/cb", ClientSecret: tc.secret}},
			}
			cfg.SigningKey.GenerateIfMissing = true
			if err := cfg.Validate(); (err != nil) != tc.wantErr {
				t.Fatalf("Validate() = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

// newTestMux builds the real handler stack — OIDC provider, routes, mux — the
// same way main() does, so the registered patterns are the ones production
// serves.
func newTestMux(t *testing.T, baseUrl string) http.Handler {
	t.Helper()

	u, err := user.New(user.Config{UserAdminGroup: "admin"})
	if err != nil {
		t.Fatalf("user.New: %v", err)
	}
	return newTestMuxWithUsers(t, baseUrl, u)
}

// newTestMuxWithUsers is newTestMux serving the users of u.
func newTestMuxWithUsers(t *testing.T, baseUrl string, u *user.User) http.Handler {
	t.Helper()

	o, err := oidc.New(oidc.Config{
		BaseUrl:           baseUrl,
		Clients:           []oidc.Client{{Id: "c", RedirectUri: "https://rp/cb"}},
		Keychain:          keychain.New(),
		SigningKeyPath:    filepath.Join(t.TempDir(), "signing-key.json"),
		GenerateIfMissing: true,
	})
	if err != nil {
		t.Fatalf("oidc.New: %v", err)
	}

	cfg := baseRoutesConfig(baseUrl, defaultCookieTTL)
	cfg.Oidc = o
	cfg.Session = session.New(session.Config{})
	cfg.User = u
	cfg.CodeStore = codestore.New()
	cfg.TokenStore = tokenstore.New(tokenstore.Config{TTL: time.Hour})
	cfg.ResetTokens = resettoken.New(time.Hour)
	r, err := routes.New(cfg)
	if err != nil {
		t.Fatalf("routes.New: %v", err)
	}

	return newMux(r, cfg.PathPrefix, u)
}

// TestSecureCookieFromScheme signs in through the server's wiring from a
// validated baseUrl: the scheme is case-insensitive, so every spelling of
// https marks the session cookie Secure.
func TestSecureCookieFromScheme(t *testing.T) {
	tests := []struct {
		baseUrl    string
		wantSecure bool
	}{
		{baseUrl: "https://host", wantSecure: true},
		{baseUrl: "HTTPS://host", wantSecure: true},
		{baseUrl: "Https://host/idp", wantSecure: true},
		{baseUrl: "http://host", wantSecure: false},
	}
	for _, tc := range tests {
		t.Run(tc.baseUrl, func(t *testing.T) {
			cfg := config{
				BaseUrl: tc.baseUrl,
				Clients: []oidc.Client{{Id: "c", ClientSecret: "s", RedirectUri: "https://rp/cb"}},
			}
			cfg.SigningKey.FilePath = "signing-key.json"
			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate: %v", err)
			}

			u, err := user.New(user.Config{})
			if err != nil {
				t.Fatalf("user.New: %v", err)
			}
			if err := u.Register("alice", "alicepass1", nil, ""); err != nil {
				t.Fatalf("Register: %v", err)
			}
			mux := newTestMuxWithUsers(t, cfg.BaseUrl, u)

			parsed, _ := url.Parse(cfg.BaseUrl)
			form := url.Values{"username": {"alice"}, "password": {"alicepass1"}}
			req := httptest.NewRequest(http.MethodPost, parsed.Path+"/login", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			var session *http.Cookie
			for _, c := range rec.Result().Cookies() {
				if c.Name == "session" {
					session = c
				}
			}
			if session == nil {
				t.Fatalf("login = %d, no session cookie", rec.Code)
			}
			if session.Secure != tc.wantSecure {
				t.Errorf("session cookie Secure = %v, want %v", session.Secure, tc.wantSecure)
			}
			if want := int(defaultCookieTTL.Seconds()); session.MaxAge != want {
				t.Errorf("session cookie Max-Age = %d, want %d", session.MaxAge, want)
			}
		})
	}
}

// TestMuxWiring exercises the pattern registration under a prefix and at the
// host root: the prefix subtree serves, everything outside it 404s, and the
// bare prefix redirects onto the subtree root (which is what makes the cookie
// path "/idp/" reachable for a browser that requests "/idp").
func TestMuxWiring(t *testing.T) {
	tests := []struct {
		name     string
		baseUrl  string
		method   string
		path     string
		wantCode int
		wantLoc  string
	}{
		{name: "prefix root serves", baseUrl: "https://host/idp", method: "GET", path: "/idp/", wantCode: http.StatusOK},
		// The status code of the mux's trailing-slash redirect is an
		// implementation detail (301 or 307 depending on the Go version), so
		// a wantLoc without a wantCode asserts "any redirect to wantLoc".
		{name: "bare prefix redirects onto the subtree", baseUrl: "https://host/idp", method: "GET", path: "/idp", wantLoc: "/idp/"},
		{name: "host root is not served", baseUrl: "https://host/idp", method: "GET", path: "/", wantCode: http.StatusNotFound},
		{name: "unprefixed route is not served", baseUrl: "https://host/idp", method: "GET", path: "/login", wantCode: http.StatusNotFound},
		{name: "unknown path under the prefix 404s", baseUrl: "https://host/idp", method: "GET", path: "/idp/nonexistent", wantCode: http.StatusNotFound},
		{name: "login serves under the prefix", baseUrl: "https://host/idp", method: "GET", path: "/idp/login", wantCode: http.StatusOK},
		{name: "protected route redirects inside the prefix", baseUrl: "https://host/idp", method: "GET", path: "/idp/password", wantCode: http.StatusFound, wantLoc: "/idp/login"},
		{name: "discovery serves under the prefix", baseUrl: "https://host/idp", method: "GET", path: "/idp/.well-known/openid-configuration", wantCode: http.StatusOK},
		{name: "root serves without a prefix", baseUrl: "https://host", method: "GET", path: "/", wantCode: http.StatusOK},
		{name: "unknown path 404s without a prefix", baseUrl: "https://host", method: "GET", path: "/nonexistent", wantCode: http.StatusNotFound},
	}

	// One mux per distinct baseUrl; signing-key generation is too slow to
	// repeat for every request.
	muxes := map[string]http.Handler{}
	for _, tc := range tests {
		if muxes[tc.baseUrl] == nil {
			muxes[tc.baseUrl] = newTestMux(t, tc.baseUrl)
		}
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			muxes[tc.baseUrl].ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
			switch {
			case tc.wantCode != 0 && rec.Code != tc.wantCode:
				t.Errorf("%s %s = %d, want %d", tc.method, tc.path, rec.Code, tc.wantCode)
			case tc.wantCode == 0 && (rec.Code < 300 || rec.Code >= 400):
				t.Errorf("%s %s = %d, want a redirect", tc.method, tc.path, rec.Code)
			}
			if tc.wantLoc != "" {
				if loc := rec.Header().Get("Location"); loc != tc.wantLoc {
					t.Errorf("%s %s Location = %q, want %q", tc.method, tc.path, loc, tc.wantLoc)
				}
			}
		})
	}
}

// TestDiscoveryDocumentUnderPrefix checks that the URLs the discovery document
// advertises are the ones the mux actually serves.
func TestDiscoveryDocumentUnderPrefix(t *testing.T) {
	const baseUrl = "https://host/idp"
	mux := newTestMux(t, baseUrl)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/idp/.well-known/openid-configuration", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("discovery = %d, want 200", rec.Code)
	}

	var meta struct {
		Issuer                string `json:"issuer"`
		AuthorizationEndpoint string `json:"authorization_endpoint"`
		TokenEndpoint         string `json:"token_endpoint"`
		JWKsUri               string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &meta); err != nil {
		t.Fatalf("unmarshal discovery document: %v", err)
	}

	if meta.Issuer != baseUrl {
		t.Errorf("issuer = %q, want %q", meta.Issuer, baseUrl)
	}

	// Every advertised endpoint must resolve to a registered route.
	for name, endpoint := range map[string]string{
		"authorization_endpoint": meta.AuthorizationEndpoint,
		"token_endpoint":         meta.TokenEndpoint,
		"jwks_uri":               meta.JWKsUri,
	} {
		u, err := url.Parse(endpoint)
		if err != nil {
			t.Fatalf("parse %s %q: %v", name, endpoint, err)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, u.Path, nil))
		if rec.Code == http.StatusNotFound || rec.Code == http.StatusMovedPermanently {
			t.Errorf("%s %q is advertised but not served: got %d", name, endpoint, rec.Code)
		}
	}
}

// TestNewServer: a slow or oversized request must not hold a connection or
// memory without bound.
func TestNewServer(t *testing.T) {
	t.Run("limits", func(t *testing.T) {
		srv := newServer("127.0.0.1:8443", http.NotFoundHandler())
		if srv.Addr != "127.0.0.1:8443" {
			t.Errorf("Addr = %q, want the address it was given", srv.Addr)
		}
		for _, tc := range []struct {
			name      string
			got, want time.Duration
		}{
			{"ReadHeaderTimeout", srv.ReadHeaderTimeout, 5 * time.Second},
			{"ReadTimeout", srv.ReadTimeout, 30 * time.Second},
			{"WriteTimeout", srv.WriteTimeout, 30 * time.Second},
			{"IdleTimeout", srv.IdleTimeout, 120 * time.Second},
		} {
			if tc.got != tc.want {
				t.Errorf("%s = %v, want %v", tc.name, tc.got, tc.want)
			}
		}
		if srv.MaxHeaderBytes != 64<<10 {
			t.Errorf("MaxHeaderBytes = %d, want %d", srv.MaxHeaderBytes, 64<<10)
		}
	})

	t.Run("request body", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			size   int
			wantOK bool
		}{
			{"at the limit", 64 << 10, true},
			{"over the limit", 64<<10 + 1, false},
		} {
			srv := newServer(":8080", http.HandlerFunc(func(res http.ResponseWriter, req *http.Request) {
				if err := req.ParseForm(); err != nil {
					http.Error(res, err.Error(), http.StatusBadRequest)
				}
			}))
			body := "a=" + strings.Repeat("x", tc.size-2)
			req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rec := httptest.NewRecorder()
			srv.Handler.ServeHTTP(rec, req)
			if gotOK := rec.Code == http.StatusOK; gotOK != tc.wantOK {
				t.Errorf("%s: a %d-byte form = %d, want ok %v", tc.name, tc.size, rec.Code, tc.wantOK)
			}
		}
	})
}

// TestResponseHeaders: no page may be framed or content-sniffed, and a page
// that shows an account, a secret or a form for one, its errors included, must
// not be kept by a browser or proxy cache.
func TestResponseHeaders(t *testing.T) {
	u, err := user.New(user.Config{UserAdminGroup: "admin", SelfRegistration: true})
	if err != nil {
		t.Fatalf("user.New: %v", err)
	}
	if err := u.Register("alice", "alicepass1", []string{"admin"}, ""); err != nil {
		t.Fatalf("Register: %v", err)
	}
	mux := newTestMuxWithUsers(t, "https://host/idp", u)

	form := url.Values{"username": {"alice"}, "password": {"alicepass1"}}
	login := httptest.NewRequest(http.MethodPost, "/idp/login", strings.NewReader(form.Encode()))
	login.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, login)
	var session *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "session" {
			session = c
		}
	}
	if session == nil {
		t.Fatalf("login = %d, no session cookie", rec.Code)
	}

	code := url.Values{"scope": {"openid"}, "response_type": {"code"}, "client_id": {"c"}, "redirect_uri": {"https://rp/cb"}}
	implicit := url.Values{"scope": {"openid"}, "response_type": {"id_token"}, "client_id": {"c"}, "redirect_uri": {"https://rp/cb"}, "nonce": {"n"}}
	registration := func(confirm string) url.Values {
		return url.Values{"username": {"carol"}, "email": {"carol@example.com"}, "password": {"carolpass1"}, "password_confirm": {confirm}}
	}
	tests := []struct {
		method, path string
		authed       bool
		form         url.Values
		wantStatus   int // checked when set
		wantNoStore  bool
	}{
		{method: "GET", path: "/idp/", authed: true, wantNoStore: true},
		{method: "GET", path: "/idp/", wantNoStore: true},
		{method: "GET", path: "/idp/admin", authed: true, wantNoStore: true},
		{method: "GET", path: "/idp/admin", wantNoStore: true},
		{method: "GET", path: "/idp/admin/users/api", authed: true, wantNoStore: true},
		{method: "GET", path: "/idp/admin/users/api", wantNoStore: true},
		{method: "GET", path: "/idp/admin/register", authed: true, wantNoStore: true},
		{method: "POST", path: "/idp/admin/users/reset-link", authed: true, wantNoStore: true},
		{method: "POST", path: "/idp/admin/users/reset-link", wantNoStore: true},
		{method: "POST", path: "/idp/admin/users/delete", authed: true, wantNoStore: true},
		{method: "GET", path: "/idp/password", authed: true, wantNoStore: true},
		{method: "GET", path: "/idp/password", wantNoStore: true},
		{method: "GET", path: "/idp/set-password?token=t", wantNoStore: true},
		{method: "GET", path: "/idp/set-password", wantNoStore: true},
		{method: "POST", path: "/idp/set-password", wantNoStore: true},
		{method: "GET", path: "/idp/oidc/userinfo", wantNoStore: true},
		{method: "GET", path: "/idp/oidc/auth?" + code.Encode(), authed: true, wantStatus: http.StatusFound, wantNoStore: true},
		{method: "GET", path: "/idp/oidc/auth?" + implicit.Encode(), authed: true, wantStatus: http.StatusFound, wantNoStore: true},
		{method: "GET", path: "/idp/oidc/auth?" + code.Encode(), wantStatus: http.StatusOK, wantNoStore: true},
		{method: "GET", path: "/idp/login", wantNoStore: true},
		{method: "POST", path: "/idp/login", form: form, wantStatus: http.StatusFound, wantNoStore: true},
		{method: "POST", path: "/idp/login", form: url.Values{"username": {"alice"}, "password": {"wrong"}}, wantStatus: http.StatusUnauthorized, wantNoStore: true},
		{method: "POST", path: "/idp/register", form: registration("carolpass1"), wantStatus: http.StatusCreated, wantNoStore: true},
		{method: "POST", path: "/idp/register", form: registration("other"), wantStatus: http.StatusBadRequest, wantNoStore: true},
		{method: "POST", path: "/idp/logout", authed: true, wantStatus: http.StatusFound, wantNoStore: true},
		{method: "GET", path: "/idp/.well-known/openid-configuration"},
		{method: "POST", path: "/idp/token", wantStatus: http.StatusBadRequest, wantNoStore: true},
		{method: "GET", path: "/idp/nonexistent", wantNoStore: true},
		{method: "GET", path: "/idp"},
		{method: "GET", path: "/outside"},
	}
	for _, tc := range tests {
		name := tc.method + " " + tc.path
		if tc.authed {
			name += " signed in"
		}
		if tc.wantStatus != 0 {
			name += " " + strconv.Itoa(tc.wantStatus)
		}
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.form.Encode()))
			if tc.form != nil {
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			if tc.authed {
				req.AddCookie(session)
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if tc.wantStatus != 0 && rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantStatus)
			}
			// the headers sent with the status, not the map a handler could
			// still change after it
			h := rec.Result().Header
			for name, want := range map[string]string{
				"Content-Security-Policy": "frame-ancestors 'none'",
				"X-Frame-Options":         "DENY",
				"X-Content-Type-Options":  "nosniff",
			} {
				if got := h.Get(name); got != want {
					t.Errorf("%s = %q (status %d), want %q", name, got, rec.Code, want)
				}
			}
			if gotNoStore := h.Get("Cache-Control") == "no-store"; gotNoStore != tc.wantNoStore {
				t.Errorf("Cache-Control = %q (status %d), want no-store %v", h.Get("Cache-Control"), rec.Code, tc.wantNoStore)
			}
		})
	}
}

func TestSessionLimits(t *testing.T) {
	const week = 7 * 24 * time.Hour

	tests := []struct {
		name    string
		cfg     sessionConfig
		want    sessionLimits
		wantErr bool
	}{
		{"a week by default", sessionConfig{}, sessionLimits{cookie: week, Config: session.Config{AbsoluteTTL: week}}, false},
		{"the absolute limit follows the cookie", sessionConfig{CookieTTL: "2h"}, sessionLimits{cookie: 2 * time.Hour, Config: session.Config{AbsoluteTTL: 2 * time.Hour}}, false},
		{"zero disables a limit", sessionConfig{IdleTTL: "0", AbsoluteTTL: "0"}, sessionLimits{cookie: week}, false},
		{"each limit set", sessionConfig{CookieTTL: "8h", IdleTTL: "30m", AbsoluteTTL: "12h"}, sessionLimits{cookie: 8 * time.Hour, Config: session.Config{IdleTTL: 30 * time.Minute, AbsoluteTTL: 12 * time.Hour}}, false},
		{"a cookie shorter than a second", sessionConfig{CookieTTL: "500ms"}, sessionLimits{}, true},
		{"a negative limit", sessionConfig{IdleTTL: "-1h"}, sessionLimits{}, true},
		{"not a Go duration", sessionConfig{AbsoluteTTL: "7d"}, sessionLimits{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.cfg.limits()
			if (err != nil) != tt.wantErr {
				t.Fatalf("limits() err = %v, wantErr %t", err, tt.wantErr)
			}
			if err == nil && got != tt.want {
				t.Errorf("limits() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

type cleanUpFunc func()

func (f cleanUpFunc) CleanUp() { f() }

func TestSweep_SweepsUntilTheContextEnds(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	swept := false

	sweep(ctx, time.Millisecond, cleanUpFunc(func() {
		swept = true
		cancel()
	}))

	if !swept {
		t.Error("the store was not swept")
	}
}

// loadAndValidate writes a minimal config with the given server block, then
// loads and validates it the way main() does.
func loadAndValidate(t *testing.T, server map[string]any) (config, error) {
	t.Helper()

	raw, err := json.Marshal(map[string]any{
		"baseUrl":    "https://host",
		"clients":    []map[string]string{{"id": "c", "redirectUri": "https://rp/cb", "clientSecret": "s"}},
		"signingKey": map[string]any{"generateIfMissing": true},
		"server":     server,
	})
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("CONFIG", cfgPath)

	cfg, err := LoadConfig()
	if err != nil {
		return cfg, err
	}
	return cfg, cfg.Validate()
}

func TestServerConfig(t *testing.T) {
	tests := map[string]struct {
		server  map[string]any
		want    serverConfig
		wantErr bool
	}{
		"the listen address defaults to :8080": {server: map[string]any{}, want: serverConfig{ListenAddr: ":8080"}},
		"a listenAddr with a port is kept": {
			server: map[string]any{"listenAddr": "127.0.0.1:8443"}, want: serverConfig{ListenAddr: "127.0.0.1:8443"},
		},
		"a listenAddr without a port is rejected":     {server: map[string]any{"listenAddr": "8080"}, wantErr: true},
		"a listenAddr with an empty port is rejected": {server: map[string]any{"listenAddr": "127.0.0.1:"}, wantErr: true},
		"a certificate with its key is accepted": {
			server: map[string]any{"tls": map[string]string{"certFile": "tls.crt", "keyFile": "tls.key"}},
			want:   serverConfig{ListenAddr: ":8080", TLS: tlsConfig{CertFile: "tls.crt", KeyFile: "tls.key"}},
		},
		"a certificate without a key is rejected": {
			server: map[string]any{"tls": map[string]string{"certFile": "tls.crt"}}, wantErr: true,
		},
		"a key without a certificate is rejected": {
			server: map[string]any{"tls": map[string]string{"keyFile": "tls.key"}}, wantErr: true,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			cfg, err := loadAndValidate(t, tc.server)
			if tc.wantErr {
				if err == nil {
					t.Fatal("config accepted, want an error")
				}
				return
			}
			if err != nil {
				t.Fatalf("config rejected: %v", err)
			}
			if cfg.Server != tc.want {
				t.Errorf("server config = %+v, want %+v", cfg.Server, tc.want)
			}
		})
	}
}

func TestServe_RefusesToStartWithoutItsCertificate(t *testing.T) {
	srv := newServer("127.0.0.1:0", http.NotFoundHandler())
	// reached only if serve fell back to plain HTTP and is listening
	defer time.AfterFunc(time.Second, func() { _ = srv.Close() }).Stop()
	dir := t.TempDir()

	err := serve(srv, tlsConfig{CertFile: filepath.Join(dir, "tls.crt"), KeyFile: filepath.Join(dir, "tls.key")})
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("serve = %v, want the missing certificate's error", err)
	}
}
