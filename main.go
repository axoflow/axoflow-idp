// Copyright © 2025 Axoflow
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
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"time"

	"github.com/axoflow/axoflow-idp/internal/codestore"
	"github.com/axoflow/axoflow-idp/internal/refreshstore"
	"github.com/axoflow/axoflow-idp/internal/resettoken"
	"github.com/axoflow/axoflow-idp/internal/routes"
	"github.com/axoflow/axoflow-idp/internal/session"
	"github.com/axoflow/axoflow-idp/internal/tokenstore"
	"github.com/axoflow/axoflow-idp/pkg/keychain"
	"github.com/axoflow/axoflow-idp/pkg/oidc"
	"github.com/axoflow/axoflow-idp/pkg/user"
)

// passwordResetLinkTTL is how long an admin-generated password-reset link
// stays valid. Kept short to limit the window of a leaked link.
const passwordResetLinkTTL = time.Hour

const (
	defaultCookieTTL          = 7 * 24 * time.Hour
	defaultRefreshIdleTTL     = 7 * 24 * time.Hour
	defaultRefreshAbsoluteTTL = 30 * 24 * time.Hour
	sweepInterval             = time.Hour
)

// sessionConfig holds Go duration strings such as "168h".
type sessionConfig struct {
	CookieTTL   string `json:"cookieTTL,omitempty"`
	IdleTTL     string `json:"idleTTL,omitempty"`
	AbsoluteTTL string `json:"absoluteTTL,omitempty"`
}

type sessionLimits struct {
	cookie time.Duration
	session.Config
}

func (c sessionConfig) limits() (sessionLimits, error) {
	var (
		limits sessionLimits
		err    error
	)

	if limits.cookie, err = parseLimit("session.cookieTTL", c.CookieTTL, defaultCookieTTL); err != nil {
		return limits, err
	}
	// Max-Age counts whole seconds, and a Max-Age of 0 makes a cookie that lasts until the browser closes
	if limits.cookie < time.Second {
		return limits, fmt.Errorf("session.cookieTTL %q must be at least 1s", c.CookieTTL)
	}

	if limits.IdleTTL, err = parseLimit("session.idleTTL", c.IdleTTL, 0); err != nil {
		return limits, err
	}
	if limits.AbsoluteTTL, err = parseLimit("session.absoluteTTL", c.AbsoluteTTL, limits.cookie); err != nil {
		return limits, err
	}

	return limits, nil
}

func parseLimit(name, value string, fallback time.Duration) (time.Duration, error) {
	if value == "" {
		return fallback, nil
	}

	limit, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	if limit < 0 {
		return 0, fmt.Errorf("%s %q must not be negative", name, value)
	}

	return limit, nil
}

// refreshConfig holds Go duration strings, as sessionConfig does.
type refreshConfig struct {
	Enabled     bool   `json:"enabled,omitempty"`
	IdleTTL     string `json:"idleTTL,omitempty"`
	AbsoluteTTL string `json:"absoluteTTL,omitempty"`
}

func (c refreshConfig) limits() (refreshstore.Config, error) {
	var (
		limits refreshstore.Config
		err    error
	)

	if limits.IdleTTL, err = parseLimit("refreshTokens.idleTTL", c.IdleTTL, defaultRefreshIdleTTL); err != nil {
		return limits, err
	}
	if limits.AbsoluteTTL, err = parseLimit("refreshTokens.absoluteTTL", c.AbsoluteTTL, defaultRefreshAbsoluteTTL); err != nil {
		return limits, err
	}
	// unlike a session limit, 0 does not lift this one: a refresh token always expires
	if limits.IdleTTL == 0 || limits.AbsoluteTTL == 0 {
		return limits, errors.New("refreshTokens.idleTTL and refreshTokens.absoluteTTL must be above 0")
	}

	return limits, nil
}

// sweep drops what has expired from the in-memory stores: an entry nobody presents again is otherwise kept until a restart.
func sweep(ctx context.Context, interval time.Duration, stores ...interface{ CleanUp() }) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for _, store := range stores {
				store.CleanUp()
			}
		}
	}
}

type config struct {
	BaseUrl    string             `json:"baseUrl"`
	Clients    []oidc.Client      `json:"clients"`
	Users      *user.Config       `json:"users,omitempty"`
	Token      *tokenstore.Config `json:"token,omitempty"`
	Session    sessionConfig      `json:"session"`
	SigningKey struct {
		FilePath          string `json:"filePath,omitempty"`
		GenerateIfMissing bool   `json:"generateIfMissing,omitempty"`
	} `json:"signingKey"`
	RefreshTokens refreshConfig `json:"refreshTokens"`
}

func LoadConfig() (cfg config, err error) {
	configPath := os.Getenv("CONFIG")
	if configPath == "" {
		configPath = "config.json"
	}

	data, err := os.ReadFile(configPath)
	if err != nil {
		return
	}

	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("failed to unmarshal config: %w", err)
	}

	cfg.BaseUrl = strings.TrimRight(cfg.BaseUrl, "/")

	if cfg.Users == nil {
		cfg.Users = &user.Config{}
	}

	if cfg.Token == nil {
		cfg.Token = &tokenstore.Config{
			TTL: 24 * time.Hour,
		}
	}

	return
}

func (c *config) Validate() error {
	if c.BaseUrl == "" {
		return errors.New("baseUrl is required")
	}

	parsedUrl, err := url.Parse(c.BaseUrl)
	if err != nil {
		return fmt.Errorf("baseUrl is invalid: %w", err)
	}

	if parsedUrl.Scheme != "http" && parsedUrl.Scheme != "https" {
		return errors.New("baseUrl must start with http:// or https://")
	}

	if parsedUrl.RawQuery != "" || parsedUrl.Fragment != "" {
		return errors.New("baseUrl must not contain a query or fragment")
	}

	// The path becomes a ServeMux pattern prefix and is echoed into every
	// redirect, cookie and link. An unclean path ("//idp", "/idp/../x") would
	// register patterns the path-cleaning mux can never match — the server
	// would start and then 404 every request — and "{" or "}" is ServeMux
	// wildcard syntax that panics at registration. A percent-encoded path
	// would decode here and re-emit unencoded in headers. Reject them all.
	if p := parsedUrl.Path; p != "" {
		if p != parsedUrl.EscapedPath() || p != path.Clean(p) || strings.ContainsAny(p, "{}") {
			return errors.New("baseUrl path must be a clean, unescaped path such as /idp")
		}
	}

	if len(c.Clients) == 0 {
		return errors.New("at least one client is required")
	}

	for i, client := range c.Clients {
		if client.Id == "" {
			return fmt.Errorf("client %d: id is required", i)
		}
		if client.RedirectUri == "" {
			return fmt.Errorf("client %d (%s): redirectUri is required", i, client.Id)
		}
		if !strings.HasPrefix(client.RedirectUri, "http://") && !strings.HasPrefix(client.RedirectUri, "https://") {
			return fmt.Errorf("client %d (%s): redirectUri must start with http:// or https://", i, client.Id)
		}
		if client.ClientSecret == "" {
			return fmt.Errorf("client %d (%s): clientSecret is required", i, client.Id)
		}
	}

	if !c.SigningKey.GenerateIfMissing && c.SigningKey.FilePath == "" {
		return errors.New("signingKey.filePath is required when generateIfMissing is false")
	}

	if c.Users != nil && c.Users.AllowBootstrap {
		if c.Users.Static {
			return errors.New("users.allowBootstrap cannot be combined with users.static (read-only database)")
		}
		if c.Users.FilePath == "" {
			return errors.New("users.allowBootstrap requires users.filePath: without a persistent database the bootstrap window would reopen on every restart")
		}
	}

	return nil
}

// newMux registers every route under pathPrefix, so the same binary can be
// served from the host root or from a prefix such as /idp. A reverse proxy in
// front of it must pass the prefix through rather than strip it. Every
// response gets routes.ResponseHeaders.
func newMux(r *routes.Routes, pathPrefix string, u *user.User) http.Handler {
	mux := http.NewServeMux()
	handle := func(pattern string, handler http.HandlerFunc) {
		mux.HandleFunc(pathPrefix+pattern, handler)
	}
	// for the routes that show an account, a secret or a form for one, or
	// that sign in or out
	handlePrivate := func(pattern string, handler http.HandlerFunc) {
		handle(pattern, routes.NoStore(handler))
	}

	rootPath := pathPrefix + "/"
	handlePrivate("/", func(res http.ResponseWriter, req *http.Request) {
		if req.URL.Path != rootPath {
			r.NotFound(res, req)
			return
		}
		r.Index(res, req)
	})
	handle("/.well-known/openid-configuration", r.WellKnownOpenIdConfiguration)
	handlePrivate("/login", r.Login)
	handlePrivate("/logout", r.Logout)
	handlePrivate("/oidc/auth", r.OidcAuth)
	handle("/oidc/jwks", r.OidcJwks)
	handlePrivate("/oidc/userinfo", r.OidcUserinfo)
	handlePrivate("/token", r.OidcToken)
	handle("/revoke", r.OidcRevoke)

	// In static mode the user database is read-only, so no route that mutates
	// it is registered (registration, password changes/resets, group updates,
	// deletion). Only read endpoints remain.
	if u.Static {
		slog.Info("user database is static (read-only); user-mutating routes are disabled")
	}

	if (u.SelfRegistration || u.AllowBootstrap) && !u.Static {
		if u.SelfRegistration {
			slog.Info("self-registration is enabled")
		} else {
			slog.Info("bootstrap registration is enabled while the user database is empty")
		}
		handlePrivate("/register", r.Register)
	}

	if !u.Static {
		handlePrivate("/password", r.ChangePassword)
		handlePrivate("/set-password", r.SetPassword)
	}

	if u.UserAdminGroup != "" {
		handlePrivate("/admin", r.AdminPanel)
		handlePrivate("/admin/users/api", r.AdminUsersAPI)
		if !u.Static {
			handlePrivate("/admin/register", r.AdminRegister)
			handlePrivate("/admin/users/delete", r.AdminDeleteUser)
			handlePrivate("/admin/users/reset-password", r.AdminResetPassword)
			handlePrivate("/admin/users/update-groups", r.AdminUpdateUserGroups)
			handlePrivate("/admin/users/reset-link", r.AdminCreateResetLink)
		}
	} else {
		slog.Warn("user admin group is not set; admin routes are disabled")
	}

	return routes.ResponseHeaders(mux)
}

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))

	cfg, err := LoadConfig()
	if err != nil {
		slog.Error("failed to load config", "error", err)
		os.Exit(1)
	}

	if err := cfg.Validate(); err != nil {
		slog.Error("invalid config", "error", err)
		os.Exit(1)
	}
	limits, err := cfg.Session.limits()
	if err != nil {
		slog.Error("invalid config", "error", err)
		os.Exit(1)
	}
	refreshLimits, err := cfg.RefreshTokens.limits()
	if err != nil {
		slog.Error("invalid config", "error", err)
		os.Exit(1)
	}

	oidcConfig := oidc.Config{
		BaseUrl:           cfg.BaseUrl,
		Clients:           cfg.Clients,
		Keychain:          keychain.New(),
		SigningKeyPath:    cfg.SigningKey.FilePath,
		GenerateIfMissing: cfg.SigningKey.GenerateIfMissing,
		RefreshTokens:     cfg.RefreshTokens.Enabled,
	}
	o, err := oidc.New(oidcConfig)
	if err != nil {
		slog.Error("failed to create OIDC provider", "error", err)
		os.Exit(1)
	}

	u, err := user.New(*cfg.Users)
	if err != nil {
		slog.Error("failed to create user manager", "error", err)
		os.Exit(1)
	}

	if limits.AbsoluteTTL != 0 && o.IDTokenTTL() > limits.AbsoluteTTL {
		slog.Warn("the ID token outlives the session; relying parties accept it until it expires",
			"id_token_ttl", o.IDTokenTTL().String(), "session_absolute_ttl", limits.AbsoluteTTL.String())
	}

	routesCfg := baseRoutesConfig(cfg.BaseUrl, limits.cookie)
	pathPrefix := routesCfg.PathPrefix
	routesCfg.Oidc = o
	routesCfg.Session = session.New(limits.Config)
	routesCfg.User = u
	routesCfg.CodeStore = codestore.New()
	routesCfg.TokenStore = tokenstore.New(*cfg.Token)
	routesCfg.RefreshStore = refreshstore.New(refreshLimits)
	routesCfg.ResetTokens = resettoken.New(passwordResetLinkTTL)
	r, err := routes.New(routesCfg)
	if err != nil {
		slog.Error("failed to create routes", "error", err)
		os.Exit(1)
	}

	go sweep(context.Background(), sweepInterval, routesCfg.Session, routesCfg.CodeStore, routesCfg.RefreshStore)

	srv := newServer(newMux(r, pathPrefix, u))

	slog.Info("listening", "addr", srv.Addr)
	if err := srv.ListenAndServe(); err != nil {
		slog.Error("server error", "error", err)
		os.Exit(1)
	}
}

// baseRoutesConfig is the part of the routes configuration that follows from
// the configuration: baseUrl, which Validate has already parsed, and the
// session cookie's lifetime; the caller adds the stores.
func baseRoutesConfig(baseUrl string, cookieTTL time.Duration) routes.Config {
	parsed, _ := url.Parse(baseUrl)
	return routes.Config{
		BaseURL:    baseUrl,
		PathPrefix: parsed.Path,
		// url.Parse lowercases the scheme, so "HTTPS://" counts as https too.
		SecureCookies: parsed.Scheme == "https",
		CookieTTL:     cookieTTL,
	}
}

// maxRequestBytes bounds a request's body and its headers; the largest form
// the IdP takes, a sign-in or an admin's user edit, is far smaller.
const maxRequestBytes = 64 << 10

// newServer is the HTTP server for handler. Without the timeouts a client
// that sends its request slowly, or never reads the response, holds a
// connection and its goroutine forever.
func newServer(handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              ":8080",
		Handler:           http.MaxBytesHandler(handler, maxRequestBytes),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    maxRequestBytes,
	}
}
