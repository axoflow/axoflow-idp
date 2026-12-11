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

package oidc

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/axoflow/axoflow-idp/pkg/keychain"
	"github.com/axoflow/axoflow-idp/pkg/user"
	"github.com/go-jose/go-jose/v4"
)

const (
	SigningKeyKid = "oidc-signing-key"

	defaultIDTokenTTL = 24 * time.Hour

	codeChallengeMethodS256 = "S256"
)

type Client struct {
	Id           string   `json:"id"`
	Name         string   `json:"name"`
	RedirectUri  string   `json:"redirectUri"`
	RedirectUris []string `json:"redirectUris,omitempty"`
	ClientSecret string   `json:"clientSecret"`
}

// registeredRedirectUris returns every redirect URI registered for the client:
// the singular redirectUri (if set) plus any in the redirectUris list.
func (c Client) registeredRedirectUris() []string {
	uris := make([]string, 0, len(c.RedirectUris)+1)
	if c.RedirectUri != "" {
		uris = append(uris, c.RedirectUri)
	}
	return append(uris, c.RedirectUris...)
}

// authenticates reports whether secret is the client's secret. A client
// configured without one authenticates nobody: an empty secret would
// otherwise match an empty client_secret.
func (c Client) authenticates(secret string) bool {
	return c.ClientSecret != "" && subtle.ConstantTimeCompare([]byte(c.ClientSecret), []byte(secret)) == 1
}

// allowsRedirect reports whether uri exactly matches one of the client's
// registered redirect URIs. Matching is an exact string comparison per
// RFC 6749 §3.1.2.3 / RFC 9700 §4.1.1 — no prefix or pattern matching.
func (c Client) allowsRedirect(uri string) bool {
	return slices.Contains(c.registeredRedirectUris(), uri)
}

type Oidc struct {
	baseUrl    string
	clients    []Client
	keychain   *keychain.Keychain
	signer     jose.Signer
	idTokenTTL time.Duration
	// keySecret is the SHA-256 of the signing key, the root of DeriveKey.
	keySecret     [sha256.Size]byte
	refreshTokens bool
}

type Config struct {
	BaseUrl           string
	Clients           []Client
	Keychain          *keychain.Keychain
	SigningKeyPath    string
	GenerateIfMissing bool
	RefreshTokens     bool
}

func New(cfg Config) (*Oidc, error) {
	var signingKey *jose.JSONWebKey

	if cfg.SigningKeyPath != "" {
		data, err := os.ReadFile(cfg.SigningKeyPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				if cfg.GenerateIfMissing {
					key, err := generateSigningKey(cfg.Keychain, cfg.SigningKeyPath)
					if err != nil {
						return nil, fmt.Errorf("failed to generate signing key: %w", err)
					}
					signingKey = key
				} else {
					return nil, fmt.Errorf("signing key file not found and GenerateIfMissing is false: %w", err)
				}
			} else {
				return nil, fmt.Errorf("failed to read signing key: %w", err)
			}
		} else {
			var key jose.JSONWebKey
			if err := json.Unmarshal(data, &key); err != nil {
				return nil, fmt.Errorf("failed to unmarshal signing key: %w", err)
			}
			signingKey = &key
			slog.Info("loaded signing key", "path", cfg.SigningKeyPath)
		}
	} else {
		if cfg.GenerateIfMissing {
			key, err := generateSigningKey(cfg.Keychain, "signing-key.json")
			if err != nil {
				return nil, fmt.Errorf("failed to generate signing key: %w", err)
			}
			signingKey = key
		}
	}

	if signingKey == nil {
		return nil, errors.New("no signing key available")
	}

	cfg.Keychain.Add(*signingKey)

	der, err := x509.MarshalPKCS8PrivateKey(signingKey.Key)
	if err != nil {
		return nil, fmt.Errorf("failed to encode signing key: %w", err)
	}

	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.RS256,
		Key:       signingKey,
	}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", SigningKeyKid))
	if err != nil {
		return nil, fmt.Errorf("failed to create signer: %w", err)
	}

	return &Oidc{
		baseUrl:       cfg.BaseUrl,
		clients:       cfg.Clients,
		keychain:      cfg.Keychain,
		signer:        signer,
		idTokenTTL:    defaultIDTokenTTL,
		refreshTokens: cfg.RefreshTokens,
		keySecret:     sha256.Sum256(der),
	}, nil
}

// DeriveKey returns a secret for label that stays the same across restarts
// for as long as the signing key does.
func (o *Oidc) DeriveKey(label string) []byte {
	mac := hmac.New(sha256.New, o.keySecret[:])
	mac.Write([]byte(label))
	return mac.Sum(nil)
}

func (o *Oidc) IDTokenTTL() time.Duration {
	return o.idTokenTTL
}

func generateSigningKey(keychain *keychain.Keychain, signingKeyPath string) (*jose.JSONWebKey, error) {
	slog.Info("generating new signing key")
	key, err := keychain.Create(SigningKeyKid)
	if err != nil {
		return nil, fmt.Errorf("failed to create key in keychain: %w", err)
	}

	keyJSON, err := key.MarshalJSON()
	if err != nil {
		return nil, fmt.Errorf("failed to marshal key: %w", err)
	}
	slog.Info("generated new signing key", "kid", key.KeyID)

	if err := os.WriteFile(signingKeyPath, keyJSON, 0600); err != nil {
		return nil, fmt.Errorf("failed to save signing key to %s: %w", signingKeyPath, err)
	}
	slog.Info("saved signing key", "path", signingKeyPath)

	return &key, nil
}

type ClientInfo struct {
	Name string
	URL  string
}

func (o *Oidc) FirstClient() *ClientInfo {
	if len(o.clients) == 0 {
		return nil
	}
	uris := o.clients[0].registeredRedirectUris()
	if len(uris) == 0 {
		return nil
	}
	u, err := url.Parse(uris[0])
	if err != nil || u.Host == "" {
		return nil
	}
	return &ClientInfo{
		Name: o.clients[0].Name,
		URL:  u.Scheme + "://" + u.Host,
	}
}

type AuthenticationRequest struct {
	Scope        string
	ResponseType string
	ClientID     string
	RedirectUri  string
	Nonce        string
	State        string

	CodeChallenge       string
	CodeChallengeMethod string
}

type IDTokenPayload struct {
	Issuer     string   `json:"iss"`
	Subject    string   `json:"sub"`
	Audience   string   `json:"aud"`
	Expiration int64    `json:"exp"`
	IssuedAt   int64    `json:"iat"`
	Nonce      string   `json:"nonce,omitempty"`
	Name       string   `json:"name"`
	Groups     []string `json:"groups"`
	Email      string   `json:"email"`
}

type authMethod string

const (
	AuthMethodClientSecretPost authMethod = "client_secret_post"
)

type OpenIDProviderMetadata struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	JWKsUri                           string   `json:"jwks_uri"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	SubjectTypesSupported             []string `json:"subject_types_supported"`
	IdTokenSigningAlgValuesSupported  []string `json:"id_token_signing_alg_values_supported"`
	TokenURL                          string   `json:"token_endpoint"`
	EndSessionEndpoint                string   `json:"end_session_endpoint,omitempty"`
	ScopesSupported                   []string `json:"scopes_supported,omitempty"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported,omitempty"`
	UserinfoEndpoint                  string   `json:"userinfo_endpoint,omitempty"`
	RevocationEndpoint                string   `json:"revocation_endpoint,omitempty"`
}

func (o *Oidc) GetOpenIDProviderMetadata() OpenIDProviderMetadata {
	scopes := []string{"openid", "profile", "email"}
	if o.refreshTokens {
		scopes = append(scopes, "offline_access")
	}

	return OpenIDProviderMetadata{
		Issuer:                o.baseUrl,
		AuthorizationEndpoint: o.baseUrl + "/oidc/auth",
		JWKsUri:               o.baseUrl + "/oidc/jwks",
		UserinfoEndpoint:      o.baseUrl + "/oidc/userinfo",
		TokenURL:              o.baseUrl + "/token",
		ResponseTypesSupported: []string{
			"id_token",
			"code",
		},
		CodeChallengeMethodsSupported: []string{
			codeChallengeMethodS256,
		},
		ScopesSupported: scopes,
		SubjectTypesSupported: []string{
			"public",
		},
		IdTokenSigningAlgValuesSupported: []string{
			string(jose.RS256),
		},
		TokenEndpointAuthMethodsSupported: []string{
			string(AuthMethodClientSecretPost),
		},
		EndSessionEndpoint: o.baseUrl + "/logout",
		RevocationEndpoint: o.baseUrl + "/revoke",
	}
}

func (o *Oidc) getClient(clientId string) (Client, bool) {
	idx := slices.IndexFunc(o.clients, func(c Client) bool {
		return c.Id == clientId
	})

	if idx == -1 {
		return Client{}, false
	}

	return o.clients[idx], true
}

func (o *Oidc) GetPublicKeys() []jose.JSONWebKey {
	jwks := o.keychain.GetAll()
	publicKeys := make([]jose.JSONWebKey, len(jwks))
	for i, jwk := range jwks {
		publicKeys[i] = jwk.Public()
	}
	return publicKeys
}

// ValidateRedirect validates the client and its redirect_uri. It must be
// checked before redirecting anything back to redirect_uri, so that an
// unregistered URI is rejected in place rather than turned into an open
// redirect (RFC 6749 §4.1.2.1).
func (o *Oidc) ValidateRedirect(clientID, redirectUri string) error {
	client, ok := o.getClient(clientID)
	if !ok {
		return errors.New("access_denied")
	}

	if !client.allowsRedirect(redirectUri) {
		return errors.New("invalid_redirect_uri")
	}

	return nil
}

// AuthError is an authorization error that explains its code in an error_description (RFC 6749 §4.1.2.1).
type AuthError struct {
	Code        string
	Description string
}

func (e AuthError) Error() string {
	return e.Code
}

func (o *Oidc) ValidateAuthenticationRequest(req AuthenticationRequest) error {
	if !slices.Contains(strings.Fields(req.Scope), "openid") {
		return errors.New("invalid_scope")
	}

	if req.ResponseType != "id_token" && req.ResponseType != "code" {
		return errors.New("unsupported_response_type")
	}

	// an omitted method means plain (RFC 7636 §4.3), which is not supported
	if req.CodeChallenge != "" && req.CodeChallengeMethod != codeChallengeMethodS256 {
		return AuthError{Code: "invalid_request", Description: "code_challenge_method must be S256"}
	}

	return o.ValidateRedirect(req.ClientID, req.RedirectUri)
}

func (o *Oidc) GenerateIDToken(user user.UserInfo, clientID string, nonce string) (string, error) {
	payload, err := json.Marshal(IDTokenPayload{
		Issuer:     o.baseUrl,
		Subject:    user.ID,
		Audience:   clientID,
		Expiration: time.Now().Add(o.idTokenTTL).Unix(),
		IssuedAt:   time.Now().Unix(),
		Nonce:      nonce,
		Name:       user.Username,
		Groups:     user.Groups,
		Email:      user.Email,
	})
	if err != nil {
		return "", err
	}

	jws, err := o.signer.Sign(payload)
	if err != nil {
		return "", err
	}

	return jws.CompactSerialize()
}

type TokenRequest struct {
	GrantType    string
	ClientID     string
	ClientSecret string
	RedirectUri  string
	Code         string
	CodeVerifier string
	RefreshToken string
}

// CodeChallenge is the S256 code_challenge of the request's code_verifier (RFC 7636 §4.6), empty without one.
func (r TokenRequest) CodeChallenge() string {
	if r.CodeVerifier == "" {
		return ""
	}

	sum := sha256.Sum256([]byte(r.CodeVerifier))

	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type RevocationRequest struct {
	Token        string
	ClientID     string
	ClientSecret string
}

type UserinfoResponse struct {
	Subject string   `json:"sub"`
	Name    string   `json:"name,omitempty"`
	Email   string   `json:"email,omitempty"`
	Groups  []string `json:"groups,omitempty"`
}

// Token-endpoint error codes per RFC 6749 §5.2; the string is the code sent to the client.
var (
	ErrInvalidRequest       = errors.New("invalid_request")
	ErrInvalidClient        = errors.New("invalid_client")
	ErrInvalidGrant         = errors.New("invalid_grant")
	ErrUnsupportedGrantType = errors.New("unsupported_grant_type")
)

// GrantsRefresh reports whether an authentication request with this scope gets a refresh token.
func (o *Oidc) GrantsRefresh(scope string) bool {
	return o.refreshTokens && slices.Contains(strings.Fields(scope), "offline_access")
}

func (o *Oidc) ValidateTokenRequest(req TokenRequest) error {
	refresh := o.refreshTokens && req.GrantType == "refresh_token"
	if req.GrantType != "authorization_code" && !refresh {
		return ErrUnsupportedGrantType
	}

	client, ok := o.getClient(req.ClientID)
	if !ok {
		return ErrInvalidClient
	}

	if !client.authenticates(req.ClientSecret) {
		return ErrInvalidClient
	}

	if refresh {
		if req.RefreshToken == "" {
			return ErrInvalidRequest
		}

		return nil
	}

	if !client.allowsRedirect(req.RedirectUri) {
		return ErrInvalidGrant
	}

	return nil
}

// ValidateRevocationRequest authenticates the client before inspecting the
// token: RFC 7009 §2.1 makes a failed client authentication a 401, while an
// invalid token is still a 200.
func (o *Oidc) ValidateRevocationRequest(req RevocationRequest) error {
	client, ok := o.getClient(req.ClientID)
	if !ok {
		return ErrInvalidClient
	}

	if !client.authenticates(req.ClientSecret) {
		return ErrInvalidClient
	}

	if req.Token == "" {
		return ErrInvalidRequest
	}

	return nil
}

// verifiedClaims returns the claims of a token this provider signed.
func (o *Oidc) verifiedClaims(tokenString string) (IDTokenPayload, error) {
	var claims IDTokenPayload
	token, err := jose.ParseSignedCompact(tokenString, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return claims, fmt.Errorf("failed to parse token: %w", err)
	}

	payload, err := token.Verify(o.keychain.GetAll()[0].Public().Key)
	if err != nil {
		return claims, fmt.Errorf("failed to verify token: %w", err)
	}

	if err := json.Unmarshal(payload, &claims); err != nil {
		return claims, fmt.Errorf("failed to unmarshal claims: %w", err)
	}
	return claims, nil
}

// TokenAudience returns the client a token this provider signed was issued
// to.
func (o *Oidc) TokenAudience(tokenString string) (string, error) {
	claims, err := o.verifiedClaims(tokenString)
	if err != nil {
		return "", err
	}
	return claims.Audience, nil
}

func (o *Oidc) GetUserinfoFromToken(tokenString string) (*UserinfoResponse, error) {
	claims, err := o.verifiedClaims(tokenString)
	if err != nil {
		return nil, err
	}

	if time.Now().Unix() > claims.Expiration {
		return nil, errors.New("token expired")
	}

	return &UserinfoResponse{
		Subject: claims.Subject,
		Name:    claims.Name,
		Email:   claims.Email,
		Groups:  claims.Groups,
	}, nil
}
