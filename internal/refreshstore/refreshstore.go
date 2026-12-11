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

// Package refreshstore holds refresh tokens in memory. A token is replaced on
// every use, and all tokens that descend from one sign-in form a family that
// is revoked as a whole.
package refreshstore

import (
	"crypto/rand"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// requests racing on one token (two tabs, a retry) get the same successor instead of losing the family
const reuseLeeway = 10 * time.Second

type Config struct {
	// IdleTTL is how long a token stays valid unused.
	IdleTTL time.Duration
	// AbsoluteTTL is how long a sign-in is refreshed for, however often it is used.
	AbsoluteTTL time.Duration
}

// Grant is what a refresh token renews: the ID token of a user for a client.
type Grant struct {
	UserID   string
	ClientID string
}

// family keeps its live token and the one before it, so it does not grow with use.
type family struct {
	grant     Grant
	expiresAt time.Time
	live      string
	idleAt    time.Time
	spent     string
	spentAt   time.Time
}

// dead reports whether nothing can refresh the family any more.
func (f *family) dead(now time.Time) bool {
	return now.After(f.expiresAt) || now.After(f.idleAt)
}

type Store struct {
	mu       sync.Mutex
	now      func() time.Time
	cfg      Config
	families map[string]*family
}

func New(cfg Config) *Store {
	return &Store{
		now:      time.Now,
		cfg:      cfg,
		families: map[string]*family{},
	}
}

// a token names its family, so any token of it that is no longer kept is still known as a spent one
func compose(familyID, secret string) string {
	return familyID + "." + secret
}

// Issue starts a family for the grant and returns its first token.
func (s *Store) Issue(grant Grant) string {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	id := rand.Text()
	f := &family{
		grant:     grant,
		expiresAt: now.Add(s.cfg.AbsoluteTTL),
		live:      rand.Text(),
		idleAt:    now.Add(s.cfg.IdleTTL),
	}
	s.families[id] = f

	return compose(id, f.live)
}

// Rotate spends the token and returns its grant with the token that replaces it.
// A spent token revokes its family (RFC 9700 §4.14.2), unless it comes back
// within reuseLeeway while its replacement is still unspent.
func (s *Store) Rotate(token, clientID string) (Grant, string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	id, secret, _ := strings.Cut(token, ".")
	f, ok := s.families[id]
	// the client comes before the replay check, so a client cannot revoke another client's family
	if !ok || f.grant.ClientID != clientID || f.dead(now) {
		return Grant{}, "", false
	}

	switch {
	case secret == f.live:
		f.spent, f.spentAt = f.live, now
		f.live, f.idleAt = rand.Text(), now.Add(s.cfg.IdleTTL)
	case secret == f.spent && now.Sub(f.spentAt) <= reuseLeeway:
		slog.Info("refresh token used again within the leeway", "client_id", clientID, "user_id", f.grant.UserID)
	default:
		delete(s.families, id)
		slog.Warn("spent refresh token used again, its sign-in is revoked", "client_id", clientID, "user_id", f.grant.UserID)

		return Grant{}, "", false
	}

	return f.grant, compose(id, f.live), true
}

// Revoke revokes the family of a token of clientID and reports whether it found one.
func (s *Store) Revoke(token, clientID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	id, _, _ := strings.Cut(token, ".")
	f, ok := s.families[id]
	if !ok || f.grant.ClientID != clientID {
		return false
	}
	delete(s.families, id)

	return true
}

func (s *Store) RevokeUser(userID string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for id, f := range s.families {
		if f.grant.UserID == userID {
			delete(s.families, id)
		}
	}
}

func (s *Store) CleanUp() {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	for id, f := range s.families {
		if f.dead(now) {
			delete(s.families, id)
		}
	}
}
