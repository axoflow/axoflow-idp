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
	"sync"
	"time"
)

const (
	idleTTL     = 7 * 24 * time.Hour
	absoluteTTL = 30 * 24 * time.Hour
	// requests racing on one token (two tabs, a retry) get the same successor instead of losing the family
	reuseLeeway = 10 * time.Second
)

// Grant is what a refresh token renews: the ID token of a user for a client.
type Grant struct {
	UserID   string
	ClientID string
}

type family struct {
	grant     Grant
	expiresAt time.Time
	tokens    []string
}

type entry struct {
	family    *family
	expiresAt time.Time
	// successor and usedAt are set once the token has been rotated.
	successor string
	usedAt    time.Time
}

type Store struct {
	mu      sync.Mutex
	now     func() time.Time
	entries map[string]*entry
}

func New() *Store {
	return &Store{
		now:     time.Now,
		entries: map[string]*entry{},
	}
}

// Issue starts a family for the grant and returns its first token.
func (s *Store) Issue(grant Grant) string {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	for _, e := range s.entries {
		// a family is dead past its lifetime, or once its unspent token has idled out
		if now.After(e.family.expiresAt) || e.successor == "" && now.After(e.expiresAt) {
			s.revoke(e.family)
		}
	}

	token := rand.Text()
	s.entries[token] = &entry{
		family:    &family{grant: grant, expiresAt: now.Add(absoluteTTL), tokens: []string{token}},
		expiresAt: now.Add(idleTTL),
	}

	return token
}

// Rotate spends the token and returns its grant with the token that replaces it.
// A spent token revokes its family (RFC 9700 §4.14.2), unless it comes back
// within reuseLeeway while its replacement is still unspent.
func (s *Store) Rotate(token, clientID string) (Grant, string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	e, ok := s.entries[token]
	// the client comes before the replay check, so a client cannot revoke another client's family
	if !ok || e.family.grant.ClientID != clientID || now.After(e.family.expiresAt) {
		return Grant{}, "", false
	}

	if e.successor != "" {
		if now.Sub(e.usedAt) <= reuseLeeway && s.entries[e.successor].successor == "" {
			return e.family.grant, e.successor, true
		}
		s.revoke(e.family)

		return Grant{}, "", false
	}
	if now.After(e.expiresAt) {
		return Grant{}, "", false
	}

	e.successor, e.usedAt = rand.Text(), now
	e.family.tokens = append(e.family.tokens, e.successor)
	s.entries[e.successor] = &entry{family: e.family, expiresAt: now.Add(idleTTL)}

	return e.family.grant, e.successor, true
}

// Revoke revokes the family of a token of clientID and reports whether it found one.
func (s *Store) Revoke(token, clientID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.entries[token]
	if !ok || e.family.grant.ClientID != clientID {
		return false
	}
	s.revoke(e.family)

	return true
}

func (s *Store) RevokeUser(userID string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, e := range s.entries {
		if e.family.grant.UserID == userID {
			s.revoke(e.family)
		}
	}
}

// revoke assumes the caller holds the lock.
func (s *Store) revoke(f *family) {
	for _, token := range f.tokens {
		delete(s.entries, token)
	}
}
