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

package codestore

import (
	"crypto/rand"
	"errors"
	"sync"
	"time"
)

type code struct {
	createdAt   time.Time
	id_token    string
	clientID    string
	redirectURI string
	challenge   string
	refreshFor  string
}

type CodeStore struct {
	codes map[string]code
	mu    sync.RWMutex
	ttl   time.Duration
}

var (
	ErrNotFound         = errors.New("code not found")
	ErrExpired          = errors.New("code expired")
	ErrClientMismatch   = errors.New("code issued to another client")
	ErrRedirectMismatch = errors.New("code issued for another redirect_uri")
	ErrPKCEMismatch     = errors.New("code issued for another code_challenge")
)

func New() *CodeStore {
	return &CodeStore{
		codes: map[string]code{},
		ttl:   time.Minute,
	}
}

func (s *CodeStore) CleanUp() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.cleanUp()
}

// cleanUp assumes the caller holds the write lock.
func (s *CodeStore) cleanUp() {
	if s.ttl == 0 {
		return
	}
	for k, v := range s.codes {
		if v.createdAt.Before(time.Now().Add(-s.ttl)) {
			delete(s.codes, k)
		}
	}
}

// Create stores the ID token under a new code bound to clientID, redirectURI and the PKCE challenge.
// refreshFor is the user whose refresh token goes with the ID token at redemption, empty for none.
func (s *CodeStore) Create(id_token, clientID, redirectURI, challenge, refreshFor string) string {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.cleanUp()
	// the code is a credential (RFC 6749 §10.10), so it comes from crypto/rand: a ULID's entropy is math/rand
	id := rand.Text()
	s.codes[id] = code{
		createdAt:   time.Now(),
		id_token:    id_token,
		clientID:    clientID,
		redirectURI: redirectURI,
		challenge:   challenge,
		refreshFor:  refreshFor,
	}

	return id
}

// DropRefresh keeps the pending codes of userID from getting a refresh token.
func (s *CodeStore) DropRefresh(userID string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for id, c := range s.codes {
		if c.refreshFor == userID {
			c.refreshFor = ""
			s.codes[id] = c
		}
	}
}

// Pop consumes the code even when the binding fails: single use per RFC 6749 §4.1.2.
// It refuses an expired code, whether or not cleanUp has run since it expired.
func (s *CodeStore) Pop(code, clientID, redirectURI, challenge string) (id_token, refreshFor string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	session, ok := s.codes[code]
	if !ok {
		return "", "", ErrNotFound
	}

	delete(s.codes, code)
	if s.ttl != 0 && session.createdAt.Before(time.Now().Add(-s.ttl)) {
		return "", "", ErrExpired
	}
	if session.clientID != clientID {
		return "", "", ErrClientMismatch
	}
	if session.redirectURI != redirectURI {
		return "", "", ErrRedirectMismatch
	}
	if session.challenge != challenge {
		return "", "", ErrPKCEMismatch
	}
	return session.id_token, session.refreshFor, nil
}
