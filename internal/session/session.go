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

package session

import (
	"crypto/rand"
	"errors"
	"sync"
	"time"
)

// Config bounds how long a session lives on the server; a zero TTL disables that bound.
type Config struct {
	// IdleTTL ends a session not used for this long.
	IdleTTL time.Duration
	// AbsoluteTTL ends a session this long after it was created, used or not.
	AbsoluteTTL time.Duration
}

// maxPerUser bounds what one user holds: sign-ins in a loop would otherwise grow the store until they expire.
const maxPerUser = 50

type session struct {
	userID    string
	createdAt time.Time
	lastSeen  time.Time
}

type Session struct {
	mu       sync.Mutex
	cfg      Config
	now      func() time.Time
	sessions map[string]session
}

func New(cfg Config) *Session {
	return &Session{
		cfg:      cfg,
		now:      time.Now,
		sessions: map[string]session{},
	}
}

func (s *Session) Create(userId string) string {
	// the id is the cookie's whole credential, so it comes from crypto/rand: a ULID's entropy is math/rand
	id := rand.Text()

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.makeRoom(userId)
	s.sessions[id] = session{userID: userId, createdAt: now, lastSeen: now}

	return id
}

// makeRoom ends the least recently used session of a user who holds maxPerUser.
func (s *Session) makeRoom(userID string) {
	held, oldest := 0, ""
	for id, ses := range s.sessions {
		if ses.userID != userID {
			continue
		}
		held++
		if oldest == "" || ses.lastSeen.Before(s.sessions[oldest].lastSeen) {
			oldest = id
		}
	}

	if held >= maxPerUser {
		delete(s.sessions, oldest)
	}
}

// CreateIf starts a session and keeps it only if still holds. The check runs
// with the session in place, so whatever ends the user's sessions later finds it.
func (s *Session) CreateIf(userID string, still func() bool) (string, bool) {
	id := s.Create(userID)
	if !still() {
		s.Delete(id)
		return "", false
	}

	return id, true
}

func (s *Session) Get(sessionId string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	session, ok := s.sessions[sessionId]
	if !ok {
		return "", errors.New("session not found")
	}

	now := s.now()
	if s.expired(session, now) {
		return "", errors.New("session expired")
	}
	session.lastSeen = now
	s.sessions[sessionId] = session

	return session.userID, nil
}

func (s *Session) expired(ses session, now time.Time) bool {
	if s.cfg.AbsoluteTTL > 0 && now.After(ses.createdAt.Add(s.cfg.AbsoluteTTL)) {
		return true
	}
	return s.cfg.IdleTTL > 0 && now.After(ses.lastSeen.Add(s.cfg.IdleTTL))
}

func (s *Session) CleanUp() {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	for id, ses := range s.sessions {
		if s.expired(ses, now) {
			delete(s.sessions, id)
		}
	}
}

func (s *Session) Delete(sessionId string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, sessionId)
}

// DeleteUserSessions removes every session belonging to userID. It is used to
// log a user out of all devices after their password changes or is reset.
func (s *Session) DeleteUserSessions(userID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, ses := range s.sessions {
		if ses.userID == userID {
			delete(s.sessions, id)
		}
	}
}
