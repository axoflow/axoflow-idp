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

package refreshstore

import (
	"sync"
	"testing"
	"time"
)

const (
	day         = 24 * time.Hour
	idleTTL     = 7 * day
	absoluteTTL = 30 * day
)

var grant = Grant{UserID: "u1", ClientID: "app"}

func newTestStore() (*Store, func(time.Duration)) {
	now := time.Unix(1_700_000_000, 0)
	s := New(Config{IdleTTL: idleTTL, AbsoluteTTL: absoluteTTL})
	s.now = func() time.Time { return now }
	return s, func(d time.Duration) { now = now.Add(d) }
}

func rotate(t *testing.T, s *Store, token string) string {
	t.Helper()
	_, next, ok := s.Rotate(token, "app")
	if !ok {
		t.Fatal("Rotate refused a live token")
	}
	return next
}

func refused(s *Store, token string) bool {
	_, _, ok := s.Rotate(token, "app")
	return !ok
}

func TestRotate_ReturnsTheGrantAndANewToken(t *testing.T) {
	s, _ := newTestStore()
	token := s.Issue(grant)

	got, next, ok := s.Rotate(token, "app")
	if !ok || got != grant {
		t.Fatalf("Rotate = %+v, %t, want %+v", got, ok, grant)
	}
	if next == token {
		t.Error("the token did not rotate")
	}
}

func TestRotate_AnotherClientNeitherGetsNorRevokesTheFamily(t *testing.T) {
	s, advance := newTestStore()
	spent := s.Issue(grant)
	live := rotate(t, s, spent)
	advance(reuseLeeway + time.Second)

	if _, _, ok := s.Rotate(spent, "other"); ok {
		t.Error("another client rotated the token")
	}
	rotate(t, s, live)
}

func TestRotate_RacingRequestsGetOneSuccessor(t *testing.T) {
	s, _ := newTestStore()
	token := s.Issue(grant)

	var (
		wg         sync.WaitGroup
		mu         sync.Mutex
		successors = map[string]bool{}
	)
	for range 32 {
		wg.Go(func() {
			_, next, ok := s.Rotate(token, "app")
			mu.Lock()
			defer mu.Unlock()
			if !ok {
				t.Error("a racing request was refused")
			}
			successors[next] = true
		})
	}
	wg.Wait()

	if len(successors) != 1 {
		t.Errorf("%d successors, want 1", len(successors))
	}
}

func TestRotate_ReplayedTokenRevokesTheFamily(t *testing.T) {
	tests := []struct {
		name string
		// rotations of the live token after the first one, each after this wait
		rotations []time.Duration
		wait      time.Duration
	}{
		{"after the leeway", nil, reuseLeeway + time.Second},
		{"within the leeway, once its successor was used", []time.Duration{time.Second}, time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, advance := newTestStore()
			first := s.Issue(grant)
			live := rotate(t, s, first)
			for _, wait := range tt.rotations {
				advance(wait)
				live = rotate(t, s, live)
			}
			advance(tt.wait)

			if !refused(s, first) {
				t.Error("the replayed token was accepted")
			}
			if !refused(s, live) {
				t.Error("the family's live token survived the replay")
			}
		})
	}
}

func TestRotate_IdleTokenExpires(t *testing.T) {
	s, advance := newTestStore()
	token := s.Issue(grant)
	advance(idleTTL + time.Second)

	if !refused(s, token) {
		t.Error("an idle token was accepted")
	}
}

func TestRotate_LeewayEndsWithTheLiveToken(t *testing.T) {
	s, advance := newTestStore()
	s.cfg.IdleTTL = time.Second
	spent := s.Issue(grant)
	rotate(t, s, spent)
	advance(2 * time.Second)

	if !refused(s, spent) {
		t.Error("a spent token was accepted after the live one had idled out")
	}
}

func TestRotate_FamilyExpiresHoweverOftenItRotates(t *testing.T) {
	s, advance := newTestStore()
	token := s.Issue(grant)
	var spent string
	for range 5 {
		advance(6 * day)
		spent, token = token, rotate(t, s, token)
	}
	advance(time.Second)

	if !refused(s, token) {
		t.Error("a token past the family's lifetime was accepted")
	}
	if _, _, ok := s.Rotate(spent, "app"); ok {
		t.Error("the leeway outlived the family")
	}
}

func TestRevoke_OnlyByTheOwningClient(t *testing.T) {
	s, _ := newTestStore()
	token := s.Issue(grant)

	if s.Revoke(token, "other") {
		t.Error("another client revoked the token")
	}
	token = rotate(t, s, token)

	if !s.Revoke(token, "app") || !refused(s, token) {
		t.Error("the owning client could not revoke the token")
	}
}

func TestRevokeUser(t *testing.T) {
	s, _ := newTestStore()
	mine := s.Issue(grant)
	others := s.Issue(Grant{UserID: "u2", ClientID: "app"})

	s.RevokeUser("u1")

	if !refused(s, mine) {
		t.Error("the user's token survived")
	}
	rotate(t, s, others)
}

func TestCleanUp_DropsOnlyDeadFamilies(t *testing.T) {
	s, advance := newTestStore()
	old := s.Issue(grant) // in use to the end of its lifetime, so only that ends it
	for range 4 {
		advance(6 * day)
		old = rotate(t, s, old)
	}
	s.Issue(grant) // never used, so it idles out
	advance(6 * day)
	rotate(t, s, old)
	live := s.Issue(grant)
	advance(2 * day)

	s.CleanUp()

	if len(s.families) != 1 {
		t.Errorf("%d families kept, want the live one", len(s.families))
	}
	rotate(t, s, live)
}
