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

package session

import (
	"sync"
	"testing"
	"time"
)

func TestCreateGetDelete(t *testing.T) {
	s := New(Config{})

	id := s.Create("user-1")
	if id == "" {
		t.Fatal("Create returned empty session id")
	}
	if other := s.Create("user-1"); other == id {
		t.Errorf("two sessions have the same id: %q", id)
	}

	userID, err := s.Get(id)
	if err != nil {
		t.Fatalf("Get returned error: %v", err)
	}
	if userID != "user-1" {
		t.Errorf("Get = %q, want %q", userID, "user-1")
	}

	s.Delete(id)
	if _, err := s.Get(id); err == nil {
		t.Error("Get after Delete should return error")
	}
}

func TestDeleteUserSessions(t *testing.T) {
	s := New(Config{})

	a1 := s.Create("alice")
	a2 := s.Create("alice")
	b1 := s.Create("bob")

	s.DeleteUserSessions("alice")

	if _, err := s.Get(a1); err == nil {
		t.Error("alice session a1 should be gone")
	}
	if _, err := s.Get(a2); err == nil {
		t.Error("alice session a2 should be gone")
	}
	if _, err := s.Get(b1); err != nil {
		t.Error("bob session should be unaffected")
	}
}

// TestConcurrentAccess hammers the store from many goroutines so the race
// detector (go test -race) catches unsynchronized map access, which in Go
// panics with "concurrent map read and map write" at runtime.
func TestConcurrentAccess(_ *testing.T) {
	s := New(Config{})

	const workers = 50
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				id := s.Create("user")
				_, _ = s.Get(id)
				s.CleanUp()
				s.DeleteUserSessions("user")
				s.Delete(id)
			}
		}()
	}
	wg.Wait()
}

func TestGet_SessionLifetime(t *testing.T) {
	const idle, absolute = time.Hour, 3 * time.Hour

	tests := []struct {
		name string
		cfg  Config
		// the session is used after each of these waits; the last use is the one checked
		waits   []time.Duration
		wantErr bool
	}{
		{"unlimited by default", Config{}, []time.Duration{1000 * time.Hour}, false},
		{"used within the idle limit", Config{IdleTTL: idle}, []time.Duration{idle}, false},
		{"unused for longer than the idle limit", Config{IdleTTL: idle}, []time.Duration{idle + time.Second}, true},
		{"every use restarts the idle limit", Config{IdleTTL: idle}, []time.Duration{idle, idle}, false},
		{"within the absolute limit", Config{AbsoluteTTL: absolute}, []time.Duration{absolute}, false},
		{"past the absolute limit", Config{AbsoluteTTL: absolute}, []time.Duration{absolute + time.Second}, true},
		{"use does not extend the absolute limit", Config{IdleTTL: idle, AbsoluteTTL: absolute}, []time.Duration{idle, idle, idle, time.Second}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			now := time.Unix(1_700_000_000, 0)
			s := New(tt.cfg)
			s.now = func() time.Time { return now }
			id := s.Create("user")

			var err error
			for _, wait := range tt.waits {
				now = now.Add(wait)
				_, err = s.Get(id)
			}
			if (err != nil) != tt.wantErr {
				t.Errorf("Get err = %v, wantErr %t", err, tt.wantErr)
			}
		})
	}
}

func TestCleanUp_DropsOnlyExpiredSessions(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	s := New(Config{AbsoluteTTL: time.Hour})
	s.now = func() time.Time { return now }
	s.Create("user")
	now = now.Add(2 * time.Hour)
	live := s.Create("user")

	s.CleanUp()

	if len(s.sessions) != 1 {
		t.Errorf("%d sessions kept, want only the live one", len(s.sessions))
	}
	if _, err := s.Get(live); err != nil {
		t.Errorf("the live session was dropped: %v", err)
	}
}

// The check runs with the session in place: a password change that the check
// misses ends the user's sessions afterwards, and must find this one.
func TestCreateIf(t *testing.T) {
	tests := map[string]bool{
		"the condition holds": true,
		"the condition fails": false,
	}
	for name, holds := range tests {
		t.Run(name, func(t *testing.T) {
			s := New(Config{})
			inPlace := -1

			id, ok := s.CreateIf("alice", func() bool {
				inPlace = len(s.sessions)
				return holds
			})

			if inPlace != 1 {
				t.Errorf("%d sessions in place at the check, want 1", inPlace)
			}
			if ok != holds {
				t.Fatalf("CreateIf = %t, want %t", ok, holds)
			}
			if _, err := s.Get(id); (err == nil) != holds {
				t.Errorf("the returned session resolves = %t, want %t", err == nil, holds)
			}
			if kept := len(s.sessions) == 1; kept != holds {
				t.Errorf("a session is kept = %t, want %t", kept, holds)
			}
		})
	}
}

func TestCreate_BoundsTheSessionsOfAUser(t *testing.T) {
	s := New(Config{})
	now := time.Unix(1_700_000_000, 0)
	s.now = func() time.Time {
		now = now.Add(time.Second)
		return now
	}

	first := s.Create("alice")
	second := s.Create("alice")
	for range maxPerUser - 2 {
		s.Create("alice")
	}
	bobs := s.Create("bob")
	if _, err := s.Get(first); err != nil {
		t.Fatalf("Get: %v", err)
	}

	latest := s.Create("alice")

	if _, err := s.Get(second); err == nil {
		t.Error("the least recently used session was not ended")
	}
	for name, id := range map[string]string{"the session used last": first, "the new session": latest, "another user's session": bobs} {
		if _, err := s.Get(id); err != nil {
			t.Errorf("%s was ended", name)
		}
	}
}
