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

package user

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// newStoredUsers returns a user database in a file, and a function that makes
// every later write to it fail.
func newStoredUsers(t *testing.T, cfg Config) (*User, func()) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "db")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg.FilePath = filepath.Join(dir, "users.json")
	cfg.CreateIfMissing = true
	u, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return u, func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
	}
}

func TestChange_IsOnDiskWhenItReturns(t *testing.T) {
	u, _ := newStoredUsers(t, Config{})
	if err := u.Register("alice", "alicepass1", nil, ""); err != nil {
		t.Fatalf("Register: %v", err)
	}

	reopened, err := New(Config{FilePath: u.FilePath})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, ok := reopened.Authenticate("alice", "alicepass1"); !ok {
		t.Error("the registered user is not in the file")
	}
}

func TestChange_IsDroppedWhenTheWriteFails(t *testing.T) {
	u, breakStorage := newStoredUsers(t, Config{UserAdminGroup: "admins"})
	if err := u.Register("alice", "alicepass1", []string{"admins"}, ""); err != nil {
		t.Fatalf("Register alice: %v", err)
	}
	if err := u.Register("bob", "bobpass12", []string{"users"}, ""); err != nil {
		t.Fatalf("Register bob: %v", err)
	}
	alice, _ := u.Authenticate("alice", "alicepass1")
	bob, _ := u.Authenticate("bob", "bobpass12")
	breakStorage()

	changes := map[string]func() error{
		"registration":    func() error { return u.Register("carol", "carolpass1", nil, "") },
		"locked account":  func() error { _, err := u.RegisterLocked("dave", nil, ""); return err },
		"deletion":        func() error { return u.AdminDelete(alice.ID, bob.ID) },
		"group update":    func() error { return u.AdminUpdateUserGroups(alice.ID, bob.ID, []string{"admins"}) },
		"reset link":      func() error { return u.SetPassword(bob.ID, "bobpass99") },
		"password change": func() error { return u.ChangePassword(bob.ID, "bobpass12", "bobpass99") },
		"admin reset":     func() error { return u.AdminResetPassword(alice.ID, bob.ID, "bobpass99") },
	}
	for name, change := range changes {
		if err := change(); !errors.Is(err, ErrPersist) {
			t.Errorf("%s with the storage broken = %v, want ErrPersist", name, err)
		}

		// checked after each change, so a leak is reported with the change that made it
		after, ok := u.Authenticate("bob", "bobpass12")
		if !ok || !slices.Equal(after.Groups, []string{"users"}) || u.Count() != 2 {
			t.Fatalf("%s changed the users in memory: bob signs in = %t with groups %v, %d users", name, ok, after.Groups, u.Count())
		}
	}
}

// Issue #24: the first registration closed the bootstrap window in memory
// while the account never reached the file.
func TestBootstrap_StaysOpenWhenTheFirstAccountIsNotSaved(t *testing.T) {
	u, breakStorage := newStoredUsers(t, Config{AllowBootstrap: true, UserAdminGroup: "admins"})
	breakStorage()

	if _, err := u.SelfRegister("alice", "alicepass1", nil, ""); !errors.Is(err, ErrPersist) {
		t.Fatalf("SelfRegister with the storage broken = %v, want ErrPersist", err)
	}
	if !u.RegistrationOpen() {
		t.Error("the bootstrap window closed behind an account that was not saved")
	}
}
