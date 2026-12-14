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
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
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

func TestChange_LeavesTheFileToItsOwner(t *testing.T) {
	tests := map[string]bool{
		"no temp file":                       false,
		"a temp file left by a failed write": true,
	}
	for name, leftover := range tests {
		t.Run(name, func(t *testing.T) {
			u, _ := newStoredUsers(t, Config{})
			held := leaveTempFile(t, u.FilePath+"~", leftover)

			if err := u.Register("alice", "alicepass1", nil, ""); err != nil {
				t.Fatalf("Register: %v", err)
			}

			info, err := os.Stat(u.FilePath)
			if err != nil {
				t.Fatal(err)
			}
			if got := info.Mode().Perm(); got != 0o600 {
				t.Errorf("users.json has mode %o, want 600", got)
			}
			if seen, _ := io.ReadAll(held); len(seen) != 0 {
				t.Error("the users were written into the file that was left behind")
			}
		})
	}
}

// leaveTempFile returns what a reader who opened a world-readable leftover holds.
func leaveTempFile(t *testing.T, path string, leave bool) io.Reader {
	t.Helper()
	if !leave {
		return strings.NewReader("")
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// WriteFile's mode goes through the umask
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	held, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = held.Close() })

	return held
}

// The check of the old password takes ~100ms, and a reset can land before the
// new one is stored.
func TestChangePassword_RefusedOnceAResetHasOvertakenIt(t *testing.T) {
	defer SetKDFGate(1, 1, 10*time.Second)()
	u, _ := newStoredUsers(t, Config{})
	alice := UserInfo{ID: "alice", Username: "alice", Password: cheapHash("alice", "alicepass1")}
	if err := u.update(func(users []UserInfo) ([]UserInfo, error) { return append(users, alice), nil }); err != nil {
		t.Fatal(err)
	}

	release := holdSlot(t)
	changed := make(chan error, 1)
	go func() { changed <- u.ChangePassword("alice", "alicepass1", "alicepass2") }()
	waitFor(t, "the change to wait for its check", func() bool { return len(kdf.waiters) == 1 })

	reset := cheapHash("alice", "resetpass1")
	if err := u.updateUser("alice", errors.New("no alice"), func(user *UserInfo) { user.Password = reset }); err != nil {
		t.Fatal(err)
	}
	release()

	if err := <-changed; !errors.Is(err, ErrInvalidOldPassword) {
		t.Errorf("a change that a reset overtook = %v, want ErrInvalidOldPassword", err)
	}
	if after, _ := u.Get("alice"); after.Password != reset {
		t.Error("the change replaced the password of the reset")
	}
}
