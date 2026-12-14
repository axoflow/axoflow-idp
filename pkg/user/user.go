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

package user

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"slices"
	"sync"
	"unicode/utf8"

	"github.com/oklog/ulid/v2"
)

const (
	RoleUser = "user"

	// LockedPasswordHash is stored as a user's password to mark the account as
	// having no usable password. It is neither an argon2id nor a bcrypt string
	// and is invalid base64, so verifyPassword rejects every input: the user
	// must set a password (e.g. via a reset link) before they can log in.
	LockedPasswordHash = "!"
)

type Config struct {
	SelfRegistration bool `json:"selfRegistration"`
	// AllowBootstrap opens /register for the first user only: while the
	// database is empty, registration works with SelfRegistration off, and
	// that account becomes the bootstrap admin.
	AllowBootstrap  bool       `json:"allowBootstrap"`
	UserAdminGroup  string     `json:"userAdminGroup"`
	Defaults        []UserInfo `json:"users"`
	FilePath        string     `json:"filePath"`
	CreateIfMissing bool       `json:"createIfMissing"`
	// Static makes the user database read-only: every mutating operation
	// (registration, password change/reset, group update, deletion) is
	// rejected with ErrReadOnly. This lets the database be served from an
	// immutable source such as a Kubernetes Secret instead of a writable
	// volume.
	Static bool `json:"static"`
	// UpdateSeedPasswords sets each seed user's configured password hash on
	// its existing account at every start, so a password changed in the IdP
	// does not last. Leave it off when the hash is regenerated at every
	// deploy: each deploy would reset the password.
	UpdateSeedPasswords bool `json:"updateSeedPasswords"`
}

// ErrReadOnly is returned by every mutating operation when the user database is
// configured as static (read-only).
var ErrReadOnly = errors.New("user database is read-only")

// ErrRegistrationClosed is returned by SelfRegister when RegistrationOpen is
// false.
var ErrRegistrationClosed = errors.New("registration is closed")

// ErrWeakPassword is wrapped by validatePassword when a password does not meet
// the minimum policy. Routes match it with errors.Is to show a friendly,
// retryable message instead of treating it as an opaque failure.
var ErrWeakPassword = errors.New("password does not meet the minimum requirements")

// errInvalidUTF8 refuses a value that encoding/json would rewrite: it replaces
// each invalid UTF-8 byte with U+FFFD when users.json is written, so two names
// that differ only there become one on disk and the next start fails.
var errInvalidUTF8 = errors.New("username, email and groups must be valid UTF-8 text")

func validUTF8(groups []string, values ...string) bool {
	for _, v := range append(values, groups...) {
		if !utf8.ValidString(v) {
			return false
		}
	}
	return true
}

// dummyPasswordHash is a valid argon2id hash verified on the username-not-found
// path of Authenticate so that path spends the same ~100ms as a real password
// check, denying an attacker a timing oracle for enumerating valid usernames.
// LockedPasswordHash ("!") would not work here: it fails base64 decoding before
// argon2 runs, so it returns early and does not equalize the timing.
var dummyPasswordHash = hash([]byte("timing-equalization-salt"), "timing-equalization-password")

type UserInfo struct {
	ID       string
	Username string
	Password string
	Groups   []string
	Email    string
}

type User struct {
	Config
	mu     sync.RWMutex // guards users
	saveMu sync.Mutex   // serializes SaveUsers so concurrent saves never share the temp file
	users  []UserInfo
}

func ensureUserID(users []UserInfo) []UserInfo {
	out := make([]UserInfo, len(users))
	copy(out, users)
	for i := range out {
		if out[i].ID == "" {
			out[i].ID = ulid.Make().String()
		}
	}

	return out
}

func New(config Config) (*User, error) {
	u := User{
		Config: config,
		users:  []UserInfo{},
	}

	seeding := !config.Static && config.FilePath != "" && config.CreateIfMissing
	if seeding {
		switch _, err := os.Stat(config.FilePath); {
		case err == nil:
		case errors.Is(err, fs.ErrNotExist):
			seed, err := u.seedUsers()
			if err != nil {
				return nil, err
			}
			u.users = seed
			if err := u.SaveUsers(); err != nil {
				return nil, fmt.Errorf("failed to create user db: %w", err)
			}
			slog.Info("seeded new user database", "path", config.FilePath, "count", len(seed))
		default:
			return nil, fmt.Errorf("failed to stat user db %q: %w", config.FilePath, err)
		}
	}

	if err := u.loadUsersFromFile(); err != nil {
		return nil, fmt.Errorf("failed to load users: %w", err)
	}
	slog.Info("users loaded", "count", len(u.users))

	if seeding && config.UpdateSeedPasswords {
		if err := u.applySeedPasswords(); err != nil {
			return nil, fmt.Errorf("failed to apply seed passwords: %w", err)
		}
	}

	return &u, nil
}

// seedUsers is the configured seed with ids, validated.
func (u *User) seedUsers() ([]UserInfo, error) {
	seed := ensureUserID(u.Defaults)
	// loadUsersFromFile applies the same rules, so a bad seed on disk would fail every start.
	if err := validateUsers(seed); err != nil {
		return nil, fmt.Errorf("invalid seed users: %w", err)
	}
	return seed, nil
}

// applySeedPasswords sets each seed user's configured password hash on its
// account.
func (u *User) applySeedPasswords() error {
	seed, err := u.seedUsers()
	if err != nil {
		return err
	}

	changed := false
	for _, s := range seed {
		i := slices.IndexFunc(u.users, func(ui UserInfo) bool { return ui.Username == s.Username })
		missing := i == -1
		// An empty hash would lock the account.
		if missing || s.Password == "" || u.users[i].Password == s.Password {
			continue
		}

		u.users[i].Password = s.Password
		slog.Info("seed user's password set from the configuration", "username", s.Username)
		changed = true
	}

	if !changed {
		return nil
	}
	return u.SaveUsers()
}

func (u *User) getIndex(id string) (int, bool) {
	if id == "" {
		return -1, false
	}
	i := slices.IndexFunc(u.users, func(ui UserInfo) bool {
		return ui.ID == id
	})
	if i == -1 {
		return -1, false
	}

	return i, true
}

func (u *User) Get(id string) (UserInfo, bool) {
	u.mu.RLock()
	defer u.mu.RUnlock()

	i, ok := u.getIndex(id)
	if !ok {
		return UserInfo{}, false
	}

	return u.users[i], true
}

// Find returns the user named username.
func (u *User) Find(username string) (UserInfo, bool) {
	u.mu.RLock()
	defer u.mu.RUnlock()

	i := slices.IndexFunc(u.users, func(u UserInfo) bool { return u.Username == username })
	if i == -1 {
		return UserInfo{}, false
	}

	return u.users[i], true
}

// Register creates a user for an already-authorized caller (the admin paths);
// it does not consult RegistrationOpen.
func (u *User) Register(username string, password string, groups []string, email string) error {
	_, err := u.registerWithPassword(username, password, groups, email, false)
	return err
}

// SelfRegister creates a user through the public registration form and returns
// the new user's ID. It checks RegistrationOpen under the write lock and
// returns ErrRegistrationClosed when the form is closed.
func (u *User) SelfRegister(username string, password string, groups []string, email string) (string, error) {
	return u.registerWithPassword(username, password, groups, email, true)
}

func (u *User) registerWithPassword(username, password string, groups []string, email string, selfService bool) (string, error) {
	if u.Static {
		return "", ErrReadOnly
	}
	if err := validatePassword(password); err != nil {
		return "", err
	}

	// Hash before acquiring the lock: argon2id takes ~100ms and must not block other requests.
	id := ulid.Make().String()
	passwordHash, err := gatedHash([]byte(id), password)
	if err != nil {
		return "", err
	}
	return u.register(id, username, passwordHash, groups, email, selfService)
}

// RegisterLocked creates a user whose password cannot be matched (see
// LockedPasswordHash), so the account is unusable until a password is set, e.g.
// via a reset link. It returns the new user's ID.
func (u *User) RegisterLocked(username string, groups []string, email string) (string, error) {
	id := ulid.Make().String()
	return u.register(id, username, LockedPasswordHash, groups, email, false)
}

// register appends a user with an already-computed password hash, returning the
// user's ID on success. selfService marks a public-form registration, which
// RegistrationOpen governs.
func (u *User) register(id, username, hashedPassword string, groups []string, email string, selfService bool) (string, error) {
	if u.Static {
		return "", ErrReadOnly
	}
	if !validUTF8(groups, username, email) {
		return "", errInvalidUTF8
	}

	u.mu.Lock()
	defer u.mu.Unlock()

	// Checked under the lock, so a concurrent burst cannot slip a second
	// account through the bootstrap window.
	if selfService && !u.registrationOpen() {
		return "", ErrRegistrationClosed
	}

	// The first user becomes an admin, so a fresh deployment is manageable
	// without hand-editing the user file. A memory-only database is empty on
	// every boot and would re-arm the grant each restart, hence FilePath.
	if len(u.users) == 0 && u.UserAdminGroup != "" && u.FilePath != "" && !slices.Contains(groups, u.UserAdminGroup) {
		groups = append(slices.Clone(groups), u.UserAdminGroup)
		slog.Info("first user in an empty database registered as admin", "username", username, "group", u.UserAdminGroup)
	}

	if slices.IndexFunc(u.users, func(u UserInfo) bool {
		return u.Username == username
	}) != -1 {
		return "", errors.New("username already exists")
	}

	if email != "" && slices.IndexFunc(u.users, func(u UserInfo) bool {
		return u.Email == email
	}) != -1 {
		return "", errors.New("email already registered")
	}

	u.users = append(u.users, UserInfo{
		ID:       id,
		Username: username,
		Email:    email,
		Password: hashedPassword,
		Groups:   groups,
	})

	return id, nil
}

// Count reports how many users the database holds.
func (u *User) Count() int {
	u.mu.RLock()
	defer u.mu.RUnlock()

	return len(u.users)
}

// RegistrationOpen reports whether the public registration form may create an
// account: always with SelfRegistration, or with AllowBootstrap while the
// database is empty. register makes the binding check under the write lock.
func (u *User) RegistrationOpen() bool {
	u.mu.RLock()
	defer u.mu.RUnlock()

	return u.registrationOpen()
}

// registrationOpen is RegistrationOpen for callers that already hold u.mu.
func (u *User) registrationOpen() bool {
	return u.SelfRegistration || (u.AllowBootstrap && len(u.users) == 0)
}

func (u *User) KnownGroups() []string {
	u.mu.RLock()
	defer u.mu.RUnlock()

	seen := map[string]struct{}{}
	for _, user := range u.users {
		for _, g := range user.Groups {
			seen[g] = struct{}{}
		}
	}
	return slices.Sorted(maps.Keys(seen))
}

func (u *User) ChangePassword(userID string, oldPassword, newPassword string) error {
	if u.Static {
		return ErrReadOnly
	}
	if err := validatePassword(newPassword); err != nil {
		return err
	}

	user, ok := u.Get(userID)
	if !ok {
		return errors.New("user not found")
	}

	// verifyPassword and hash run argon2id (~100ms each); keep them out of the lock.
	if ok, err := verifyPassword(user, oldPassword); err != nil {
		return err
	} else if !ok {
		return ErrInvalidOldPassword
	}
	newHash, err := gatedHash([]byte(user.ID), newPassword)
	if err != nil {
		return err
	}

	u.mu.Lock()
	defer u.mu.Unlock()
	i, ok := u.getIndex(userID)
	if !ok {
		return errors.New("user not found")
	}
	u.users[i].Password = newHash
	return nil
}

// SetPassword sets a user's password without requiring the current one. It is
// used by admin-initiated reset flows (e.g. the password-reset link), where the
// caller has already been authorized out of band.
func (u *User) SetPassword(userID, newPassword string) error {
	if u.Static {
		return ErrReadOnly
	}
	if err := validatePassword(newPassword); err != nil {
		return err
	}

	user, ok := u.Get(userID)
	if !ok {
		return errors.New("user not found")
	}

	// hash runs argon2id (~100ms); keep it out of the lock.
	newHash, err := gatedHash([]byte(user.ID), newPassword)
	if err != nil {
		return err
	}

	u.mu.Lock()
	defer u.mu.Unlock()
	i, ok := u.getIndex(userID)
	if !ok {
		return errors.New("user not found")
	}
	u.users[i].Password = newHash
	return nil
}

// ErrInvalidOldPassword is returned by ChangePassword for a wrong current
// password.
var ErrInvalidOldPassword = errors.New("invalid old password")

// ErrInvalidCredentials is returned by Verify for an unknown username or a
// wrong password.
var ErrInvalidCredentials = errors.New("invalid username or password")

// Authenticate reports whether password is the password of username.
func (u *User) Authenticate(username, password string) (UserInfo, bool) {
	user, err := u.Verify(username, password)
	return user, err == nil
}

// Verify returns the user whose password is password, ErrInvalidCredentials,
// or ErrBusy when the derivation gate refused and nothing was checked.
func (u *User) Verify(username, password string) (UserInfo, error) {
	u.mu.RLock()
	i := slices.IndexFunc(u.users, func(u UserInfo) bool {
		return u.Username == username
	})
	if i == -1 {
		u.mu.RUnlock()
		// Run a verify against a dummy hash so the not-found path takes the same
		// ~100ms as a real check, closing the username-enumeration timing oracle.
		if _, err := verifyPassword(UserInfo{Password: dummyPasswordHash}, password); err != nil {
			return UserInfo{}, err
		}
		return UserInfo{}, ErrInvalidCredentials
	}
	user := u.users[i]
	u.mu.RUnlock()

	// verifyPassword runs argon2id/bcrypt (~100ms); keep it out of the lock.
	ok, err := verifyPassword(user, password)
	if err != nil {
		return UserInfo{}, err
	}
	if !ok {
		return UserInfo{}, ErrInvalidCredentials
	}
	return user, nil
}

func (u *User) SaveUsers() error {
	if u.Static {
		return ErrReadOnly
	}
	if u.FilePath == "" {
		return nil
	}

	// Serialize saves: the temp file path is shared, so two concurrent saves
	// must not write it at the same time. Held across marshal+write+rename.
	u.saveMu.Lock()
	defer u.saveMu.Unlock()

	u.mu.RLock()
	data, err := json.Marshal(u.users)
	u.mu.RUnlock()
	if err != nil {
		return err
	}

	file, err := os.Create(u.FilePath + "~")
	if err != nil {
		return fmt.Errorf("create temp user file: %w", err)
	}

	_, err = file.Write(data)
	if err != nil {
		if err := file.Close(); err != nil {
			slog.Error("failed to close user file after write error", "error", err)
		}

		return fmt.Errorf("write user data: %w", err)
	}

	if err := file.Close(); err != nil {
		return fmt.Errorf("close temp user file: %w", err)
	}

	if err := os.Rename(u.FilePath+"~", u.FilePath); err != nil {
		return fmt.Errorf("rename temp user file: %w", err)
	}

	return nil
}

func (u *User) loadUsersFromFile() error {
	if u.FilePath == "" {
		return nil
	}

	data, err := os.ReadFile(u.FilePath)
	if err != nil {
		return err
	}

	if err := json.Unmarshal(data, &u.users); err != nil {
		return err
	}

	return validateUsers(u.users)
}

func validateUsers(users []UserInfo) error {
	var errs []error
	seenIDs := map[string]struct{}{}
	seenUsernames := map[string]struct{}{}

	for _, user := range users {
		if user.ID == "" {
			errs = append(errs, fmt.Errorf("user %q has no id", user.Username))
		} else if _, dup := seenIDs[user.ID]; dup {
			errs = append(errs, fmt.Errorf("duplicate user id %q", user.ID))
		} else {
			seenIDs[user.ID] = struct{}{}
		}

		if _, dup := seenUsernames[user.Username]; dup {
			errs = append(errs, fmt.Errorf("duplicate username %q", user.Username))
		} else {
			seenUsernames[user.Username] = struct{}{}
		}
	}

	return errors.Join(errs...)
}
