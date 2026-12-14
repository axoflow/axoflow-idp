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
	saveMu sync.Mutex   // serializes the writers; taken before mu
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
	if _, err := u.seedUsers(); err != nil {
		return err
	}

	changed := false
	for _, s := range u.Defaults {
		i := slices.IndexFunc(u.users, func(ui UserInfo) bool { return ui.Username == s.Username })
		missing := i == -1
		// An empty hash would lock the account.
		if missing || s.Password == "" || u.users[i].Password == s.Password {
			continue
		}
		// a seed user with an ID owns that account alone, whoever has its name now
		if s.ID != "" && s.ID != u.users[i].ID {
			slog.Warn("seed user's password not applied: the account with its name has another ID", "username", s.Username, "seed_id", s.ID, "account_id", u.users[i].ID)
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

func indexOf(users []UserInfo, id string) (int, bool) {
	if id == "" {
		return -1, false
	}
	i := slices.IndexFunc(users, func(ui UserInfo) bool {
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

	i, ok := indexOf(u.users, id)
	if !ok {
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
// the new user's ID. It checks RegistrationOpen among the writers and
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

	firstAdmin := false
	err := u.update(func(users []UserInfo) ([]UserInfo, error) {
		// Checked among the writers, so a concurrent burst cannot slip a
		// second account through the bootstrap window.
		if selfService && !u.registrationOpen(len(users)) {
			return nil, ErrRegistrationClosed
		}

		// The first user becomes an admin, so a fresh deployment is manageable
		// without hand-editing the user file. A memory-only database is empty on
		// every boot and would re-arm the grant each restart, hence FilePath.
		firstAdmin = len(users) == 0 && u.UserAdminGroup != "" && u.FilePath != "" && !slices.Contains(groups, u.UserAdminGroup)
		if firstAdmin {
			groups = append(slices.Clone(groups), u.UserAdminGroup)
		}

		if slices.IndexFunc(users, func(u UserInfo) bool {
			return u.Username == username
		}) != -1 {
			return nil, errors.New("username already exists")
		}

		if email != "" && slices.IndexFunc(users, func(u UserInfo) bool {
			return u.Email == email
		}) != -1 {
			return nil, errors.New("email already registered")
		}

		return append(users, UserInfo{
			ID:       id,
			Username: username,
			Email:    email,
			Password: hashedPassword,
			Groups:   groups,
		}), nil
	})
	if err != nil {
		return "", err
	}
	if firstAdmin {
		slog.Info("first user in an empty database registered as admin", "username", username, "group", u.UserAdminGroup)
	}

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
// database is empty. register makes the binding check among the writers.
func (u *User) RegistrationOpen() bool {
	u.mu.RLock()
	defer u.mu.RUnlock()

	return u.registrationOpen(len(u.users))
}

// registrationOpen is RegistrationOpen for a database of count users.
func (u *User) registrationOpen(count int) bool {
	return u.SelfRegistration || (u.AllowBootstrap && count == 0)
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

	return u.update(replacePassword(userID, user.Password, newHash))
}

// replacePassword stores next for the user whose password is still checked.
func replacePassword(id, checked, next string) func(users []UserInfo) ([]UserInfo, error) {
	return func(users []UserInfo) ([]UserInfo, error) {
		i, ok := indexOf(users, id)
		if !ok {
			return nil, errors.New("user not found")
		}
		// a reset since the check: the old password that was verified is no longer in force
		if users[i].Password != checked {
			return nil, ErrInvalidOldPassword
		}
		users[i].Password = next

		return users, nil
	}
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

	return u.updateUser(userID, errors.New("user not found"), func(user *UserInfo) { user.Password = newHash })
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

// ErrPersist is returned for a change that could not be written to the user
// database. The change is dropped: memory and the file stay as they were.
var ErrPersist = errors.New("could not save the user database")

// update applies change to a copy of the users and publishes the copy once it
// is in the file. Writers run one at a time, so change sees every earlier one.
func (u *User) update(change func(users []UserInfo) ([]UserInfo, error)) error {
	u.saveMu.Lock()
	defer u.saveMu.Unlock()

	u.mu.RLock()
	users := slices.Clone(u.users)
	u.mu.RUnlock()

	users, err := change(users)
	if err != nil {
		return err
	}
	if err := u.write(users); err != nil {
		return fmt.Errorf("%w: %w", ErrPersist, err)
	}

	u.mu.Lock()
	u.users = users
	u.mu.Unlock()

	return nil
}

// updateUser is update for a change to the user with id; missing is returned
// when there is none.
func (u *User) updateUser(id string, missing error, change func(user *UserInfo)) error {
	return u.update(func(users []UserInfo) ([]UserInfo, error) {
		i, ok := indexOf(users, id)
		if !ok {
			return nil, missing
		}
		change(&users[i])

		return users, nil
	})
}

func (u *User) SaveUsers() error {
	if u.Static {
		return ErrReadOnly
	}

	u.saveMu.Lock()
	defer u.saveMu.Unlock()

	u.mu.RLock()
	defer u.mu.RUnlock()

	return u.write(u.users)
}

// write puts users in the database file. The caller holds saveMu: the temp
// file path is shared, so two writes must not run at the same time.
func (u *User) write(users []UserInfo) error {
	if u.FilePath == "" {
		return nil
	}

	data, err := json.Marshal(users)
	if err != nil {
		return err
	}

	temp := u.FilePath + "~"
	if err := writePrivate(temp, data); err != nil {
		return fmt.Errorf("write temp user file: %w", err)
	}
	if err := os.Rename(temp, u.FilePath); err != nil {
		return fmt.Errorf("rename temp user file: %w", err)
	}

	return nil
}

// writePrivate writes data for the owner alone and syncs it, so the rename
// never brings in a file that a power loss left empty.
func writePrivate(path string, data []byte) error {
	// a file left by a failed write is replaced, not reused: its mode and whoever holds it open stay behind
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}

	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}

	return errors.Join(err, file.Close())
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
