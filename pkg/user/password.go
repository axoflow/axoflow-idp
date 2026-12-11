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
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

const (
	argon2Time    = 2
	argon2Memory  = 15 * 1024
	argon2Threads = 1
	argon2KeyLen  = 32

	// minPasswordLength is the minimum length enforced on every password-setting
	// path (Register, ChangePassword, SetPassword, AdminResetPassword).
	minPasswordLength = 8
)

// validatePassword enforces the minimum password policy applied on every write
// path, so a direct POST cannot bypass the client-side minlength hint. It
// requires at least minPasswordLength non-whitespace characters: trimming
// before the length check rejects whitespace-only or whitespace-padded values,
// which are almost always an accidental, trivially weak entry. It wraps
// ErrWeakPassword so callers can surface a friendly, retryable message at the
// route layer.
func validatePassword(p string) error {
	if len(strings.TrimSpace(p)) < minPasswordLength {
		return fmt.Errorf("%w: must be at least %d characters and not whitespace-only", ErrWeakPassword, minPasswordLength)
	}
	return nil
}

// hash returns an argon2id PHC string: $argon2id$v=<v>$m=<m>,t=<t>,p=<p>$<salt>$<hash>
func hash(salt []byte, password string) string {
	h := argon2.IDKey([]byte(password), salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argon2Memory, argon2Time, argon2Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(h))
}

// verifyPassword verifies a plaintext password against a stored hash string,
// with the derivation run through kdf; the error is ErrBusy when the gate
// refused. Supports argon2id PHC strings ($argon2id$...) and bcrypt MCF
// strings ($2a$/$2b$/$2y$...). A stored value that can never match, such as
// LockedPasswordHash, goes through refuse.
func verifyPassword(user UserInfo, password string) (bool, error) {
	var ok bool
	switch {
	case strings.HasPrefix(user.Password, "$argon2id$"):
		params, valid := parseArgon2id(user.Password)
		if !valid {
			slog.Warn("stored argon2id hash is malformed or outside the supported parameters", "user", user.ID,
				"max_memory_kib", maxArgon2Memory, "max_time", maxArgon2Time, "max_threads", maxArgon2Threads)
			return refuse(password)
		}
		err := kdf.run(func() {
			actual := argon2.IDKey([]byte(password), params.salt, params.time, params.memory, params.threads, uint32(len(params.key)))
			ok = subtle.ConstantTimeCompare(actual, params.key) == 1
		})
		return ok, err
	case strings.HasPrefix(user.Password, "$2"):
		if overBcryptCost(user.Password) {
			slog.Warn("stored bcrypt hash is above the supported cost", "user", user.ID, "max_cost", maxBcryptCost)
			return refuse(password)
		}
		compared := bcrypt.ErrMismatchedHashAndPassword
		if err := kdf.run(func() {
			compared = bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(password))
		}); err != nil {
			return false, err
		}
		// any other error is a hash bcrypt cannot read, which it answers before doing any work
		if compared != nil && !errors.Is(compared, bcrypt.ErrMismatchedHashAndPassword) {
			slog.Warn("stored bcrypt hash is malformed", "user", user.ID)
			return refuse(password)
		}
		return compared == nil, nil
	default:
		// Backward compat: Password was []byte, serialized by encoding/json as standard base64.
		// Salt was user.ID.String() with the current argon2id parameters.
		//
		// Renaming the ID of a user with a legacy hash breaks verification — the hash
		// was derived with the original ID as salt, so a new ID produces a different
		// expected value. Upgrade such users to PHC argon2id or bcrypt (both embed
		// their own salt) before changing their ID.
		raw, err := base64.StdEncoding.DecodeString(user.Password)
		if err != nil {
			return refuse(password)
		}
		err = kdf.run(func() {
			expected := argon2.IDKey([]byte(password), []byte(user.ID), argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
			ok = subtle.ConstantTimeCompare(raw, expected) == 1
		})
		return ok, err
	}
}

// maxBcryptCost bounds a stored bcrypt hash: a comparison runs 2^cost rounds
// in a slot of the derivation gate, about two seconds at 15 and hours at 31.
const maxBcryptCost = 15

func overBcryptCost(encoded string) bool {
	cost, err := bcrypt.Cost([]byte(encoded))
	return err == nil && cost > maxBcryptCost
}

// refuse answers false after the derivation a wrong password costs, so a
// faster answer does not tell an unknown username, or an account that can
// never match, from a real one.
func refuse(password string) (bool, error) {
	err := kdf.run(func() {
		argon2.IDKey([]byte(password), []byte("timing-equalization-salt"), argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
	})
	return false, err
}

// Bounds on the parameters of a stored argon2id string. users.json is read
// as it is, and argon2 allocates memory KiB, runs time passes and would
// panic on a time or threads of zero; a salt or digest length outside
// these is no hash this server writes either.
const (
	maxArgon2Memory  = 32 * 1024 // KiB
	maxArgon2Time    = 10
	maxArgon2Threads = 4
	maxSaltLen       = 1024 // salted with the user ID, which has no length limit
	minKeyLen        = 16
	maxKeyLen        = 64
)

// argon2idParams is a parsed argon2id PHC string.
type argon2idParams struct {
	memory, time uint32
	threads      uint8
	salt, key    []byte
}

// parseArgon2id parses encoded, reporting false for a malformed string or one
// whose parameters are outside the bounds above.
func parseArgon2id(encoded string) (argon2idParams, bool) {
	var params argon2idParams
	// $argon2id$v=<v>$m=<m>,t=<t>,p=<p>$<salt>$<hash>
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return params, false
	}

	var v int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &v); err != nil || v != argon2.Version {
		return params, false
	}

	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &params.memory, &params.time, &params.threads); err != nil {
		return params, false
	}
	if params.memory > maxArgon2Memory ||
		params.time < 1 || params.time > maxArgon2Time ||
		params.threads < 1 || params.threads > maxArgon2Threads {
		return params, false
	}

	var err error
	if params.salt, err = base64.RawStdEncoding.DecodeString(parts[4]); err != nil || len(params.salt) < 1 || len(params.salt) > maxSaltLen {
		return params, false
	}
	if params.key, err = base64.RawStdEncoding.DecodeString(parts[5]); err != nil || len(params.key) < minKeyLen || len(params.key) > maxKeyLen {
		return params, false
	}
	return params, true
}
