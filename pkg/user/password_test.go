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
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/oklog/ulid/v2"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

func TestHashAndVerify(t *testing.T) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	h := hash(salt, "correcthorsebatterystaple")
	u := UserInfo{Password: h}

	if !verifies(t, u, "correcthorsebatterystaple") {
		t.Error("correct password should verify")
	}
	if verifies(t, u, "wrong") {
		t.Error("wrong password should not verify")
	}
}

func TestVerifyArgon2idDifferentParams(t *testing.T) {
	// Verify that verifyArgon2id re-derives with the params from the encoded string,
	// so changing time/memory in the current defaults doesn't break old hashes.
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	// Hash with non-default params (t=1, m=32 MiB, p=2).
	h := argon2.IDKey([]byte("mypassword"), salt, 1, 32*1024, 2, 32)
	encoded := "$argon2id$v=19$m=32768,t=1,p=2$" +
		base64.RawStdEncoding.EncodeToString(salt) + "$" +
		base64.RawStdEncoding.EncodeToString(h)

	u := UserInfo{Password: encoded}
	if !verifies(t, u, "mypassword") {
		t.Error("should verify with params from encoded string")
	}
	if verifies(t, u, "notmypassword") {
		t.Error("wrong password should not verify")
	}
}

func TestVerifyBcrypt(t *testing.T) {
	hashed, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	u := UserInfo{Password: string(hashed)}

	if !verifies(t, u, "secret") {
		t.Error("correct password should verify against bcrypt hash")
	}
	if verifies(t, u, "wrong") {
		t.Error("wrong password should not verify against bcrypt hash")
	}
}

func TestVerifyLegacyBase64(t *testing.T) {
	id := ulid.Make().String()
	h := argon2.IDKey([]byte("legacypass"), []byte(id), argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
	u := UserInfo{
		ID:       id,
		Password: base64.StdEncoding.EncodeToString(h),
	}

	if !verifies(t, u, "legacypass") {
		t.Error("correct password should verify against legacy base64 hash")
	}
	if verifies(t, u, "wrong") {
		t.Error("wrong password should not verify against legacy base64 hash")
	}
}

func TestVerifyBcrypt_BusyGateVerifiesNothing(t *testing.T) {
	hashed, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(SetKDFGate(0, 0, 0))

	if ok, err := verifyPassword(UserInfo{Password: string(hashed)}, "secret"); ok || !errors.Is(err, ErrBusy) {
		t.Errorf("verifyPassword with the gate shut = %t, %v; want false, ErrBusy", ok, err)
	}
}

// A comparison runs 2^cost rounds in a slot every password check shares.
func TestVerifyBcrypt_CostAboveTheBound(t *testing.T) {
	// bcrypt.GenerateFromPassword("secret", 16)
	const stored = "$2a$16$paVvNhMKyXejCivX4cZcnO/8ug1qC2k0k3xc9LkkglQLRqvOA1qxG"

	if verifies(t, UserInfo{Password: stored}, "secret") {
		t.Error("a hash above the cost bound was run")
	}
	// running a cost of 15 takes seconds, so the other side of the bound is read, not run
	if overBcryptCost("$2a$15$" + stored[7:]) {
		t.Error("a hash at the cost bound is refused")
	}
}

// A stored value that can never match is refused after a derivation, as a
// wrong password is: an answer at once tells such an account from a real one.
func TestVerify_UnmatchableHashCostsADerivation(t *testing.T) {
	// argon2id over 15 MiB takes far longer; a refusal without one, far less
	const derivation = 5 * time.Millisecond

	hashed, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	tests := map[string]string{
		"a locked account":               LockedPasswordHash,
		"an argon2id hash out of bounds": "$argon2id$v=19$m=1048576,t=1,p=1$c29tZXNhbHQ$" + base64.RawStdEncoding.EncodeToString(make([]byte, 32)),
		"a bcrypt hash cut short":        string(hashed[:30]),
		"a bcrypt salt bcrypt rejects":   string(hashed[:10]) + "!" + string(hashed[11:]),
	}
	for name, stored := range tests {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			if verifies(t, UserInfo{Password: stored}, "secret") {
				t.Fatal("a value that can never match verified")
			}
			if took := time.Since(start); took < derivation {
				t.Errorf("refused in %v, without a derivation", took)
			}
		})
	}
}

func TestVerifyInvalidHash(t *testing.T) {
	u := UserInfo{Password: "notahash"}
	if verifies(t, u, "anything") {
		t.Error("garbage hash should not verify")
	}
}

// verifies is verifyPassword for a test whose gate never refuses.
func verifies(t *testing.T, u UserInfo, password string) bool {
	t.Helper()
	ok, err := verifyPassword(u, password)
	if err != nil {
		t.Fatalf("verifyPassword: %v", err)
	}
	return ok
}
