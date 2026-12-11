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

package routes

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/axoflow/axoflow-idp/pkg/user"
)

// breakStorage makes every later write of the user database fail, and
// returns where the database was.
func breakStorage(t *testing.T, r *Routes) string {
	t.Helper()
	dir := filepath.Dir(r.user.FilePath)
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

// Issue #24: the first registration closed the bootstrap window in memory
// while the account never reached the file.
func TestRegister_SaveFailureKeepsTheBootstrapWindowOpen(t *testing.T) {
	r := newBootstrapRoutes(t, `[]`, user.Config{AllowBootstrap: true, UserAdminGroup: "admins"})
	dir := breakStorage(t, r)

	rec := postRegister(t, r, "first")

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if strings.Contains(rec.Body.String(), dir) {
		t.Error("the answer shows where the user database is")
	}
	if sessionCookieOf(rec) != nil {
		t.Error("signed in as an account that was not saved")
	}
	if !r.user.RegistrationOpen() {
		t.Error("the bootstrap window closed behind an account that was not saved")
	}
}

// The error of a failed save names the file: every route answers it with its
// own 500 before the branch that shows an error to the client.
func TestRoutes_SaveFailureIsA500WithoutThePath(t *testing.T) {
	asAdmin := func(handler func(*Routes) http.HandlerFunc, path string, form url.Values) func(*Routes) *httptest.ResponseRecorder {
		return func(r *Routes) *httptest.ResponseRecorder {
			cookie, csrf := r.authed("admin1")
			form.Set("csrf_token", csrf)
			return postForm(handler(r), path, cookie, form)
		}
	}
	requests := map[string]func(*Routes) *httptest.ResponseRecorder{
		"admin register": asAdmin(func(r *Routes) http.HandlerFunc { return r.AdminRegister }, "/admin/register",
			url.Values{"username": {"carol"}, "email": {"carol@example.com"}, "password": {"carolpass1"}, "groups": {"user"}}),
		"admin register with a reset link": asAdmin(func(r *Routes) http.HandlerFunc { return r.AdminRegister }, "/admin/register",
			url.Values{"auth_method": {"reset_link"}, "username": {"carol"}, "email": {"carol@example.com"}, "groups": {"user"}}),
		"admin delete": asAdmin(func(r *Routes) http.HandlerFunc { return r.AdminDeleteUser }, "/admin/users/delete",
			url.Values{"user_id": {"bob"}}),
		"admin reset": asAdmin(func(r *Routes) http.HandlerFunc { return r.AdminResetPassword }, "/admin/users/reset-password",
			url.Values{"user_id": {"bob"}, "new_password": {"newpass12"}}),
		"admin group update": asAdmin(func(r *Routes) http.HandlerFunc { return r.AdminUpdateUserGroups }, "/admin/users/groups",
			url.Values{"user_id": {"bob"}, "groups": {"ops"}}),
		"password change": func(r *Routes) *httptest.ResponseRecorder {
			cookie, csrf := r.authed("bob")
			return postForm(r.ChangePassword, "/password", cookie,
				url.Values{"current_password": {"bobpass1"}, "new_password": {"newsecret"}, "csrf_token": {csrf}})
		},
		"reset link": func(r *Routes) *httptest.ResponseRecorder {
			token, err := r.resetTokens.Create("bob")
			if err != nil {
				t.Fatalf("reset token: %v", err)
			}
			return postForm(r.SetPassword, "/set-password", nil, url.Values{"token": {token}, "new_password": {"freshpass"}})
		},
	}
	for name, request := range requests {
		t.Run(name, func(t *testing.T) {
			r := newTestRoutes(t, false)
			dir := breakStorage(t, r)

			rec := request(r)

			if rec.Code != http.StatusInternalServerError {
				t.Errorf("status = %d, want 500", rec.Code)
			}
			if strings.Contains(rec.Body.String(), dir) {
				t.Error("the answer shows where the user database is")
			}
			if bob, ok := r.user.Authenticate("bob", "bobpass1"); !ok || !slices.Equal(bob.Groups, []string{"user"}) || r.user.Count() != 2 {
				t.Errorf("the users in memory changed: bob = %+v, %d users", bob.Groups, r.user.Count())
			}
		})
	}
}
