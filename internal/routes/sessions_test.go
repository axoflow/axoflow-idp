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
	"strings"
	"testing"
)

func TestAdminDeleteUser_EndsTheUsersSessions(t *testing.T) {
	r := newTestRoutes(t, false)
	bobSession := r.session.Create("bob")
	cookie, csrf := r.authed("admin1")

	rec := postForm(r.AdminDeleteUser, "/admin/users/delete", cookie, url.Values{"csrf_token": {csrf}, "user_id": {"bob"}})

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", rec.Code)
	}
	if _, err := r.session.Get(bobSession); err == nil {
		t.Error("the deleted user's session is still held")
	}
	if _, err := r.session.Get(cookie.Value); err != nil {
		t.Error("the admin's session was ended")
	}
}

// The /oidc/auth form signs in over a live session and replaces its cookie.
func TestOidcAuth_LoginEndsTheReplacedSession(t *testing.T) {
	tests := map[string]struct {
		password  string
		wantEnded bool
	}{
		"a successful login": {"bobpass1", true},
		"a failed login":     {"wrong", false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			r, old := newOidcTestRoutes(t)
			// a browser can hold a second session cookie, set for another path
			stale := &http.Cookie{Name: "session", Value: r.session.Create("bob")}
			q := url.Values{"scope": {"openid"}, "response_type": {"code"}, "client_id": {"app"}, "redirect_uri": {testRedirectURI}}
			form := url.Values{"username": {"bob"}, "password": {tt.password}}
			req := httptest.NewRequest(http.MethodPost, "/oidc/auth?"+q.Encode(), strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.AddCookie(old)
			req.AddCookie(stale)
			rec := httptest.NewRecorder()

			r.OidcAuth(rec, req)

			for name, cookie := range map[string]*http.Cookie{"first": old, "second": stale} {
				_, err := r.session.Get(cookie.Value)
				if ended := err != nil; ended != tt.wantEnded {
					t.Fatalf("the session of the %s cookie ended = %t, want %t (status %d)", name, ended, tt.wantEnded, rec.Code)
				}
			}
			if !tt.wantEnded {
				return
			}
			replacement := sessionCookieOf(rec)
			if replacement == nil {
				t.Fatalf("no new session cookie (status %d)", rec.Code)
			}
			if _, err := r.session.Get(replacement.Value); err != nil {
				t.Error("the new session does not resolve")
			}
		})
	}
}

// login keeps a session only while this holds: Verify takes ~100ms, and a reset
// that lands meanwhile ends only the sessions it finds.
func TestInForce_FollowsTheStoredPassword(t *testing.T) {
	tests := map[string]struct {
		change func(r *Routes) error
		want   bool
	}{
		"nothing changed":         {func(*Routes) error { return nil }, true},
		"the password was reset":  {func(r *Routes) error { return r.user.SetPassword("bob", "bobpass99") }, false},
		"the account was deleted": {func(r *Routes) error { return r.user.AdminDelete("admin1", "bob") }, false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			r := newTestRoutes(t, false)
			checked, ok := r.user.Authenticate("bob", "bobpass1")
			if !ok {
				t.Fatal("bob does not sign in")
			}
			if err := tt.change(r); err != nil {
				t.Fatal(err)
			}

			if got := r.inForce(checked)(); got != tt.want {
				t.Errorf("the checked password is in force = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestAccountChange_EndsTheUsersResetLink(t *testing.T) {
	changes := map[string]func(r *Routes) *httptest.ResponseRecorder{
		"the user changes the password": func(r *Routes) *httptest.ResponseRecorder {
			cookie, csrf := r.authed("bob")
			return postForm(r.ChangePassword, "/password", cookie, url.Values{"csrf_token": {csrf}, "current_password": {"bobpass1"}, "new_password": {"bobpass99"}})
		},
		"an admin resets the password": func(r *Routes) *httptest.ResponseRecorder {
			cookie, csrf := r.authed("admin1")
			return postForm(r.AdminResetPassword, "/admin/users/reset-password", cookie, url.Values{"csrf_token": {csrf}, "user_id": {"bob"}, "new_password": {"bobpass99"}})
		},
		"an admin deletes the account": func(r *Routes) *httptest.ResponseRecorder {
			cookie, csrf := r.authed("admin1")
			return postForm(r.AdminDeleteUser, "/admin/users/delete", cookie, url.Values{"csrf_token": {csrf}, "user_id": {"bob"}})
		},
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			r := newTestRoutes(t, false)
			link, err := r.resetTokens.Create("bob")
			if err != nil {
				t.Fatal(err)
			}

			if rec := change(r); rec.Code >= http.StatusBadRequest {
				t.Fatalf("status = %d", rec.Code)
			}

			if _, ok := r.resetTokens.Peek(link); ok {
				t.Error("a reset link from before the change still works")
			}
		})
	}
}

func deviceCookieOf(rec *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == "device" {
			return c
		}
	}
	return nil
}

// The device cookie lifts the sign-in limit for its browser, and used to do so
// for whoever held one after the password had been changed against them.
func TestLogin_DeviceFromBeforeAPasswordChangeIsLimited(t *testing.T) {
	r := newTestRoutes(t, false)
	login := func(device *http.Cookie) *httptest.ResponseRecorder {
		return postForm(r.Login, "/login", device, url.Values{"username": {"bob"}, "password": {"bobpass1"}})
	}
	device := deviceCookieOf(login(nil))
	if device == nil {
		t.Fatal("no device cookie after a sign-in")
	}
	if err := r.user.SetPassword("bob", "bobpass99"); err != nil {
		t.Fatal(err)
	}

	for range attemptBurst {
		login(device)
	}

	if rec := login(device); rec.Code != http.StatusUnauthorized || rec.Header().Get("Retry-After") == "" {
		t.Errorf("a guess from a browser known before the password change = %d Retry-After %q, want 401 and a wait", rec.Code, rec.Header().Get("Retry-After"))
	}
}

// Without a new cookie the owner would wait behind whoever uses up the attempts.
func TestSettingAPassword_KeepsItsBrowserKnown(t *testing.T) {
	sets := map[string]func(r *Routes) *httptest.ResponseRecorder{
		"a password change": func(r *Routes) *httptest.ResponseRecorder {
			cookie, csrf := r.authed("bob")
			return postForm(r.ChangePassword, "/password", cookie, url.Values{"csrf_token": {csrf}, "current_password": {"bobpass1"}, "new_password": {"bobpass99"}})
		},
		"a reset link": func(r *Routes) *httptest.ResponseRecorder {
			link, _ := r.resetTokens.Create("bob")
			return postForm(r.SetPassword, "/set-password", nil, url.Values{"token": {link}, "new_password": {"bobpass99"}})
		},
	}
	for name, set := range sets {
		t.Run(name, func(t *testing.T) {
			r := newTestRoutes(t, false)

			rec := set(r)

			device := deviceCookieOf(rec)
			if device == nil {
				t.Fatalf("no device cookie (status %d)", rec.Code)
			}
			req := httptest.NewRequest(http.MethodPost, "/login", nil)
			req.AddCookie(device)
			if !r.knownDevice(req, "bob") {
				t.Error("the browser that set the password is no longer known")
			}
		})
	}
}
