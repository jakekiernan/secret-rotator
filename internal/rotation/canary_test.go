/*
Copyright 2027 Jake Kiernan.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package rotation

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
	"github.com/jakekiernan/secret-rotator/internal/provider"
)

type stubPinger struct {
	err error
	dsn string
}

func (s *stubPinger) Ping(_ context.Context, dsn string) error {
	s.dsn = dsn
	return s.err
}

const (
	canaryUser     = "canary-user"
	canaryPassword = "synthetic"
	canaryCredID   = "cred-1"
)

func testCred() *provider.Credential {
	return &provider.Credential{ID: canaryCredID, Username: canaryUser, Password: canaryPassword}
}

func TestSQLCanarySuccess(t *testing.T) {
	t.Parallel()
	policy := newPolicy()
	policy.Spec.Canary = rotationv1alpha1.CanarySpec{
		Type: rotationv1alpha1.CanarySQL,
		SQL:  &rotationv1alpha1.SQLCanarySpec{Host: "db.example", Database: "payments", SSLMode: "disable"},
	}
	pinger := &stubPinger{}
	c := &Canary{SQL: pinger}
	cred := testCred()
	if err := c.Verify(context.Background(), policy, cred); err != nil {
		t.Fatal(err)
	}
	if pinger.dsn == "" {
		t.Fatal("expected sql ping")
	}
}

func TestSQLCanaryFailure(t *testing.T) {
	t.Parallel()
	policy := newPolicy()
	policy.Spec.Canary = rotationv1alpha1.CanarySpec{
		Type: rotationv1alpha1.CanarySQL,
		SQL:  &rotationv1alpha1.SQLCanarySpec{Host: "db.example", Database: "payments", SSLMode: "disable"},
	}
	c := &Canary{SQL: &stubPinger{err: fmt.Errorf("login failed")}}
	cred := testCred()
	if err := c.Verify(context.Background(), policy, cred); err == nil {
		t.Fatal("expected sql canary failure")
	}
}

func TestHTTPCanarySuccess(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != canaryUser || pass != canaryPassword {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	policy := newPolicy()
	policy.Spec.Canary = rotationv1alpha1.CanarySpec{
		Type: rotationv1alpha1.CanaryHTTP,
		HTTP: &rotationv1alpha1.HTTPCanarySpec{URL: srv.URL},
	}
	c := &Canary{HTTPClient: srv.Client()}
	cred := testCred()
	if err := c.Verify(context.Background(), policy, cred); err != nil {
		t.Fatal(err)
	}
}

func TestHTTPCanaryFailure(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)

	policy := newPolicy()
	policy.Spec.Canary = rotationv1alpha1.CanarySpec{
		Type: rotationv1alpha1.CanaryHTTP,
		HTTP: &rotationv1alpha1.HTTPCanarySpec{URL: srv.URL},
	}
	c := &Canary{HTTPClient: srv.Client()}
	cred := testCred()
	if err := c.Verify(context.Background(), policy, cred); err == nil {
		t.Fatal("expected http canary failure")
	}
}

func TestMockCanaryFailure(t *testing.T) {
	t.Parallel()
	policy := newPolicy()
	policy.Spec.Canary = rotationv1alpha1.CanarySpec{Type: rotationv1alpha1.CanaryMock}
	policy.Spec.Provider.Mock.FailCanary = true
	c := &Canary{}
	cred := testCred()
	if err := c.Verify(context.Background(), policy, cred); err == nil {
		t.Fatal("expected mock canary failure")
	}
}
