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

package vaultpg

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
	"github.com/jakekiernan/secret-rotator/internal/provider"
)

func TestIssueDynamicAndRevoke(t *testing.T) {
	jwtFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(jwtFile, []byte("synthetic-jwt"), 0o600); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/auth/kubernetes/login", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"auth": map[string]string{"client_token": "s.short-lived"},
		})
	})
	mux.HandleFunc("/v1/database/creds/app-a", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "s.short-lived" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"lease_id": "database/creds/app-a/abc",
			"data":     map[string]string{"username": "v-app-a", "password": "synthetic-pass"},
		})
	})
	mux.HandleFunc("/v1/sys/leases/revoke", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	p := New()
	p.TokenPath = jwtFile
	p.HTTPClient = srv.Client()

	policy := &rotationv1alpha1.RotationPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "db", Namespace: "demo"},
		Spec: rotationv1alpha1.RotationPolicySpec{
			Provider: rotationv1alpha1.ProviderSpec{
				Type: rotationv1alpha1.ProviderVaultPostgres,
				VaultPostgres: &rotationv1alpha1.VaultPostgresSpec{
					Address:         srv.URL,
					Role:            "secret-rotator",
					CredentialsType: "dynamic",
					CurrentRole:     "app-a",
				},
			},
		},
	}

	cred, err := p.Issue(context.Background(), provider.IssueRequest{Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	if cred.Username != "v-app-a" || cred.Password != "synthetic-pass" {
		t.Fatal("unexpected credential")
	}
	if err := p.Revoke(context.Background(), policy, cred.ID); err != nil {
		t.Fatal(err)
	}
}

func TestRejectsStaticVaultToken(t *testing.T) {
	t.Setenv("VAULT_TOKEN", "root")
	p := New()
	_, err := p.Issue(context.Background(), provider.IssueRequest{
		Policy: &rotationv1alpha1.RotationPolicy{
			Spec: rotationv1alpha1.RotationPolicySpec{
				Provider: rotationv1alpha1.ProviderSpec{
					VaultPostgres: &rotationv1alpha1.VaultPostgresSpec{
						Address:         "http://127.0.0.1:8200",
						Role:            "secret-rotator",
						CredentialsType: "dynamic",
						CurrentRole:     "app-a",
					},
				},
			},
		},
	})
	if err == nil {
		t.Fatal("expected static token rejection")
	}
}
