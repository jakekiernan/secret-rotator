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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
	"github.com/jakekiernan/secret-rotator/internal/provider"
)

const (
	testVaultClientToken = "s.short-lived"
	testVaultPassword    = "synthetic-pass"
	testVaultAuthRole    = "secret-rotator"
	testCredsDynamic     = "dynamic"
	testRoleAppA         = "app-a"
	testNamespace        = "demo"
)

func TestIssueDynamicAndRevoke(t *testing.T) {
	jwtFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(jwtFile, []byte("synthetic-jwt"), 0o600); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/auth/kubernetes/login", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"auth": map[string]string{"client_token": testVaultClientToken},
		})
	})
	mux.HandleFunc("/v1/database/creds/app-a", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != testVaultClientToken {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"lease_id": "database/creds/app-a/abc",
			"data":     map[string]string{"username": "v-app-a", "password": testVaultPassword},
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
		ObjectMeta: metav1.ObjectMeta{Name: "db", Namespace: testNamespace},
		Spec: rotationv1alpha1.RotationPolicySpec{
			Provider: rotationv1alpha1.ProviderSpec{
				Type: rotationv1alpha1.ProviderVaultPostgres,
				VaultPostgres: &rotationv1alpha1.VaultPostgresSpec{
					Address:         srv.URL,
					Role:            testVaultAuthRole,
					CredentialsType: testCredsDynamic,
					CurrentRole:     testRoleAppA,
				},
			},
		},
	}

	cred, err := p.Issue(context.Background(), provider.IssueRequest{Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	if cred.Username != "v-app-a" || cred.Password != testVaultPassword {
		t.Fatal("unexpected credential")
	}
	if err := p.Revoke(context.Background(), policy, cred.ID); err != nil {
		t.Fatal(err)
	}
}

func TestIssueDynamicAlternatesRoles(t *testing.T) {
	jwtFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(jwtFile, []byte("synthetic-jwt"), 0o600); err != nil {
		t.Fatal(err)
	}

	var gotRole string
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/auth/kubernetes/login", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"auth": map[string]string{"client_token": testVaultClientToken},
		})
	})
	mux.HandleFunc("/v1/database/creds/", func(w http.ResponseWriter, r *http.Request) {
		gotRole = strings.TrimPrefix(r.URL.Path, "/v1/database/creds/")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"lease_id": "database/creds/" + gotRole + "/abc",
			"data":     map[string]string{"username": "v-" + gotRole, "password": testVaultPassword},
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	p := New()
	p.TokenPath = jwtFile
	p.HTTPClient = srv.Client()

	policy := &rotationv1alpha1.RotationPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "db", Namespace: testNamespace},
		Spec: rotationv1alpha1.RotationPolicySpec{
			Provider: rotationv1alpha1.ProviderSpec{
				Type: rotationv1alpha1.ProviderVaultPostgres,
				VaultPostgres: &rotationv1alpha1.VaultPostgresSpec{
					Address:         srv.URL,
					Role:            testVaultAuthRole,
					CredentialsType: testCredsDynamic,
					CurrentRole:     testRoleAppA,
					NextRole:        "app-b",
				},
			},
		},
		Status: rotationv1alpha1.RotationPolicyStatus{
			CurrentCredentialID: "dynamic:database/creds/app-a/YY45AFxaUXXqI3GN9D9qtQBe",
		},
	}

	cred, err := p.Issue(context.Background(), provider.IssueRequest{Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	if gotRole != "app-b" {
		t.Fatalf("role = %s", gotRole)
	}
	if cred.Username != "v-app-b" {
		t.Fatalf("username = %s", cred.Username)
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
						Role:            testVaultAuthRole,
						CredentialsType: testCredsDynamic,
						CurrentRole:     testRoleAppA,
					},
				},
			},
		},
	})
	if err == nil {
		t.Fatal("expected static token rejection")
	}
}

func TestLoadCASecret(t *testing.T) {
	caPEM := testCAPEM(t)
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "vault-ca", Namespace: testNamespace},
		Data:       map[string][]byte{"ca.crt": caPEM},
	}
	p := New()
	p.Client = fake.NewClientBuilder().WithScheme(scheme).WithObjects(secret).Build()

	policy := &rotationv1alpha1.RotationPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "db", Namespace: testNamespace},
	}
	cfg := &rotationv1alpha1.VaultPostgresSpec{CASecret: "vault-ca", Address: "https://vault.example:8200"}
	httpClient, err := p.clientFor(context.Background(), policy, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if httpClient == nil {
		t.Fatal("expected client")
	}

	p.Client = nil
	if _, err := p.clientFor(context.Background(), policy, cfg); err == nil {
		t.Fatal("expected missing client to fail closed")
	}
}

func testCAPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
