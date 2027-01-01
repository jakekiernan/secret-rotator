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
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
	"github.com/jakekiernan/secret-rotator/internal/provider"
)

const (
	defaultTokenPath     = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	defaultDatabaseMount = "database"
)

// Provider issues PostgreSQL credentials from Vault using Kubernetes auth.
type Provider struct {
	Client     client.Client
	HTTPClient *http.Client
	TokenPath  string
	// StaticToken is rejected. It exists only so tests can prove the provider ignores it.
	StaticToken string
}

// New returns a Vault PostgreSQL provider.
func New() *Provider {
	return &Provider{
		HTTPClient: &http.Client{Timeout: 15 * time.Second},
		TokenPath:  defaultTokenPath,
	}
}

type vaultResponse struct {
	Auth *struct {
		ClientToken string `json:"client_token"`
	} `json:"auth"`
	LeaseID string `json:"lease_id"`
	Data    struct {
		Username string `json:"username"`
		Password string `json:"password"`
	} `json:"data"`
	Errors []string `json:"errors"`
}

// Issue logs in with the Kubernetes auth method and reads database credentials.
func (p *Provider) Issue(ctx context.Context, req provider.IssueRequest) (*provider.Credential, error) {
	if p.StaticToken != "" || os.Getenv("VAULT_TOKEN") != "" {
		return nil, fmt.Errorf("static Vault tokens are not supported")
	}
	cfg := req.Policy.Spec.Provider.VaultPostgres
	if cfg == nil {
		return nil, fmt.Errorf("vaultPostgres config is required")
	}

	httpClient, err := p.clientFor(ctx, req.Policy, cfg)
	if err != nil {
		return nil, err
	}
	token, err := p.login(ctx, httpClient, cfg)
	if err != nil {
		return nil, err
	}

	switch cfg.CredentialsType {
	case "dynamic":
		return p.issueDynamic(ctx, httpClient, cfg, token, req.Policy)
	case "static":
		return p.issueStatic(ctx, httpClient, cfg, token, req.Policy)
	default:
		return nil, fmt.Errorf("unsupported credentials type")
	}
}

// Revoke revokes a dynamic lease or rotates a static role so the old password dies.
func (p *Provider) Revoke(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, credentialID string) error {
	if credentialID == "" {
		return nil
	}
	if os.Getenv("VAULT_TOKEN") != "" {
		return fmt.Errorf("static Vault tokens are not supported")
	}
	cfg := policy.Spec.Provider.VaultPostgres
	if cfg == nil {
		return fmt.Errorf("vaultPostgres config is required")
	}
	httpClient, err := p.clientFor(ctx, policy, cfg)
	if err != nil {
		return err
	}
	token, err := p.login(ctx, httpClient, cfg)
	if err != nil {
		return err
	}

	kind, value, ok := strings.Cut(credentialID, ":")
	if !ok {
		return fmt.Errorf("credential id is invalid")
	}
	switch kind {
	case "dynamic":
		return p.revokeLease(ctx, httpClient, cfg, token, value)
	case "static":
		return p.rotateStatic(ctx, httpClient, cfg, token, value)
	default:
		return fmt.Errorf("credential id is invalid")
	}
}

func (p *Provider) issueDynamic(
	ctx context.Context,
	httpClient *http.Client,
	cfg *rotationv1alpha1.VaultPostgresSpec,
	token string,
	policy *rotationv1alpha1.RotationPolicy,
) (*provider.Credential, error) {
	role := nextDynamicRole(cfg, policy.Status.CurrentCredentialID)
	if role == "" {
		return nil, fmt.Errorf("vaultPostgres.currentRole is required")
	}

	mount := cfg.DatabaseMount
	if mount == "" {
		mount = defaultDatabaseMount
	}
	var resp vaultResponse
	if err := p.do(ctx, httpClient, http.MethodGet, cfg.Address, "/v1/"+mount+"/creds/"+role, token, nil, &resp); err != nil {
		return nil, err
	}
	if resp.Data.Username == "" || resp.Data.Password == "" || resp.LeaseID == "" {
		return nil, fmt.Errorf("vault returned an incomplete dynamic credential")
	}
	return &provider.Credential{
		ID:       "dynamic:" + resp.LeaseID,
		Username: resp.Data.Username,
		Password: resp.Data.Password,
	}, nil
}

func (p *Provider) issueStatic(
	ctx context.Context,
	httpClient *http.Client,
	cfg *rotationv1alpha1.VaultPostgresSpec,
	token string,
	policy *rotationv1alpha1.RotationPolicy,
) (*provider.Credential, error) {
	if cfg.CurrentRole == "" || cfg.NextRole == "" {
		return nil, fmt.Errorf("static rotation requires currentRole and nextRole")
	}
	role := cfg.NextRole
	if strings.HasPrefix(policy.Status.CurrentCredentialID, "static:"+cfg.NextRole) {
		role = cfg.CurrentRole
	}
	if err := p.rotateStatic(ctx, httpClient, cfg, token, role); err != nil {
		return nil, err
	}
	mount := cfg.DatabaseMount
	if mount == "" {
		mount = defaultDatabaseMount
	}
	var resp vaultResponse
	path := "/v1/" + mount + "/static-creds/" + role
	if err := p.do(ctx, httpClient, http.MethodGet, cfg.Address, path, token, nil, &resp); err != nil {
		return nil, err
	}
	if resp.Data.Username == "" || resp.Data.Password == "" {
		return nil, fmt.Errorf("vault returned an incomplete static credential")
	}
	return &provider.Credential{
		ID:       "static:" + role,
		Username: resp.Data.Username,
		Password: resp.Data.Password,
	}, nil
}

func (p *Provider) login(
	ctx context.Context,
	httpClient *http.Client,
	cfg *rotationv1alpha1.VaultPostgresSpec,
) (string, error) {
	jwt, err := os.ReadFile(p.tokenPath())
	if err != nil {
		return "", fmt.Errorf("read service account token: %w", err)
	}
	mount := cfg.Mount
	if mount == "" {
		mount = "kubernetes"
	}
	body, _ := json.Marshal(map[string]string{
		"role": cfg.Role,
		"jwt":  strings.TrimSpace(string(jwt)),
	})
	var resp vaultResponse
	if err := p.do(ctx, httpClient, http.MethodPost, cfg.Address, "/v1/auth/"+mount+"/login", "", body, &resp); err != nil {
		return "", err
	}
	if resp.Auth == nil || resp.Auth.ClientToken == "" {
		return "", fmt.Errorf("vault kubernetes login failed")
	}
	return resp.Auth.ClientToken, nil
}

func (p *Provider) revokeLease(
	ctx context.Context,
	httpClient *http.Client,
	cfg *rotationv1alpha1.VaultPostgresSpec,
	token, leaseID string,
) error {
	body, _ := json.Marshal(map[string]string{"lease_id": leaseID})
	return p.do(ctx, httpClient, http.MethodPut, cfg.Address, "/v1/sys/leases/revoke", token, body, nil)
}

func (p *Provider) rotateStatic(
	ctx context.Context,
	httpClient *http.Client,
	cfg *rotationv1alpha1.VaultPostgresSpec,
	token, role string,
) error {
	mount := cfg.DatabaseMount
	if mount == "" {
		mount = defaultDatabaseMount
	}
	return p.do(ctx, httpClient, http.MethodPost, cfg.Address, "/v1/"+mount+"/rotate-role/"+role, token, []byte("{}"), nil)
}

func (p *Provider) do(
	ctx context.Context,
	httpClient *http.Client,
	method, address, path, token string,
	body []byte,
	out *vaultResponse,
) error {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(address, "/")+path, reader)
	if err != nil {
		return fmt.Errorf("build vault request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("vault request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	payload, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read vault response")
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("vault returned status %d", resp.StatusCode)
	}
	if out == nil || len(payload) == 0 {
		return nil
	}
	if err := json.Unmarshal(payload, out); err != nil {
		return fmt.Errorf("decode vault response")
	}
	return nil
}

func (p *Provider) clientFor(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, cfg *rotationv1alpha1.VaultPostgresSpec) (*http.Client, error) {
	if cfg.CASecret == "" {
		if p.HTTPClient != nil {
			return p.HTTPClient, nil
		}
		return &http.Client{Timeout: 15 * time.Second}, nil
	}

	pool, err := p.loadCA(ctx, policy, cfg.CASecret)
	if err != nil {
		return nil, err
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
	if p.HTTPClient != nil {
		clone := *p.HTTPClient
		clone.Transport = &http.Transport{TLSClientConfig: tlsCfg}
		return &clone, nil
	}
	return &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg}}, nil
}

func (p *Provider) loadCA(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, name string) (*x509.CertPool, error) {
	if p.Client == nil {
		return nil, fmt.Errorf("vault CA secret is not readable")
	}
	secret := &corev1.Secret{}
	key := types.NamespacedName{Namespace: policy.Namespace, Name: name}
	if err := p.Client.Get(ctx, key, secret); err != nil {
		return nil, fmt.Errorf("vault CA secret is not readable")
	}
	pem := secret.Data["ca.crt"]
	if len(pem) == 0 {
		return nil, fmt.Errorf("vault CA secret is missing ca.crt")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("vault CA secret is invalid")
	}
	return pool, nil
}

func nextDynamicRole(cfg *rotationv1alpha1.VaultPostgresSpec, currentID string) string {
	role := cfg.CurrentRole
	if role == "" {
		return cfg.NextRole
	}
	if cfg.NextRole == "" || currentID == "" {
		return role
	}
	if dynamicRoleName(currentID) == cfg.CurrentRole {
		return cfg.NextRole
	}
	return cfg.CurrentRole
}

func dynamicRoleName(credentialID string) string {
	_, leaseID, ok := strings.Cut(credentialID, ":")
	if !ok {
		return ""
	}
	parts := strings.Split(leaseID, "/")
	if len(parts) < 2 {
		return ""
	}
	return parts[len(parts)-2]
}

func (p *Provider) tokenPath() string {
	if p.TokenPath == "" {
		return defaultTokenPath
	}
	return p.TokenPath
}
