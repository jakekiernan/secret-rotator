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

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
	"github.com/jakekiernan/secret-rotator/internal/provider"
)

const (
	defaultTokenPath     = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	defaultDatabaseMount = "database"
)

// Provider issues PostgreSQL credentials from Vault using Kubernetes auth.
type Provider struct {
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

	client := p.clientFor(cfg)
	token, err := p.login(ctx, client, cfg)
	if err != nil {
		return nil, err
	}

	switch cfg.CredentialsType {
	case "dynamic":
		return p.issueDynamic(ctx, client, cfg, token, req.Policy)
	case "static":
		return p.issueStatic(ctx, client, cfg, token, req.Policy)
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
	client := p.clientFor(cfg)
	token, err := p.login(ctx, client, cfg)
	if err != nil {
		return err
	}

	kind, value, ok := strings.Cut(credentialID, ":")
	if !ok {
		return fmt.Errorf("credential id is invalid")
	}
	switch kind {
	case "dynamic":
		return p.revokeLease(ctx, client, cfg, token, value)
	case "static":
		return p.rotateStatic(ctx, client, cfg, token, value)
	default:
		return fmt.Errorf("credential id is invalid")
	}
}

func (p *Provider) issueDynamic(
	ctx context.Context,
	client *http.Client,
	cfg *rotationv1alpha1.VaultPostgresSpec,
	token string,
	policy *rotationv1alpha1.RotationPolicy,
) (*provider.Credential, error) {
	role := cfg.CurrentRole
	if policy.Status.CurrentCredentialID != "" && cfg.NextRole != "" {
		if strings.Contains(policy.Status.CurrentCredentialID, ":"+cfg.CurrentRole+":") || cfg.CurrentRole == "" {
			role = cfg.NextRole
		}
	}
	if role == "" {
		role = cfg.NextRole
	}
	if role == "" {
		return nil, fmt.Errorf("vaultPostgres.currentRole is required")
	}

	mount := cfg.DatabaseMount
	if mount == "" {
		mount = defaultDatabaseMount
	}
	var resp vaultResponse
	if err := p.do(ctx, client, http.MethodGet, cfg.Address, "/v1/"+mount+"/creds/"+role, token, nil, &resp); err != nil {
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
	client *http.Client,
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
	if err := p.rotateStatic(ctx, client, cfg, token, role); err != nil {
		return nil, err
	}
	mount := cfg.DatabaseMount
	if mount == "" {
		mount = defaultDatabaseMount
	}
	var resp vaultResponse
	path := "/v1/" + mount + "/static-creds/" + role
	if err := p.do(ctx, client, http.MethodGet, cfg.Address, path, token, nil, &resp); err != nil {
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
	client *http.Client,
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
	if err := p.do(ctx, client, http.MethodPost, cfg.Address, "/v1/auth/"+mount+"/login", "", body, &resp); err != nil {
		return "", err
	}
	if resp.Auth == nil || resp.Auth.ClientToken == "" {
		return "", fmt.Errorf("vault kubernetes login failed")
	}
	return resp.Auth.ClientToken, nil
}

func (p *Provider) revokeLease(
	ctx context.Context,
	client *http.Client,
	cfg *rotationv1alpha1.VaultPostgresSpec,
	token, leaseID string,
) error {
	body, _ := json.Marshal(map[string]string{"lease_id": leaseID})
	return p.do(ctx, client, http.MethodPut, cfg.Address, "/v1/sys/leases/revoke", token, body, nil)
}

func (p *Provider) rotateStatic(
	ctx context.Context,
	client *http.Client,
	cfg *rotationv1alpha1.VaultPostgresSpec,
	token, role string,
) error {
	mount := cfg.DatabaseMount
	if mount == "" {
		mount = defaultDatabaseMount
	}
	return p.do(ctx, client, http.MethodPost, cfg.Address, "/v1/"+mount+"/rotate-role/"+role, token, []byte("{}"), nil)
}

func (p *Provider) do(
	ctx context.Context,
	client *http.Client,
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
	resp, err := client.Do(req)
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

func (p *Provider) clientFor(cfg *rotationv1alpha1.VaultPostgresSpec) *http.Client {
	if p.HTTPClient != nil && cfg.CASecret == "" && strings.HasPrefix(cfg.Address, "http://") {
		return p.HTTPClient
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CASecret != "" {
		// CA bundles are loaded by the controller and injected through HTTPClient in production wiring.
		tlsCfg.RootCAs = x509.NewCertPool()
	}
	if p.HTTPClient != nil {
		clone := *p.HTTPClient
		if clone.Transport == nil {
			clone.Transport = &http.Transport{TLSClientConfig: tlsCfg}
		}
		return &clone
	}
	return &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg}}
}

func (p *Provider) tokenPath() string {
	if p.TokenPath == "" {
		return defaultTokenPath
	}
	return p.TokenPath
}
