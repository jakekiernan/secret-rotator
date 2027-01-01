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

package webhook

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
	"github.com/jakekiernan/secret-rotator/internal/provider"
)

// Provider issues and revokes credentials through an HTTP webhook.
type Provider struct {
	Client     client.Client
	HTTPClient *http.Client
}

// New returns a webhook provider.
func New(c client.Client) *Provider {
	return &Provider{
		Client: c,
		HTTPClient: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

type issueResponse struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// Issue POSTs a rotation request and expects id, username, and password.
func (p *Provider) Issue(ctx context.Context, req provider.IssueRequest) (*provider.Credential, error) {
	cfg := req.Policy.Spec.Provider.Webhook
	if cfg == nil {
		return nil, fmt.Errorf("webhook config is required")
	}
	if cfg.InsecureSkipVerify && os.Getenv("ALLOW_INSECURE_WEBHOOKS") != "true" {
		return nil, fmt.Errorf("insecure webhook TLS is disabled")
	}
	ctx, cancel := withTimeout(ctx, cfg.Timeout.Duration)
	defer cancel()

	body, _ := json.Marshal(map[string]string{
		"namespace":  req.Policy.Namespace,
		"policy":     req.Policy.Name,
		"rotationID": req.RotationID,
	})
	var resp issueResponse
	if err := p.post(ctx, req.Policy, cfg.IssueURL, body, &resp); err != nil {
		return nil, err
	}
	if resp.ID == "" || resp.Password == "" {
		return nil, fmt.Errorf("webhook returned an incomplete credential")
	}
	return &provider.Credential{ID: resp.ID, Username: resp.Username, Password: resp.Password}, nil
}

// Revoke POSTs the credential ID to the revoke URL.
func (p *Provider) Revoke(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, credentialID string) error {
	if credentialID == "" {
		return nil
	}
	cfg := policy.Spec.Provider.Webhook
	if cfg == nil {
		return fmt.Errorf("webhook config is required")
	}
	if cfg.InsecureSkipVerify && os.Getenv("ALLOW_INSECURE_WEBHOOKS") != "true" {
		return fmt.Errorf("insecure webhook TLS is disabled")
	}
	ctx, cancel := withTimeout(ctx, cfg.Timeout.Duration)
	defer cancel()
	body, _ := json.Marshal(map[string]string{"id": credentialID})
	return p.post(ctx, policy, cfg.RevokeURL, body, nil)
}

func (p *Provider) post(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, rawURL string, body []byte, out any) error {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("webhook request is invalid")
	}
	httpReq.Header.Set("Content-Type", "application/json")
	token, err := p.token(ctx, policy)
	if err != nil {
		return err
	}
	if token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+token)
	}

	httpClient := p.clientFor(policy)
	resp, err := httpClient.Do(httpReq)
	if err != nil {
		return fmt.Errorf("webhook request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	payload, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read webhook response")
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}
	if out == nil || len(payload) == 0 {
		return nil
	}
	if err := json.Unmarshal(payload, out); err != nil {
		return fmt.Errorf("decode webhook response")
	}
	return nil
}

func withTimeout(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, timeout)
}

func (p *Provider) clientFor(policy *rotationv1alpha1.RotationPolicy) *http.Client {
	httpClient := p.HTTPClient
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	cfg := policy.Spec.Provider.Webhook
	if cfg == nil || !cfg.InsecureSkipVerify {
		return httpClient
	}
	clone := *httpClient
	clone.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}}
	return &clone
}

func (p *Provider) token(ctx context.Context, policy *rotationv1alpha1.RotationPolicy) (string, error) {
	cfg := policy.Spec.Provider.Webhook
	if cfg == nil || cfg.TokenSecretRef == "" || p.Client == nil {
		return "", nil
	}
	secret := &corev1.Secret{}
	key := types.NamespacedName{Namespace: policy.Namespace, Name: cfg.TokenSecretRef}
	if err := p.Client.Get(ctx, key, secret); err != nil {
		return "", fmt.Errorf("webhook token secret is not readable")
	}
	return string(secret.Data["token"]), nil
}
