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

package mock

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"

	"github.com/google/uuid"

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
	"github.com/jakekiernan/secret-rotator/internal/provider"
)

// Provider issues synthetic credentials. Revoked IDs are retained for assertions.
type Provider struct {
	mu      sync.Mutex
	issued  map[string]provider.Credential
	revoked map[string]struct{}
}

// New returns an empty mock provider.
func New() *Provider {
	return &Provider{
		issued:  make(map[string]provider.Credential),
		revoked: make(map[string]struct{}),
	}
}

// Issue creates a random credential unless the policy asks the mock to fail.
func (p *Provider) Issue(_ context.Context, req provider.IssueRequest) (*provider.Credential, error) {
	if req.Policy != nil && req.Policy.Spec.Provider.Mock != nil && req.Policy.Spec.Provider.Mock.FailIssue {
		return nil, fmt.Errorf("mock provider refused to issue a credential")
	}

	prefix := "mock"
	if req.Policy != nil && req.Policy.Spec.Provider.Mock != nil && req.Policy.Spec.Provider.Mock.UsernamePrefix != "" {
		prefix = req.Policy.Spec.Provider.Mock.UsernamePrefix
	}

	password, err := randomHex(24)
	if err != nil {
		return nil, fmt.Errorf("generate mock password: %w", err)
	}

	cred := provider.Credential{
		ID:       uuid.NewString(),
		Username: fmt.Sprintf("%s-%s", prefix, uuid.NewString()[:8]),
		Password: password,
	}

	p.mu.Lock()
	p.issued[cred.ID] = cred
	p.mu.Unlock()
	return &cred, nil
}

// Revoke marks a credential ID as revoked. Unknown IDs are treated as already gone.
func (p *Provider) Revoke(_ context.Context, _ *rotationv1alpha1.RotationPolicy, credentialID string) error {
	if credentialID == "" {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.revoked[credentialID] = struct{}{}
	delete(p.issued, credentialID)
	return nil
}

// Revoked reports whether a credential ID was revoked.
func (p *Provider) Revoked(credentialID string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.revoked[credentialID]
	return ok
}

// IssuedCount returns the number of credentials that have not been revoked.
func (p *Provider) IssuedCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.issued)
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
