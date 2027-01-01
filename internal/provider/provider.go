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

package provider

import (
	"context"
	"fmt"

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
)

// Credential is a newly issued login. Data values are secret and must never be logged.
type Credential struct {
	ID       string
	Username string
	Password string
}

// String redacts secret values.
func (c Credential) String() string {
	return fmt.Sprintf("Credential{ID:%s Username:<redacted> Password:<redacted>}", c.ID)
}

// IssueRequest is the non-secret input to a provider.
type IssueRequest struct {
	Policy     *rotationv1alpha1.RotationPolicy
	RotationID string
}

// Provider issues and revokes credentials.
type Provider interface {
	Issue(ctx context.Context, req IssueRequest) (*Credential, error)
	Revoke(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, credentialID string) error
}

// Registry maps provider types to implementations.
type Registry map[rotationv1alpha1.ProviderType]Provider

// Get returns the provider for a policy or an error if it is not registered.
func (r Registry) Get(t rotationv1alpha1.ProviderType) (Provider, error) {
	p, ok := r[t]
	if !ok || p == nil {
		return nil, fmt.Errorf("provider %q is not enabled", t)
	}
	return p, nil
}
