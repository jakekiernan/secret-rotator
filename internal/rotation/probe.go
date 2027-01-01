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
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
)

// Prober checks application health after a credential is published.
type Prober struct {
	Client     client.Client
	HTTPClient *http.Client
}

// Check runs the configured probe once.
func (p *Prober) Check(ctx context.Context, policy *rotationv1alpha1.RotationPolicy) error {
	probeType := policy.Spec.Verification.Type
	if probeType == "" {
		probeType = rotationv1alpha1.ProbeSecretKeys
	}

	switch probeType {
	case rotationv1alpha1.ProbeNone:
		return nil
	case rotationv1alpha1.ProbeSecretKeys:
		return p.checkSecretKeys(ctx, policy)
	case rotationv1alpha1.ProbeMock:
		if policy.Spec.Provider.Mock != nil && policy.Spec.Provider.Mock.FailVerification {
			return fmt.Errorf("mock verification failed")
		}
		return p.checkSecretKeys(ctx, policy)
	case rotationv1alpha1.ProbeHTTP:
		return p.checkHTTP(ctx, policy)
	default:
		return fmt.Errorf("unsupported probe type")
	}
}

func (p *Prober) checkSecretKeys(ctx context.Context, policy *rotationv1alpha1.RotationPolicy) error {
	secret := &corev1.Secret{}
	key := types.NamespacedName{Namespace: policy.Namespace, Name: policy.Spec.TargetSecret.Name}
	if err := p.Client.Get(ctx, key, secret); err != nil {
		return fmt.Errorf("target secret is not readable")
	}
	userKey := policy.Spec.TargetSecret.UsernameKeyOrDefault()
	passKey := policy.Spec.TargetSecret.PasswordKeyOrDefault()
	if len(secret.Data[userKey]) == 0 || len(secret.Data[passKey]) == 0 {
		return fmt.Errorf("target secret is missing current credential keys")
	}
	return nil
}

func (p *Prober) checkHTTP(ctx context.Context, policy *rotationv1alpha1.RotationPolicy) error {
	if policy.Spec.Verification.HTTP == nil {
		return fmt.Errorf("http probe is not configured")
	}
	httpClient := p.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, policy.Spec.Verification.HTTP.URL, nil)
	if err != nil {
		return fmt.Errorf("http probe request is invalid")
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("http probe request failed")
	}
	defer func() { _ = resp.Body.Close() }()

	expected := policy.Spec.Verification.HTTP.ExpectedStatus
	if expected == 0 {
		expected = http.StatusOK
	}
	if resp.StatusCode != expected {
		return fmt.Errorf("http probe returned status %d", resp.StatusCode)
	}
	return nil
}

// Timeout returns the verification window.
func Timeout(policy *rotationv1alpha1.RotationPolicy) time.Duration {
	if policy.Spec.Verification.Timeout.Duration > 0 {
		return policy.Spec.Verification.Timeout.Duration
	}
	return 2 * time.Minute
}
