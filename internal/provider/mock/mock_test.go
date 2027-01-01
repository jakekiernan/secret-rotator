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
	"strings"
	"testing"

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
	"github.com/jakekiernan/secret-rotator/internal/provider"
)

func TestIssueAndRevoke(t *testing.T) {
	t.Parallel()
	p := New()
	cred, err := p.Issue(context.Background(), provider.IssueRequest{
		Policy: &rotationv1alpha1.RotationPolicy{
			Spec: rotationv1alpha1.RotationPolicySpec{
				Provider: rotationv1alpha1.ProviderSpec{
					Type: rotationv1alpha1.ProviderMock,
					Mock: &rotationv1alpha1.MockProviderSpec{UsernamePrefix: "demo"},
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if cred.ID == "" || cred.Password == "" || !strings.HasPrefix(cred.Username, "demo-") {
		t.Fatalf("unexpected credential metadata")
	}
	if strings.Contains(cred.String(), cred.Password) {
		t.Fatal("credential String leaked password")
	}
	if err := p.Revoke(context.Background(), nil, cred.ID); err != nil {
		t.Fatal(err)
	}
	if !p.Revoked(cred.ID) {
		t.Fatal("expected credential to be revoked")
	}
}

func TestIssueFailure(t *testing.T) {
	t.Parallel()
	p := New()
	_, err := p.Issue(context.Background(), provider.IssueRequest{
		Policy: &rotationv1alpha1.RotationPolicy{
			Spec: rotationv1alpha1.RotationPolicySpec{
				Provider: rotationv1alpha1.ProviderSpec{
					Mock: &rotationv1alpha1.MockProviderSpec{FailIssue: true},
				},
			},
		},
	})
	if err == nil {
		t.Fatal("expected issue failure")
	}
}
