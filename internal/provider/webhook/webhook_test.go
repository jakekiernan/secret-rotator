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
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
	"github.com/jakekiernan/secret-rotator/internal/provider"
)

func TestIssueAndRevoke(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/issue", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"id": "wh-1", "username": "api", "password": "synthetic-key",
		})
	})
	mux.HandleFunc("/revoke", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	p := New(nil)
	p.HTTPClient = srv.Client()
	policy := &rotationv1alpha1.RotationPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "demo"},
		Spec: rotationv1alpha1.RotationPolicySpec{
			Provider: rotationv1alpha1.ProviderSpec{
				Type: rotationv1alpha1.ProviderWebhook,
				Webhook: &rotationv1alpha1.WebhookProviderSpec{
					IssueURL:  srv.URL + "/issue",
					RevokeURL: srv.URL + "/revoke",
				},
			},
		},
	}
	cred, err := p.Issue(context.Background(), provider.IssueRequest{Policy: policy, RotationID: "r1"})
	if err != nil {
		t.Fatal(err)
	}
	if cred.ID != "wh-1" {
		t.Fatalf("id = %s", cred.ID)
	}
	if err := p.Revoke(context.Background(), policy, cred.ID); err != nil {
		t.Fatal(err)
	}
}

func TestRejectsInsecureSkipVerify(t *testing.T) {
	p := New(nil)
	_, err := p.Issue(context.Background(), provider.IssueRequest{
		Policy: &rotationv1alpha1.RotationPolicy{
			Spec: rotationv1alpha1.RotationPolicySpec{
				Provider: rotationv1alpha1.ProviderSpec{
					Webhook: &rotationv1alpha1.WebhookProviderSpec{
						IssueURL:           "https://example.invalid/issue",
						RevokeURL:          "https://example.invalid/revoke",
						InsecureSkipVerify: true,
					},
				},
			},
		},
	})
	if err == nil {
		t.Fatal("expected insecure webhook rejection")
	}
}
