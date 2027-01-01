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
	"net/http"
	"net/http/httptest"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
)

func TestHTTPProbe(t *testing.T) {
	t.Parallel()

	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(ok.Close)

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(bad.Close)

	policy := newPolicy()
	policy.Spec.Verification = rotationv1alpha1.VerificationSpec{
		Type: rotationv1alpha1.ProbeHTTP,
		HTTP: &rotationv1alpha1.HTTPProbeSpec{URL: ok.URL},
	}
	p := &Prober{HTTPClient: ok.Client()}
	if err := p.Check(context.Background(), policy); err != nil {
		t.Fatalf("expected success: %v", err)
	}

	policy.Spec.Verification.HTTP.URL = bad.URL
	if err := p.Check(context.Background(), policy); err == nil {
		t.Fatal("expected probe failure")
	}
}

func TestSecretKeysProbe(t *testing.T) {
	t.Parallel()
	scheme := testScheme(t)
	policy := newPolicy()
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: testName, Namespace: testNamespace},
		Data: map[string][]byte{
			"username": []byte("app"),
			"password": []byte("synthetic"),
		},
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(secret).Build()
	p := &Prober{Client: c}
	if err := p.Check(context.Background(), policy); err != nil {
		t.Fatal(err)
	}

	empty := newPolicy()
	empty.Spec.TargetSecret.Name = "missing"
	if err := p.Check(context.Background(), empty); err == nil {
		t.Fatal("expected missing secret to fail")
	}
}
