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
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	dto "github.com/prometheus/client_model/go"

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
	"github.com/jakekiernan/secret-rotator/internal/metrics"
	"github.com/jakekiernan/secret-rotator/internal/provider"
	"github.com/jakekiernan/secret-rotator/internal/provider/mock"
)

const (
	testNamespace      = "demo"
	testName           = "app-db"
	rotateNow          = rotationv1alpha1.AnnotationEnabled
	verificationFailed = "verification failed"
)

type stepClock struct{ t time.Time }

func (s *stepClock) Now() time.Time {
	now := s.t
	s.t = s.t.Add(2 * time.Second)
	return now
}

func testScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := rotationv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	return scheme
}

func newPolicy() *rotationv1alpha1.RotationPolicy {
	interval := metav1.Duration{Duration: time.Hour}
	return &rotationv1alpha1.RotationPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: testName, Namespace: testNamespace},
		Spec: rotationv1alpha1.RotationPolicySpec{
			TargetSecret: rotationv1alpha1.SecretTarget{Name: testName},
			Provider: rotationv1alpha1.ProviderSpec{
				Type: rotationv1alpha1.ProviderMock,
				Mock: &rotationv1alpha1.MockProviderSpec{UsernamePrefix: "app"},
			},
			Schedule:     rotationv1alpha1.ScheduleSpec{Interval: &interval},
			GracePeriod:  metav1.Duration{Duration: time.Second},
			Rollout:      rotationv1alpha1.RolloutSpec{Strategy: rotationv1alpha1.RolloutNone},
			Verification: rotationv1alpha1.VerificationSpec{Type: rotationv1alpha1.ProbeMock, Timeout: metav1.Duration{Duration: time.Second}},
		},
	}
}

func TestEngineBootstrapAndRotate(t *testing.T) {
	ctx := context.Background()
	scheme := testScheme(t)
	policy := newPolicy()
	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&rotationv1alpha1.RotationPolicy{}).
		WithObjects(policy).
		Build()

	mockProv := mock.New()
	engine := &Engine{
		Client:    c,
		Providers: provider.Registry{rotationv1alpha1.ProviderMock: mockProv},
		Clock:     &stepClock{t: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)},
	}

	if err := reconcileUntil(ctx, t, c, engine, policy.Namespace, policy.Name, rotationv1alpha1.PhaseIdle, 8); err != nil {
		t.Fatal(err)
	}

	secret := &corev1.Secret{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, secret); err != nil {
		t.Fatal(err)
	}
	firstPassword := string(secret.Data["password"])
	firstID := secret.Annotations[rotationv1alpha1.AnnotationCredentialID]
	if firstPassword == "" || firstID == "" {
		t.Fatal("bootstrap did not write credential")
	}

	latest := &rotationv1alpha1.RotationPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, latest); err != nil {
		t.Fatal(err)
	}
	if latest.Status.CurrentCredentialID != firstID {
		t.Fatalf("status credential id mismatch")
	}
	if strings.Contains(latest.Status.LastError, firstPassword) {
		t.Fatal("status leaked password")
	}

	if latest.Annotations == nil {
		latest.Annotations = map[string]string{}
	}
	latest.Annotations[rotationv1alpha1.AnnotationRotateNow] = rotateNow
	if err := c.Update(ctx, latest); err != nil {
		t.Fatal(err)
	}

	if err := reconcileUntil(ctx, t, c, engine, policy.Namespace, policy.Name, rotationv1alpha1.PhaseIdle, 20); err != nil {
		t.Fatal(err)
	}

	rotated := &corev1.Secret{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, rotated); err != nil {
		t.Fatal(err)
	}
	if string(rotated.Data["password"]) == firstPassword {
		t.Fatal("password was not rotated")
	}
	if _, ok := rotated.Data["previous-password"]; ok {
		t.Fatal("previous password key should be cleared after revoke")
	}
	if !mockProv.Revoked(firstID) {
		t.Fatal("previous credential was not revoked")
	}
}

func TestEngineRollbackOnVerificationFailure(t *testing.T) {
	ctx := context.Background()
	scheme := testScheme(t)
	policy := newPolicy()
	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&rotationv1alpha1.RotationPolicy{}).
		WithObjects(policy).
		Build()

	mockProv := mock.New()
	engine := &Engine{
		Client:    c,
		Providers: provider.Registry{rotationv1alpha1.ProviderMock: mockProv},
		Clock:     &stepClock{t: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)},
	}
	if err := reconcileUntil(ctx, t, c, engine, policy.Namespace, policy.Name, rotationv1alpha1.PhaseIdle, 8); err != nil {
		t.Fatal(err)
	}

	secret := &corev1.Secret{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, secret); err != nil {
		t.Fatal(err)
	}
	originalPassword := string(secret.Data["password"])
	originalID := secret.Annotations[rotationv1alpha1.AnnotationCredentialID]

	latest := &rotationv1alpha1.RotationPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, latest); err != nil {
		t.Fatal(err)
	}
	latest.Spec.Provider.Mock.FailVerification = true
	latest.Annotations = map[string]string{rotationv1alpha1.AnnotationRotateNow: rotateNow}
	if err := c.Update(ctx, latest); err != nil {
		t.Fatal(err)
	}

	if err := reconcileUntil(ctx, t, c, engine, policy.Namespace, policy.Name, rotationv1alpha1.PhaseDegraded, 20); err != nil {
		t.Fatal(err)
	}

	rolled := &corev1.Secret{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, rolled); err != nil {
		t.Fatal(err)
	}
	if string(rolled.Data["password"]) != originalPassword {
		t.Fatal("rollback did not restore previous password")
	}

	status := &rotationv1alpha1.RotationPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, status); err != nil {
		t.Fatal(err)
	}
	if status.Status.Phase != rotationv1alpha1.PhaseDegraded {
		t.Fatalf("phase = %s", status.Status.Phase)
	}
	if status.Status.LastError != verificationFailed {
		t.Fatalf("lastError = %q", status.Status.LastError)
	}
	if status.Status.CurrentCredentialID != originalID {
		t.Fatalf("currentCredentialID = %q, want restored id %q", status.Status.CurrentCredentialID, originalID)
	}
	if rolled.Annotations[rotationv1alpha1.AnnotationCredentialID] != originalID {
		t.Fatal("secret annotation does not match restored credential id")
	}
}

func TestEngineRollbackRetryKeepsRestoredStatus(t *testing.T) {
	ctx := context.Background()
	scheme := testScheme(t)
	policy := newPolicy()
	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&rotationv1alpha1.RotationPolicy{}).
		WithObjects(policy).
		Build()

	engine := &Engine{
		Client:    c,
		Providers: provider.Registry{rotationv1alpha1.ProviderMock: mock.New()},
		Clock:     &stepClock{t: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)},
	}
	if err := reconcileUntil(ctx, t, c, engine, policy.Namespace, policy.Name, rotationv1alpha1.PhaseIdle, 8); err != nil {
		t.Fatal(err)
	}

	before := &rotationv1alpha1.RotationPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, before); err != nil {
		t.Fatal(err)
	}
	originalID := before.Status.CurrentCredentialID

	latest := &rotationv1alpha1.RotationPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, latest); err != nil {
		t.Fatal(err)
	}
	latest.Spec.Provider.Mock.FailVerification = true
	latest.Annotations = map[string]string{rotationv1alpha1.AnnotationRotateNow: rotateNow}
	if err := c.Update(ctx, latest); err != nil {
		t.Fatal(err)
	}
	if err := reconcileUntil(ctx, t, c, engine, policy.Namespace, policy.Name, rotationv1alpha1.PhaseDegraded, 20); err != nil {
		t.Fatal(err)
	}

	// Simulate a retry after the Secret was restored but status was not yet written.
	stale := &rotationv1alpha1.RotationPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, stale); err != nil {
		t.Fatal(err)
	}
	stale.Status.Phase = rotationv1alpha1.PhaseRollingBack
	stale.Status.CurrentCredentialID = "rejected-id"
	stale.Status.PreviousCredentialID = originalID
	stale.Status.LastError = verificationFailed
	if err := c.Status().Update(ctx, stale); err != nil {
		t.Fatal(err)
	}
	retry := &rotationv1alpha1.RotationPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, retry); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Reconcile(ctx, retry); err != nil {
		t.Fatal(err)
	}

	got := &rotationv1alpha1.RotationPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, got); err != nil {
		t.Fatal(err)
	}
	if got.Status.LastError != verificationFailed {
		t.Fatalf("lastError = %q", got.Status.LastError)
	}
	if got.Status.CurrentCredentialID != originalID {
		t.Fatalf("currentCredentialID = %q, want %q", got.Status.CurrentCredentialID, originalID)
	}
	if got.Status.Phase != rotationv1alpha1.PhaseDegraded {
		t.Fatalf("phase = %s", got.Status.Phase)
	}
}

func TestEngineRecreatesMissingTargetSecret(t *testing.T) {
	ctx := context.Background()
	scheme := testScheme(t)
	policy := newPolicy()
	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&rotationv1alpha1.RotationPolicy{}).
		WithObjects(policy).
		Build()

	engine := &Engine{
		Client:    c,
		Providers: provider.Registry{rotationv1alpha1.ProviderMock: mock.New()},
		Clock:     &stepClock{t: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)},
	}
	if err := reconcileUntil(ctx, t, c, engine, policy.Namespace, policy.Name, rotationv1alpha1.PhaseIdle, 8); err != nil {
		t.Fatal(err)
	}

	secret := &corev1.Secret{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, secret); err != nil {
		t.Fatal(err)
	}
	if err := c.Delete(ctx, secret); err != nil {
		t.Fatal(err)
	}

	latest := &rotationv1alpha1.RotationPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, latest); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Reconcile(ctx, latest); err != nil {
		t.Fatal(err)
	}
	restored := &corev1.Secret{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, restored); err != nil {
		t.Fatal("missing target Secret was not recreated")
	}
	if len(restored.Data["password"]) == 0 {
		t.Fatal("recreated Secret is missing a credential")
	}
}

func TestEngineUpdatesCredentialAgeGauges(t *testing.T) {
	ctx := context.Background()
	scheme := testScheme(t)
	policy := newPolicy()
	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&rotationv1alpha1.RotationPolicy{}).
		WithObjects(policy).
		Build()
	clock := &stepClock{t: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)}
	engine := &Engine{
		Client:    c,
		Providers: provider.Registry{rotationv1alpha1.ProviderMock: mock.New()},
		Clock:     clock,
	}
	if err := reconcileUntil(ctx, t, c, engine, policy.Namespace, policy.Name, rotationv1alpha1.PhaseIdle, 8); err != nil {
		t.Fatal(err)
	}
	latest := &rotationv1alpha1.RotationPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, latest); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Reconcile(ctx, latest); err != nil {
		t.Fatal(err)
	}
	age := gaugeValue(t, metrics.CredentialAgeSeconds.WithLabelValues(testNamespace, testName))
	since := gaugeValue(t, metrics.TimeSinceLastRotationSeconds.WithLabelValues(testNamespace, testName))
	if age <= 0 || since <= 0 {
		t.Fatalf("gauges stayed at zero: age=%v since=%v", age, since)
	}
}

func TestEngineCanaryFailureDoesNotUpdateSecret(t *testing.T) {
	ctx := context.Background()
	scheme := testScheme(t)
	policy := newPolicy()
	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&rotationv1alpha1.RotationPolicy{}).
		WithObjects(policy).
		Build()

	mockProv := mock.New()
	engine := &Engine{
		Client:    c,
		Providers: provider.Registry{rotationv1alpha1.ProviderMock: mockProv},
		Clock:     &stepClock{t: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)},
	}
	if err := reconcileUntil(ctx, t, c, engine, policy.Namespace, policy.Name, rotationv1alpha1.PhaseIdle, 8); err != nil {
		t.Fatal(err)
	}

	secret := &corev1.Secret{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, secret); err != nil {
		t.Fatal(err)
	}
	originalPassword := string(secret.Data["password"])
	originalID := secret.Annotations[rotationv1alpha1.AnnotationCredentialID]

	latest := &rotationv1alpha1.RotationPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, latest); err != nil {
		t.Fatal(err)
	}
	latest.Spec.Canary = rotationv1alpha1.CanarySpec{Type: rotationv1alpha1.CanaryMock}
	latest.Spec.Provider.Mock.FailCanary = true
	latest.Annotations = map[string]string{rotationv1alpha1.AnnotationRotateNow: rotateNow}
	if err := c.Update(ctx, latest); err != nil {
		t.Fatal(err)
	}

	if _, err := engine.Reconcile(ctx, latest); err != nil {
		t.Fatal(err)
	}

	unchanged := &corev1.Secret{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, unchanged); err != nil {
		t.Fatal(err)
	}
	if string(unchanged.Data["password"]) != originalPassword {
		t.Fatal("canary failure updated the target Secret")
	}
	if unchanged.Annotations[rotationv1alpha1.AnnotationCredentialID] != originalID {
		t.Fatal("canary failure changed the credential id")
	}

	status := &rotationv1alpha1.RotationPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, status); err != nil {
		t.Fatal(err)
	}
	if status.Status.LastError != "canary verification failed" {
		t.Fatalf("lastError = %q", status.Status.LastError)
	}
	if mockProv.IssuedCount() != 1 {
		t.Fatalf("issued count = %d, want unused credential revoked", mockProv.IssuedCount())
	}
}

func TestEngineCanarySuccessPublishesSecret(t *testing.T) {
	ctx := context.Background()
	scheme := testScheme(t)
	policy := newPolicy()
	policy.Spec.Canary = rotationv1alpha1.CanarySpec{Type: rotationv1alpha1.CanaryMock}
	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&rotationv1alpha1.RotationPolicy{}).
		WithObjects(policy).
		Build()

	engine := &Engine{
		Client:    c,
		Providers: provider.Registry{rotationv1alpha1.ProviderMock: mock.New()},
		Clock:     &stepClock{t: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)},
	}
	if err := reconcileUntil(ctx, t, c, engine, policy.Namespace, policy.Name, rotationv1alpha1.PhaseIdle, 8); err != nil {
		t.Fatal(err)
	}
	secret := &corev1.Secret{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, secret); err != nil {
		t.Fatal(err)
	}
	if len(secret.Data["password"]) == 0 {
		t.Fatal("successful canary did not publish a credential")
	}
}

func TestEngineDryRunDoesNotWriteSecret(t *testing.T) {
	ctx := context.Background()
	scheme := testScheme(t)
	policy := newPolicy()
	policy.Spec.DryRun = true
	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&rotationv1alpha1.RotationPolicy{}).
		WithObjects(policy).
		Build()

	engine := &Engine{
		Client:    c,
		Providers: provider.Registry{rotationv1alpha1.ProviderMock: mock.New()},
		Clock:     &stepClock{t: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)},
	}
	if _, err := engine.Reconcile(ctx, policy); err != nil {
		t.Fatal(err)
	}
	secret := &corev1.Secret{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, secret); err == nil {
		t.Fatal("dry-run wrote a target Secret")
	}
	status := &rotationv1alpha1.RotationPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, status); err != nil {
		t.Fatal(err)
	}
	if status.Status.Phase != rotationv1alpha1.PhaseDryRun {
		t.Fatalf("phase = %s", status.Status.Phase)
	}
	if status.Status.DryRunPreview == "" {
		t.Fatal("expected dry-run preview")
	}
}

func TestEngineIssueFailureDoesNotWriteSecret(t *testing.T) {
	ctx := context.Background()
	scheme := testScheme(t)
	policy := newPolicy()
	policy.Spec.Provider.Mock.FailIssue = true
	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&rotationv1alpha1.RotationPolicy{}).
		WithObjects(policy).
		Build()

	engine := &Engine{
		Client:    c,
		Providers: provider.Registry{rotationv1alpha1.ProviderMock: mock.New()},
		Clock:     &stepClock{t: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)},
	}
	if _, err := engine.Reconcile(ctx, policy); err != nil {
		t.Fatal(err)
	}
	secret := &corev1.Secret{}
	err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, secret)
	if err == nil {
		t.Fatal("secret should not be created when issue fails")
	}
}

func gaugeValue(t *testing.T, g interface{ Write(*dto.Metric) error }) float64 {
	t.Helper()
	metric := &dto.Metric{}
	if err := g.Write(metric); err != nil {
		t.Fatal(err)
	}
	return metric.GetGauge().GetValue()
}

func reconcileUntil(
	ctx context.Context,
	t *testing.T,
	c client.Client,
	engine *Engine,
	ns, name, phase string,
	max int,
) error {
	t.Helper()
	for i := range max {
		policy := &rotationv1alpha1.RotationPolicy{}
		if err := c.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, policy); err != nil {
			return err
		}
		if policy.Status.Phase == phase && i > 0 {
			return nil
		}
		if _, err := engine.Reconcile(ctx, policy); err != nil {
			return err
		}
	}
	policy := &rotationv1alpha1.RotationPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, policy); err != nil {
		return err
	}
	if policy.Status.Phase == phase {
		return nil
	}
	t.Fatalf("did not reach phase %s, last phase %s error %s", phase, policy.Status.Phase, policy.Status.LastError)
	return nil
}
