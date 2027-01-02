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
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
	"github.com/jakekiernan/secret-rotator/internal/provider"
	"github.com/jakekiernan/secret-rotator/internal/provider/mock"
)

const (
	workloadName  = "reload-target"
	workloadLabel = "reload-target"
)

type holdClock struct{ t time.Time }

func (h *holdClock) Now() time.Time { return h.t }

func TestReloadTriggersRollout(t *testing.T) {
	ctx := context.Background()
	c, engine, mockProv := reloadFixture(t, true)
	bootstrapReload(t, ctx, c, engine)

	firstID := currentID(t, ctx, c)
	requestReloadRotate(t, ctx, c)

	if err := reconcileUntilPhase(ctx, t, c, engine, rotationv1alpha1.PhaseRollingOut, 8); err != nil {
		t.Fatal(err)
	}

	deploy := &appsv1.Deployment{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: workloadName}, deploy); err != nil {
		t.Fatal(err)
	}
	if deploy.Spec.Template.Annotations[rotationv1alpha1.AnnotationRestartedAt] == "" {
		t.Fatal("reload did not patch the pod template")
	}
	if mockProv.Revoked(firstID) {
		t.Fatal("previous credential was revoked before readiness")
	}

	markDeployReady(t, ctx, c)
	if err := reconcileUntilPhase(ctx, t, c, engine, rotationv1alpha1.PhaseIdle, 20); err != nil {
		t.Fatal(err)
	}
	if !mockProv.Revoked(firstID) {
		t.Fatal("previous credential was not revoked after readiness")
	}
}

func TestReloadWaitsForReadinessBeforeRevoke(t *testing.T) {
	ctx := context.Background()
	c, engine, mockProv := reloadFixture(t, true)
	bootstrapReload(t, ctx, c, engine)
	firstID := currentID(t, ctx, c)
	requestReloadRotate(t, ctx, c)

	if err := reconcileUntilPhase(ctx, t, c, engine, rotationv1alpha1.PhaseRollingOut, 8); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		policy := &rotationv1alpha1.RotationPolicy{}
		if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, policy); err != nil {
			t.Fatal(err)
		}
		if _, err := engine.Reconcile(ctx, policy); err != nil {
			t.Fatal(err)
		}
	}
	status := &rotationv1alpha1.RotationPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, status); err != nil {
		t.Fatal(err)
	}
	if status.Status.Phase != rotationv1alpha1.PhaseRollingOut {
		t.Fatalf("phase = %s, want RollingOut while workload is not ready", status.Status.Phase)
	}
	if mockProv.Revoked(firstID) {
		t.Fatal("revoked previous credential before rollout readiness")
	}
	secret := &corev1.Secret{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, secret); err != nil {
		t.Fatal(err)
	}
	if len(secret.Data["previous-password"]) == 0 {
		t.Fatal("previous credential keys were cleared before readiness")
	}
}

func TestReloadRespectsPDB(t *testing.T) {
	ctx := context.Background()
	c, engine, _ := reloadFixture(t, true)
	bootstrapReload(t, ctx, c, engine)

	pdb := &policyv1.PodDisruptionBudget{
		ObjectMeta: metav1.ObjectMeta{Name: "reload-pdb", Namespace: testNamespace},
		Spec: policyv1.PodDisruptionBudgetSpec{
			MinAvailable: ptrIntStr(1),
			Selector:     &metav1.LabelSelector{MatchLabels: map[string]string{workloadLabel: workloadName}},
		},
	}
	if err := c.Create(ctx, pdb); err != nil {
		t.Fatal(err)
	}
	pdb.Status.DisruptionsAllowed = 0
	if err := c.Status().Update(ctx, pdb); err != nil {
		t.Fatal(err)
	}

	requestReloadRotate(t, ctx, c)
	if err := reconcileUntilPhase(ctx, t, c, engine, rotationv1alpha1.PhaseRollingOut, 8); err != nil {
		t.Fatal(err)
	}

	deploy := &appsv1.Deployment{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: workloadName}, deploy); err != nil {
		t.Fatal(err)
	}
	if deploy.Spec.Template.Annotations[rotationv1alpha1.AnnotationRestartedAt] != "" {
		t.Fatal("reload patched the workload while the PDB allowed no disruptions")
	}

	latestPDB := &policyv1.PodDisruptionBudget{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: "reload-pdb"}, latestPDB); err != nil {
		t.Fatal(err)
	}
	latestPDB.Status.DisruptionsAllowed = 1
	if err := c.Status().Update(ctx, latestPDB); err != nil {
		t.Fatal(err)
	}

	policy := &rotationv1alpha1.RotationPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, policy); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Reconcile(ctx, policy); err != nil {
		t.Fatal(err)
	}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: workloadName}, deploy); err != nil {
		t.Fatal(err)
	}
	if deploy.Spec.Template.Annotations[rotationv1alpha1.AnnotationRestartedAt] == "" {
		t.Fatal("reload did not proceed after the PDB allowed a disruption")
	}
}

func TestReloadRollbackOnFailedRollout(t *testing.T) {
	ctx := context.Background()
	c, engine, mockProv := reloadFixture(t, true)
	clock := &holdClock{t: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)}
	engine.Clock = clock
	bootstrapReload(t, ctx, c, engine)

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
	latest.Spec.Rollout.Timeout = metav1.Duration{Duration: time.Second}
	latest.Annotations = map[string]string{rotationv1alpha1.AnnotationRotateNow: rotateNow}
	if err := c.Update(ctx, latest); err != nil {
		t.Fatal(err)
	}

	if err := reconcileUntilPhase(ctx, t, c, engine, rotationv1alpha1.PhaseRollingOut, 8); err != nil {
		t.Fatal(err)
	}
	clock.t = clock.t.Add(2 * time.Second)
	if err := reconcileUntilPhase(ctx, t, c, engine, rotationv1alpha1.PhaseDegraded, 8); err != nil {
		t.Fatal(err)
	}

	rolled := &corev1.Secret{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, rolled); err != nil {
		t.Fatal(err)
	}
	if string(rolled.Data["password"]) != originalPassword {
		t.Fatal("failed reload did not restore the previous password")
	}
	if mockProv.Revoked(originalID) {
		t.Fatal("failed reload revoked the restored credential")
	}
}

func TestReloadSkippedWithoutAnnotation(t *testing.T) {
	ctx := context.Background()
	c, engine, mockProv := reloadFixture(t, false)
	bootstrapReload(t, ctx, c, engine)
	firstID := currentID(t, ctx, c)
	requestReloadRotate(t, ctx, c)
	if err := reconcileUntilPhase(ctx, t, c, engine, rotationv1alpha1.PhaseIdle, 20); err != nil {
		t.Fatal(err)
	}

	deploy := &appsv1.Deployment{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: workloadName}, deploy); err != nil {
		t.Fatal(err)
	}
	if deploy.Spec.Template.Annotations[rotationv1alpha1.AnnotationRestartedAt] != "" {
		t.Fatal("unannotated workload was restarted")
	}
	if !mockProv.Revoked(firstID) {
		t.Fatal("previous credential was not revoked")
	}
}

func TestReloadStatefulSet(t *testing.T) {
	ctx := context.Background()
	scheme := testScheme(t)
	policy := reloadPolicy()
	policy.Spec.Rollout.WorkloadRef.Kind = rotationv1alpha1.WorkloadStatefulSet
	replicas := int32(1)
	sts := annotatedStatefulSet(true, replicas)
	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&rotationv1alpha1.RotationPolicy{}, &appsv1.StatefulSet{}).
		WithObjects(policy, sts).
		Build()
	clock := &stepClock{t: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)}
	mockProv := mock.New()
	engine := &Engine{
		Client:    c,
		Providers: provider.Registry{rotationv1alpha1.ProviderMock: mockProv},
		Clock:     clock,
	}
	bootstrapReload(t, ctx, c, engine)
	firstID := currentID(t, ctx, c)
	requestReloadRotate(t, ctx, c)
	if err := reconcileUntilPhase(ctx, t, c, engine, rotationv1alpha1.PhaseRollingOut, 8); err != nil {
		t.Fatal(err)
	}
	got := &appsv1.StatefulSet{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: workloadName}, got); err != nil {
		t.Fatal(err)
	}
	if got.Spec.Template.Annotations[rotationv1alpha1.AnnotationRestartedAt] == "" {
		t.Fatal("reload did not patch the StatefulSet pod template")
	}
	if mockProv.Revoked(firstID) {
		t.Fatal("previous credential was revoked before StatefulSet readiness")
	}
	got.Status.ObservedGeneration = got.Generation
	got.Status.Replicas = replicas
	got.Status.ReadyReplicas = replicas
	got.Status.CurrentReplicas = replicas
	got.Status.UpdatedReplicas = replicas
	got.Status.CurrentRevision = "rev-2"
	got.Status.UpdateRevision = "rev-2"
	if err := c.Status().Update(ctx, got); err != nil {
		t.Fatal(err)
	}
	if err := reconcileUntilPhase(ctx, t, c, engine, rotationv1alpha1.PhaseIdle, 20); err != nil {
		t.Fatal(err)
	}
	if !mockProv.Revoked(firstID) {
		t.Fatal("previous credential was not revoked after StatefulSet readiness")
	}
}

func reloadFixture(t *testing.T, annotated bool) (client.Client, *Engine, *mock.Provider) {
	t.Helper()
	scheme := testScheme(t)
	policy := reloadPolicy()
	replicas := int32(1)
	deploy := annotatedDeployment(annotated, replicas)
	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&rotationv1alpha1.RotationPolicy{}, &appsv1.Deployment{}, &policyv1.PodDisruptionBudget{}).
		WithObjects(policy, deploy).
		Build()
	clock := &stepClock{t: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)}
	mockProv := mock.New()
	engine := &Engine{
		Client:    c,
		Providers: provider.Registry{rotationv1alpha1.ProviderMock: mockProv},
		Clock:     clock,
	}
	return c, engine, mockProv
}

func reloadPolicy() *rotationv1alpha1.RotationPolicy {
	policy := newPolicy()
	policy.Spec.Rollout = rotationv1alpha1.RolloutSpec{
		Strategy:    rotationv1alpha1.RolloutNone,
		WorkloadRef: &rotationv1alpha1.WorkloadRef{Name: workloadName},
		Timeout:     metav1.Duration{Duration: time.Minute},
	}
	policy.Spec.Canary = rotationv1alpha1.CanarySpec{Type: rotationv1alpha1.CanaryMock}
	return policy
}

func annotatedDeployment(annotated bool, replicas int32) *appsv1.Deployment {
	deploy := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: workloadName, Namespace: testNamespace},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{workloadLabel: workloadName}},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{workloadLabel: workloadName}},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "reload", Image: "example.invalid/reload:test"}},
				},
			},
		},
	}
	if annotated {
		deploy.Annotations = map[string]string{rotationv1alpha1.AnnotationReload: rotationv1alpha1.AnnotationEnabled}
	}
	return deploy
}

func annotatedStatefulSet(annotated bool, replicas int32) *appsv1.StatefulSet {
	sts := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: workloadName, Namespace: testNamespace},
		Spec: appsv1.StatefulSetSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{workloadLabel: workloadName}},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{workloadLabel: workloadName}},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "reload", Image: "example.invalid/reload:test"}},
				},
			},
		},
	}
	if annotated {
		sts.Annotations = map[string]string{rotationv1alpha1.AnnotationReload: rotationv1alpha1.AnnotationEnabled}
	}
	return sts
}

func bootstrapReload(t *testing.T, ctx context.Context, c client.Client, engine *Engine) {
	t.Helper()
	if err := reconcileUntilPhase(ctx, t, c, engine, rotationv1alpha1.PhaseIdle, 8); err != nil {
		t.Fatal(err)
	}
}

func requestReloadRotate(t *testing.T, ctx context.Context, c client.Client) {
	t.Helper()
	latest := &rotationv1alpha1.RotationPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, latest); err != nil {
		t.Fatal(err)
	}
	if latest.Annotations == nil {
		latest.Annotations = map[string]string{}
	}
	latest.Annotations[rotationv1alpha1.AnnotationRotateNow] = rotateNow
	if err := c.Update(ctx, latest); err != nil {
		t.Fatal(err)
	}
}

func markDeployReady(t *testing.T, ctx context.Context, c client.Client) {
	t.Helper()
	deploy := &appsv1.Deployment{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: workloadName}, deploy); err != nil {
		t.Fatal(err)
	}
	replicas := int32(1)
	if deploy.Spec.Replicas != nil {
		replicas = *deploy.Spec.Replicas
	}
	deploy.Status.ObservedGeneration = deploy.Generation
	deploy.Status.Replicas = replicas
	deploy.Status.UpdatedReplicas = replicas
	deploy.Status.AvailableReplicas = replicas
	deploy.Status.UnavailableReplicas = 0
	if err := c.Status().Update(ctx, deploy); err != nil {
		t.Fatal(err)
	}
}

func currentID(t *testing.T, ctx context.Context, c client.Client) string {
	t.Helper()
	secret := &corev1.Secret{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: testNamespace, Name: testName}, secret); err != nil {
		t.Fatal(err)
	}
	return secret.Annotations[rotationv1alpha1.AnnotationCredentialID]
}

func reconcileUntilPhase(ctx context.Context, t *testing.T, c client.Client, engine *Engine, phase string, max int) error {
	t.Helper()
	return reconcileUntil(ctx, t, c, engine, testNamespace, testName, phase, max)
}

func ptrIntStr(v int) *intstr.IntOrString {
	n := intstr.FromInt32(int32(v))
	return &n
}
