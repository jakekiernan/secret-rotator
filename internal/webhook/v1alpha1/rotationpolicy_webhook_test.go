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

package v1alpha1

import (
	"context"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
)

const (
	testNamespace  = "demo"
	aggressiveCron = "* * * * *"
	workloadName   = "payments"
)

func TestValidateAcceptsSafePolicy(t *testing.T) {
	t.Parallel()
	v := testValidator(t, nil)
	if _, err := v.ValidateCreate(context.Background(), safePolicy()); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateRejectsInvalidCron(t *testing.T) {
	t.Parallel()
	policy := safePolicy()
	policy.Spec.Schedule = rotationv1alpha1.ScheduleSpec{Cron: "not-a-cron"}
	v := testValidator(t, nil)
	if _, err := v.ValidateCreate(context.Background(), policy); err == nil {
		t.Fatal("expected invalid cron to be rejected")
	}
}

func TestValidateRejectsAggressiveCron(t *testing.T) {
	t.Parallel()
	policy := safePolicy()
	policy.Spec.Schedule = rotationv1alpha1.ScheduleSpec{Cron: aggressiveCron}
	v := testValidator(t, nil)
	if _, err := v.ValidateCreate(context.Background(), policy); err == nil {
		t.Fatal("expected aggressive cron to be rejected")
	}
}

func TestValidateRejectsForeignSecretNamespace(t *testing.T) {
	t.Parallel()
	policy := safePolicy()
	policy.Spec.TargetSecret.Namespace = "other"
	v := testValidator(t, nil)
	if _, err := v.ValidateCreate(context.Background(), policy); err == nil {
		t.Fatal("expected foreign secret namespace to be rejected")
	}
}

func TestValidateRejectsDisallowedPolicyNamespace(t *testing.T) {
	t.Parallel()
	policy := safePolicy()
	v := testValidator(t, nil)
	v.AllowedNamespaces = []string{"allowed"}
	if _, err := v.ValidateCreate(context.Background(), policy); err == nil {
		t.Fatal("expected disallowed policy namespace to be rejected")
	}
}

func TestValidateRejectsGraceBelowMinimum(t *testing.T) {
	t.Parallel()
	policy := safePolicy()
	policy.Spec.GracePeriod = metav1.Duration{Duration: time.Second}
	v := testValidator(t, nil)
	v.MinGracePeriod = 5 * time.Second
	if _, err := v.ValidateCreate(context.Background(), policy); err == nil {
		t.Fatal("expected grace below minimum to be rejected")
	}
}

func TestValidateRejectsGraceShorterThanWorkload(t *testing.T) {
	t.Parallel()
	grace := int64(45)
	deploy := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: workloadName, Namespace: testNamespace},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{TerminationGracePeriodSeconds: &grace},
			},
		},
	}
	policy := safePolicy()
	policy.Spec.GracePeriod = metav1.Duration{Duration: 10 * time.Second}
	policy.Spec.Rollout = rotationv1alpha1.RolloutSpec{
		Strategy:    rotationv1alpha1.RolloutRollingRestart,
		WorkloadRef: &rotationv1alpha1.WorkloadRef{Name: workloadName},
	}
	v := testValidator(t, deploy)
	if _, err := v.ValidateCreate(context.Background(), policy); err == nil {
		t.Fatal("expected grace shorter than workload termination to be rejected")
	}
}

func TestValidateRejectsGraceShorterThanStatefulSet(t *testing.T) {
	t.Parallel()
	grace := int64(45)
	sts := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: workloadName, Namespace: testNamespace},
		Spec: appsv1.StatefulSetSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{TerminationGracePeriodSeconds: &grace},
			},
		},
	}
	policy := safePolicy()
	policy.Spec.GracePeriod = metav1.Duration{Duration: 10 * time.Second}
	policy.Spec.Rollout = rotationv1alpha1.RolloutSpec{
		Strategy:    rotationv1alpha1.RolloutNone,
		WorkloadRef: &rotationv1alpha1.WorkloadRef{Kind: rotationv1alpha1.WorkloadStatefulSet, Name: workloadName},
	}
	v := testValidator(t, sts)
	if _, err := v.ValidateCreate(context.Background(), policy); err == nil {
		t.Fatal("expected grace shorter than StatefulSet termination to be rejected")
	}
}

func TestValidateAcceptsGraceMatchingWorkload(t *testing.T) {
	t.Parallel()
	grace := int64(30)
	deploy := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: workloadName, Namespace: testNamespace},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{TerminationGracePeriodSeconds: &grace},
			},
		},
	}
	policy := safePolicy()
	policy.Spec.GracePeriod = metav1.Duration{Duration: 30 * time.Second}
	policy.Spec.Rollout = rotationv1alpha1.RolloutSpec{
		Strategy:    rotationv1alpha1.RolloutRollingRestart,
		WorkloadRef: &rotationv1alpha1.WorkloadRef{Name: workloadName},
	}
	v := testValidator(t, deploy)
	if _, err := v.ValidateCreate(context.Background(), policy); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateDryRunWarning(t *testing.T) {
	t.Parallel()
	policy := safePolicy()
	policy.Spec.DryRun = true
	v := testValidator(t, nil)
	warnings, err := v.ValidateCreate(context.Background(), policy)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(warnings) == 0 {
		t.Fatal("expected dry-run warning")
	}
}

func TestValidateUpdateRejectsAggressiveCron(t *testing.T) {
	t.Parallel()
	oldPolicy := safePolicy()
	newPolicy := safePolicy()
	newPolicy.Spec.Schedule = rotationv1alpha1.ScheduleSpec{Cron: aggressiveCron}
	v := testValidator(t, nil)
	if _, err := v.ValidateUpdate(context.Background(), oldPolicy, newPolicy); err == nil {
		t.Fatal("expected update with aggressive cron to be rejected")
	}
}

func safePolicy() *rotationv1alpha1.RotationPolicy {
	interval := metav1.Duration{Duration: time.Hour}
	return &rotationv1alpha1.RotationPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "payments-db", Namespace: testNamespace},
		Spec: rotationv1alpha1.RotationPolicySpec{
			TargetSecret: rotationv1alpha1.SecretTarget{Name: "payments-db"},
			Provider: rotationv1alpha1.ProviderSpec{
				Type: rotationv1alpha1.ProviderMock,
				Mock: &rotationv1alpha1.MockProviderSpec{},
			},
			Schedule:    rotationv1alpha1.ScheduleSpec{Interval: &interval},
			GracePeriod: metav1.Duration{Duration: time.Minute},
			Rollout:     rotationv1alpha1.RolloutSpec{Strategy: rotationv1alpha1.RolloutNone},
		},
	}
}

func testValidator(t *testing.T, objs ...client.Object) *RotationPolicyValidator {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := rotationv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	builder := fake.NewClientBuilder().WithScheme(scheme)
	for _, obj := range objs {
		if obj != nil {
			builder = builder.WithObjects(obj)
		}
	}
	return &RotationPolicyValidator{
		Client:          builder.Build(),
		MinCronInterval: 5 * time.Minute,
	}
}
