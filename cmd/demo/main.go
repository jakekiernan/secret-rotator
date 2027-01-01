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

// Command demo runs the dual-credential rotation flow offline with synthetic data.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
	"github.com/jakekiernan/secret-rotator/internal/provider"
	"github.com/jakekiernan/secret-rotator/internal/provider/mock"
	"github.com/jakekiernan/secret-rotator/internal/rotation"
)

const (
	demoNamespace = "demo"
	demoName      = "payments-db"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "demo failed: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		return err
	}
	if err := rotationv1alpha1.AddToScheme(scheme); err != nil {
		return err
	}

	interval := metav1.Duration{Duration: time.Hour}
	policy := &rotationv1alpha1.RotationPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: demoName, Namespace: demoNamespace},
		Spec: rotationv1alpha1.RotationPolicySpec{
			TargetSecret: rotationv1alpha1.SecretTarget{Name: demoName},
			Provider: rotationv1alpha1.ProviderSpec{
				Type: rotationv1alpha1.ProviderMock,
				Mock: &rotationv1alpha1.MockProviderSpec{UsernamePrefix: "payments"},
			},
			Schedule:    rotationv1alpha1.ScheduleSpec{Interval: &interval},
			GracePeriod: metav1.Duration{Duration: time.Second},
			Rollout:     rotationv1alpha1.RolloutSpec{Strategy: rotationv1alpha1.RolloutNone},
			Verification: rotationv1alpha1.VerificationSpec{
				Type:    rotationv1alpha1.ProbeMock,
				Timeout: metav1.Duration{Duration: time.Second},
			},
		},
	}

	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&rotationv1alpha1.RotationPolicy{}).
		WithObjects(policy).
		Build()

	mockProv := mock.New()
	engine := &rotation.Engine{
		Client:    c,
		Providers: provider.Registry{rotationv1alpha1.ProviderMock: mockProv},
	}

	fmt.Println("secret-rotator offline demo (synthetic data only)")
	fmt.Println("1) bootstrap initial credential")
	if err := reconcileUntil(ctx, c, engine, rotationv1alpha1.PhaseIdle); err != nil {
		return err
	}
	printState(ctx, c, "after bootstrap")

	fmt.Println("2) rotate with dual credentials, verify, then revoke the old credential")
	if err := annotateRotateNow(ctx, c); err != nil {
		return err
	}
	if err := reconcileUntil(ctx, c, engine, rotationv1alpha1.PhaseIdle); err != nil {
		return err
	}
	printState(ctx, c, "after successful rotation")

	fmt.Println("3) force verification failure and roll back")
	latest := &rotationv1alpha1.RotationPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: demoNamespace, Name: demoName}, latest); err != nil {
		return err
	}
	before := currentPassword(ctx, c)
	latest.Spec.Provider.Mock.FailVerification = true
	if latest.Annotations == nil {
		latest.Annotations = map[string]string{}
	}
	latest.Annotations[rotationv1alpha1.AnnotationRotateNow] = rotationv1alpha1.AnnotationEnabled
	if err := c.Update(ctx, latest); err != nil {
		return err
	}
	if err := reconcileUntil(ctx, c, engine, rotationv1alpha1.PhaseDegraded); err != nil {
		return err
	}
	after := currentPassword(ctx, c)
	printState(ctx, c, "after rollback")
	if before != after {
		return fmt.Errorf("rollback did not restore the previous credential")
	}
	fmt.Println("rollback restored the previous credential; policy is Degraded")
	fmt.Println("demo complete")
	return nil
}

func annotateRotateNow(ctx context.Context, c client.Client) error {
	latest := &rotationv1alpha1.RotationPolicy{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: demoNamespace, Name: demoName}, latest); err != nil {
		return err
	}
	if latest.Annotations == nil {
		latest.Annotations = map[string]string{}
	}
	latest.Annotations[rotationv1alpha1.AnnotationRotateNow] = rotationv1alpha1.AnnotationEnabled
	return c.Update(ctx, latest)
}

func reconcileUntil(ctx context.Context, c client.Client, engine *rotation.Engine, phase string) error {
	for i := range 30 {
		policy := &rotationv1alpha1.RotationPolicy{}
		if err := c.Get(ctx, types.NamespacedName{Namespace: demoNamespace, Name: demoName}, policy); err != nil {
			return err
		}
		if policy.Status.Phase == phase && i > 0 {
			return nil
		}
		if _, err := engine.Reconcile(ctx, policy); err != nil {
			return err
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for phase %s", phase)
}

func printState(ctx context.Context, c client.Client, label string) {
	policy := &rotationv1alpha1.RotationPolicy{}
	_ = c.Get(ctx, types.NamespacedName{Namespace: demoNamespace, Name: demoName}, policy)
	secret := &corev1.Secret{}
	_ = c.Get(ctx, types.NamespacedName{Namespace: demoNamespace, Name: demoName}, secret)
	fmt.Printf("  [%s] phase=%s credentialID=%s usernameKeyPresent=%t passwordKeyPresent=%t previousPasswordPresent=%t\n",
		label,
		policy.Status.Phase,
		policy.Status.CurrentCredentialID,
		len(secret.Data["username"]) > 0,
		len(secret.Data["password"]) > 0,
		len(secret.Data["previous-password"]) > 0,
	)
}

func currentPassword(ctx context.Context, c client.Client) string {
	secret := &corev1.Secret{}
	_ = c.Get(ctx, types.NamespacedName{Namespace: demoNamespace, Name: demoName}, secret)
	return string(secret.Data["password"])
}
