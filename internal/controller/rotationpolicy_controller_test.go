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

package controller

import (
	"context"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
	"github.com/jakekiernan/secret-rotator/internal/provider"
	"github.com/jakekiernan/secret-rotator/internal/provider/mock"
)

func reconcileRequest(namespace, name string) reconcile.Request {
	return reconcile.Request{NamespacedName: types.NamespacedName{Namespace: namespace, Name: name}}
}

var _ = Describe("RotationPolicy Controller", func() {
	const (
		resourceName      = "payments-db"
		resourceNamespace = "default"
		timeout           = 20 * time.Second
		interval          = 250 * time.Millisecond
	)

	ctx := context.Background()
	key := types.NamespacedName{Name: resourceName, Namespace: resourceNamespace}

	AfterEach(func() {
		policy := &rotationv1alpha1.RotationPolicy{}
		if err := k8sClient.Get(ctx, key, policy); err == nil {
			Expect(k8sClient.Delete(ctx, policy)).To(Succeed())
		}
		secret := &corev1.Secret{}
		if err := k8sClient.Get(ctx, types.NamespacedName{Name: resourceName, Namespace: resourceNamespace}, secret); err == nil {
			Expect(k8sClient.Delete(ctx, secret)).To(Succeed())
		}
	})

	It("bootstraps a mock credential into the target Secret", func() {
		intervalDur := metav1.Duration{Duration: time.Hour}
		policy := &rotationv1alpha1.RotationPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: resourceName, Namespace: resourceNamespace},
			Spec: rotationv1alpha1.RotationPolicySpec{
				TargetSecret: rotationv1alpha1.SecretTarget{Name: resourceName},
				Provider: rotationv1alpha1.ProviderSpec{
					Type: rotationv1alpha1.ProviderMock,
					Mock: &rotationv1alpha1.MockProviderSpec{UsernamePrefix: "payments"},
				},
				Schedule:     rotationv1alpha1.ScheduleSpec{Interval: &intervalDur},
				GracePeriod:  metav1.Duration{Duration: time.Second},
				Rollout:      rotationv1alpha1.RolloutSpec{Strategy: rotationv1alpha1.RolloutNone},
				Verification: rotationv1alpha1.VerificationSpec{Type: rotationv1alpha1.ProbeMock},
			},
		}
		Expect(k8sClient.Create(ctx, policy)).To(Succeed())

		reconciler := &RotationPolicyReconciler{
			Client:    k8sClient,
			Scheme:    k8sClient.Scheme(),
			Providers: provider.Registry{rotationv1alpha1.ProviderMock: mock.New()},
		}

		Eventually(func(g Gomega) {
			_, err := reconciler.Reconcile(ctx, reconcileRequest(resourceNamespace, resourceName))
			g.Expect(err).NotTo(HaveOccurred())
			got := &rotationv1alpha1.RotationPolicy{}
			g.Expect(k8sClient.Get(ctx, key, got)).To(Succeed())
			g.Expect(got.Status.Phase).To(Equal(rotationv1alpha1.PhaseIdle))
			g.Expect(got.Status.CurrentCredentialID).NotTo(BeEmpty())
			secret := &corev1.Secret{}
			g.Expect(k8sClient.Get(ctx, types.NamespacedName{Name: resourceName, Namespace: resourceNamespace}, secret)).To(Succeed())
			g.Expect(secret.Data).To(HaveKey("password"))
			g.Expect(string(secret.Data["password"])).NotTo(BeEmpty())
			g.Expect(got.Status.LastError).NotTo(ContainSubstring(string(secret.Data["password"])))
		}, timeout, interval).Should(Succeed())
	})
})
