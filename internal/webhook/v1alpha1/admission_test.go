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
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
)

var _ = Describe("RotationPolicy admission", func() {
	It("rejects an aggressive cron schedule", func() {
		policy := admissionPolicy("aggressive-cron")
		policy.Spec.Schedule = rotationv1alpha1.ScheduleSpec{Cron: aggressiveCron}
		Expect(k8sClient.Create(ctx, policy)).NotTo(Succeed())
	})

	It("admits a safe policy", func() {
		policy := admissionPolicy("safe-policy")
		Expect(k8sClient.Create(ctx, policy)).To(Succeed())
		Expect(k8sClient.Delete(ctx, policy)).To(Succeed())
	})
})

func admissionPolicy(name string) *rotationv1alpha1.RotationPolicy {
	interval := metav1.Duration{Duration: time.Hour}
	return &rotationv1alpha1.RotationPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Spec: rotationv1alpha1.RotationPolicySpec{
			TargetSecret: rotationv1alpha1.SecretTarget{Name: name},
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
