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
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
)

func TestDue(t *testing.T) {
	t.Parallel()
	interval := metav1.Duration{Duration: time.Hour}
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	policy := newPolicy()
	policy.Spec.Schedule = rotationv1alpha1.ScheduleSpec{Interval: &interval}

	if !Due(policy, now) {
		t.Fatal("never-rotated policy should be due")
	}

	last := metav1.NewTime(now)
	policy.Status.LastRotationTime = &last
	if Due(policy, now.Add(30*time.Minute)) {
		t.Fatal("policy should not be due before interval")
	}
	if !Due(policy, now.Add(2*time.Hour)) {
		t.Fatal("policy should be due after interval")
	}

	policy.Spec.Paused = true
	if Due(policy, now.Add(2*time.Hour)) {
		t.Fatal("paused policy should not rotate")
	}

	policy.Annotations = map[string]string{rotationv1alpha1.AnnotationRotateNow: rotateNow}
	if !Due(policy, now) {
		t.Fatal("rotate-now should override pause")
	}
}
