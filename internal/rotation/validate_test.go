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

func validSpec() rotationv1alpha1.RotationPolicySpec {
	interval := metav1.Duration{Duration: time.Hour}
	return rotationv1alpha1.RotationPolicySpec{
		TargetSecret: rotationv1alpha1.SecretTarget{Name: testName},
		Provider: rotationv1alpha1.ProviderSpec{
			Type: rotationv1alpha1.ProviderMock,
			Mock: &rotationv1alpha1.MockProviderSpec{},
		},
		Schedule: rotationv1alpha1.ScheduleSpec{Interval: &interval},
		Rollout:  rotationv1alpha1.RolloutSpec{Strategy: rotationv1alpha1.RolloutNone},
		Verification: rotationv1alpha1.VerificationSpec{
			Type: rotationv1alpha1.ProbeSecretKeys,
		},
	}
}

func TestValidateSpec(t *testing.T) {
	t.Parallel()

	cron := "0 3 * * *"
	interval := metav1.Duration{Duration: time.Hour}

	tests := []struct {
		name    string
		mutate  func(*rotationv1alpha1.RotationPolicySpec)
		wantErr bool
	}{
		{name: "valid mock interval", mutate: func(*rotationv1alpha1.RotationPolicySpec) {}},
		{
			name: "valid cron",
			mutate: func(s *rotationv1alpha1.RotationPolicySpec) {
				s.Schedule = rotationv1alpha1.ScheduleSpec{Cron: cron}
			},
		},
		{
			name: "rejects both interval and cron",
			mutate: func(s *rotationv1alpha1.RotationPolicySpec) {
				s.Schedule = rotationv1alpha1.ScheduleSpec{Interval: &interval, Cron: cron}
			},
			wantErr: true,
		},
		{
			name: "rejects empty schedule",
			mutate: func(s *rotationv1alpha1.RotationPolicySpec) {
				s.Schedule = rotationv1alpha1.ScheduleSpec{}
			},
			wantErr: true,
		},
		{
			name: "rejects invalid cron",
			mutate: func(s *rotationv1alpha1.RotationPolicySpec) {
				s.Schedule = rotationv1alpha1.ScheduleSpec{Cron: "not-a-cron"}
			},
			wantErr: true,
		},
		{
			name: "rejects missing secret name",
			mutate: func(s *rotationv1alpha1.RotationPolicySpec) {
				s.TargetSecret.Name = ""
			},
			wantErr: true,
		},
		{
			name: "rejects rolling restart without workload",
			mutate: func(s *rotationv1alpha1.RotationPolicySpec) {
				s.Rollout = rotationv1alpha1.RolloutSpec{Strategy: rotationv1alpha1.RolloutRollingRestart}
			},
			wantErr: true,
		},
		{
			name: "rejects http probe without url",
			mutate: func(s *rotationv1alpha1.RotationPolicySpec) {
				s.Verification = rotationv1alpha1.VerificationSpec{Type: rotationv1alpha1.ProbeHTTP}
			},
			wantErr: true,
		},
		{
			name: "rejects file url probe",
			mutate: func(s *rotationv1alpha1.RotationPolicySpec) {
				s.Verification = rotationv1alpha1.VerificationSpec{
					Type: rotationv1alpha1.ProbeHTTP,
					HTTP: &rotationv1alpha1.HTTPProbeSpec{URL: "file:///etc/passwd"},
				}
			},
			wantErr: true,
		},
		{
			name: "rejects vault provider without config",
			mutate: func(s *rotationv1alpha1.RotationPolicySpec) {
				s.Provider = rotationv1alpha1.ProviderSpec{Type: rotationv1alpha1.ProviderVaultPostgres}
			},
			wantErr: true,
		},
		{
			name: "rejects sql canary without host",
			mutate: func(s *rotationv1alpha1.RotationPolicySpec) {
				s.Canary = rotationv1alpha1.CanarySpec{Type: rotationv1alpha1.CanarySQL}
			},
			wantErr: true,
		},
		{
			name: "rejects invalid workload kind",
			mutate: func(s *rotationv1alpha1.RotationPolicySpec) {
				s.Rollout = rotationv1alpha1.RolloutSpec{
					Strategy:    rotationv1alpha1.RolloutNone,
					WorkloadRef: &rotationv1alpha1.WorkloadRef{Kind: "DaemonSet", Name: "reload-target"},
				}
			},
			wantErr: true,
		},
		{
			name: "rejects http canary file url",
			mutate: func(s *rotationv1alpha1.RotationPolicySpec) {
				s.Canary = rotationv1alpha1.CanarySpec{
					Type: rotationv1alpha1.CanaryHTTP,
					HTTP: &rotationv1alpha1.HTTPCanarySpec{URL: "file:///etc/passwd"},
				}
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			spec := validSpec()
			tt.mutate(&spec)
			err := ValidateSpec(spec)
			if tt.wantErr && err == nil {
				t.Fatalf("expected error")
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestNextRotationInterval(t *testing.T) {
	t.Parallel()
	interval := metav1.Duration{Duration: 2 * time.Hour}
	from := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	next, err := NextRotation(rotationv1alpha1.ScheduleSpec{Interval: &interval}, from)
	if err != nil {
		t.Fatal(err)
	}
	if !next.Equal(from.Add(2 * time.Hour)) {
		t.Fatalf("got %s", next)
	}
}
