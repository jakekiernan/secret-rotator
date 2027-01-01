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

package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

var (
	// RotationsTotal counts completed rotation attempts by result.
	RotationsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "secret_rotator_rotations_total",
		Help: "Total rotation attempts by result.",
	}, []string{"result", "provider"})

	// FailuresTotal counts failed rotation attempts.
	FailuresTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "secret_rotator_failures_total",
		Help: "Total failed rotation attempts.",
	}, []string{"provider", "reason"})

	// CredentialAgeSeconds is the age of the current credential.
	CredentialAgeSeconds = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "secret_rotator_credential_age_seconds",
		Help: "Age of the current credential in seconds.",
	}, []string{"namespace", "policy"})

	// TimeSinceLastRotationSeconds is the time since the last successful rotation.
	TimeSinceLastRotationSeconds = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "secret_rotator_time_since_last_rotation_seconds",
		Help: "Seconds since the last successful rotation.",
	}, []string{"namespace", "policy"})
)

func init() {
	metrics.Registry.MustRegister(
		RotationsTotal,
		FailuresTotal,
		CredentialAgeSeconds,
		TimeSinceLastRotationSeconds,
	)
}
