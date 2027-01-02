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
	"fmt"
	"net/url"
	"strings"

	"github.com/robfig/cron/v3"

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
)

// ValidateSpec checks a RotationPolicy spec and returns a sanitized error.
func ValidateSpec(spec rotationv1alpha1.RotationPolicySpec) error {
	if spec.TargetSecret.Name == "" {
		return fmt.Errorf("spec.targetSecret.name is required")
	}

	hasInterval := spec.Schedule.Interval != nil && spec.Schedule.Interval.Duration > 0
	hasCron := strings.TrimSpace(spec.Schedule.Cron) != ""
	if hasInterval == hasCron {
		return fmt.Errorf("spec.schedule must set exactly one of interval or cron")
	}
	if hasCron {
		if _, err := cron.ParseStandard(spec.Schedule.Cron); err != nil {
			return fmt.Errorf("spec.schedule.cron is invalid")
		}
	}

	switch spec.Provider.Type {
	case rotationv1alpha1.ProviderMock:
		// mock config is optional
	case rotationv1alpha1.ProviderVaultPostgres:
		if spec.Provider.VaultPostgres == nil {
			return fmt.Errorf("spec.provider.vaultPostgres is required")
		}
		if spec.Provider.VaultPostgres.Address == "" || spec.Provider.VaultPostgres.Role == "" {
			return fmt.Errorf("spec.provider.vaultPostgres.address and role are required")
		}
		if spec.Provider.VaultPostgres.CredentialsType != "dynamic" && spec.Provider.VaultPostgres.CredentialsType != "static" {
			return fmt.Errorf("spec.provider.vaultPostgres.credentialsType must be dynamic or static")
		}
		if spec.Provider.VaultPostgres.CredentialsType == "static" &&
			(spec.Provider.VaultPostgres.CurrentRole == "" || spec.Provider.VaultPostgres.NextRole == "") {
			return fmt.Errorf("static vaultPostgres rotation requires currentRole and nextRole")
		}
		if spec.Provider.VaultPostgres.CredentialsType == "dynamic" && spec.Provider.VaultPostgres.CurrentRole == "" {
			return fmt.Errorf("spec.provider.vaultPostgres.currentRole is required")
		}
	case rotationv1alpha1.ProviderWebhook:
		if spec.Provider.Webhook == nil {
			return fmt.Errorf("spec.provider.webhook is required")
		}
		if err := validateHTTPURL(spec.Provider.Webhook.IssueURL); err != nil {
			return fmt.Errorf("spec.provider.webhook.issueURL is invalid")
		}
		if err := validateHTTPURL(spec.Provider.Webhook.RevokeURL); err != nil {
			return fmt.Errorf("spec.provider.webhook.revokeURL is invalid")
		}
	default:
		return fmt.Errorf("spec.provider.type is invalid")
	}

	strategy := spec.Rollout.Strategy
	if strategy == "" {
		strategy = rotationv1alpha1.RolloutRollingRestart
	}
	switch strategy {
	case rotationv1alpha1.RolloutNone:
	case rotationv1alpha1.RolloutRollingRestart, rotationv1alpha1.RolloutHotReload:
		if spec.Rollout.WorkloadRef == nil || spec.Rollout.WorkloadRef.Name == "" {
			return fmt.Errorf("spec.rollout.workloadRef.name is required for strategy %s", strategy)
		}
	default:
		return fmt.Errorf("spec.rollout.strategy is invalid")
	}
	if spec.Rollout.WorkloadRef != nil {
		kind := spec.Rollout.WorkloadRef.Kind
		if kind != "" && kind != rotationv1alpha1.WorkloadDeployment && kind != rotationv1alpha1.WorkloadStatefulSet {
			return fmt.Errorf("spec.rollout.workloadRef.kind is invalid")
		}
	}
	if spec.Rollout.Timeout.Duration < 0 {
		return fmt.Errorf("spec.rollout.timeout must be >= 0")
	}

	probe := spec.Verification.Type
	if probe == "" {
		probe = rotationv1alpha1.ProbeSecretKeys
	}
	switch probe {
	case rotationv1alpha1.ProbeNone, rotationv1alpha1.ProbeSecretKeys, rotationv1alpha1.ProbeMock:
	case rotationv1alpha1.ProbeHTTP:
		if spec.Verification.HTTP == nil || spec.Verification.HTTP.URL == "" {
			return fmt.Errorf("spec.verification.http.url is required")
		}
		if err := validateHTTPURL(spec.Verification.HTTP.URL); err != nil {
			return fmt.Errorf("spec.verification.http.url is invalid")
		}
	default:
		return fmt.Errorf("spec.verification.type is invalid")
	}

	if spec.GracePeriod.Duration < 0 {
		return fmt.Errorf("spec.gracePeriod must be >= 0")
	}

	switch spec.Canary.Type {
	case "", rotationv1alpha1.CanaryNone, rotationv1alpha1.CanaryMock:
	case rotationv1alpha1.CanarySQL:
		if spec.Canary.SQL == nil || spec.Canary.SQL.Host == "" || spec.Canary.SQL.Database == "" {
			return fmt.Errorf("spec.canary.sql.host and database are required")
		}
	case rotationv1alpha1.CanaryHTTP:
		if spec.Canary.HTTP == nil || spec.Canary.HTTP.URL == "" {
			return fmt.Errorf("spec.canary.http.url is required")
		}
		if err := validateHTTPURL(spec.Canary.HTTP.URL); err != nil {
			return fmt.Errorf("spec.canary.http.url is invalid")
		}
	default:
		return fmt.Errorf("spec.canary.type is invalid")
	}
	return nil
}

func validateHTTPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("unsupported scheme")
	}
	if u.Host == "" {
		return fmt.Errorf("missing host")
	}
	return nil
}
