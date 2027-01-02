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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

const (
	// AnnotationRotateNow triggers an immediate rotation when set to AnnotationEnabled.
	AnnotationRotateNow = "secret-rotator.io/rotate-now"
	// AnnotationEnabled is the annotation value that enables a boolean annotation.
	AnnotationEnabled = "true"
	// AnnotationCredentialID stores the provider ID of the current credential.
	AnnotationCredentialID = "secret-rotator.io/credential-id"
	// AnnotationPreviousCredentialID stores the provider ID of the credential in grace.
	AnnotationPreviousCredentialID = "secret-rotator.io/previous-credential-id"
	// AnnotationRotatedAt is written during hot-reload rollout.
	AnnotationRotatedAt = "secret-rotator.io/rotated-at"
	// AnnotationRestartedAt is written on a workload pod template to trigger a rolling restart.
	AnnotationRestartedAt = "secret-rotator.io/restarted-at"
	// AnnotationReload opts a Deployment or StatefulSet into readiness-gated rolling reload.
	// Workloads that hot-reload mounted Secrets leave this annotation unset.
	AnnotationReload = "secret-rotator.io/reload"

	// ConditionReady is True when the policy is idle and the last rotation succeeded.
	ConditionReady = "Ready"
	// ConditionRotating is True while a rotation is in progress.
	ConditionRotating = "Rotating"
	// ConditionDegraded is True when verification failed and the previous credential was restored.
	ConditionDegraded = "Degraded"
	// ConditionReloaded is True when an annotated workload finished its readiness-gated reload.
	ConditionReloaded = "Reloaded"

	// PhaseIdle means no rotation is in progress.
	PhaseIdle = "Idle"
	// PhaseRollingOut means the new credential is published and the workload is being updated.
	PhaseRollingOut = "RollingOut"
	// PhaseVerifying means the operator is probing application health.
	PhaseVerifying = "Verifying"
	// PhaseGracePeriod means both credentials are valid until the grace deadline.
	PhaseGracePeriod = "GracePeriod"
	// PhaseRevoking means the previous credential is being revoked.
	PhaseRevoking = "Revoking"
	// PhaseRollingBack means verification failed and the previous credential is being restored.
	PhaseRollingBack = "RollingBack"
	// PhaseDegraded means the policy needs operator attention after a failed rotation.
	PhaseDegraded = "Degraded"

	// ProviderMock issues synthetic credentials for tests and demos.
	ProviderMock ProviderType = "mock"
	// ProviderVaultPostgres issues PostgreSQL credentials from Vault.
	ProviderVaultPostgres ProviderType = "vaultPostgres"
	// ProviderWebhook delegates issue and revoke to an HTTP endpoint.
	ProviderWebhook ProviderType = "webhook"

	// RolloutRollingRestart patches the workload pod template to force a rolling restart.
	RolloutRollingRestart RolloutStrategy = "rollingRestart"
	// RolloutHotReload annotates the workload so a reloader can pick up the Secret.
	RolloutHotReload RolloutStrategy = "hotReload"
	// RolloutNone skips workload mutation. Use only when the app watches the Secret.
	RolloutNone RolloutStrategy = "none"

	// WorkloadDeployment is the default reload target kind.
	WorkloadDeployment = "Deployment"
	// WorkloadStatefulSet reloads a StatefulSet when the workload is annotated.
	WorkloadStatefulSet = "StatefulSet"

	// DefaultReloadTimeout is how long the operator waits for an annotated reload.
	DefaultReloadTimeout = "5m"

	// ProbeNone skips verification. Not recommended.
	ProbeNone ProbeType = "none"
	// ProbeSecretKeys succeeds when the target Secret has the current credential keys.
	ProbeSecretKeys ProbeType = "secretKeys"
	// ProbeHTTP performs an HTTP GET against a health endpoint.
	ProbeHTTP ProbeType = "http"
	// ProbeMock is a deterministic probe used by tests and the offline demo.
	ProbeMock ProbeType = "mock"

	// CanaryNone skips the pre-publish credential check.
	CanaryNone CanaryType = "none"
	// CanarySQL opens a database connection with the new credential and pings.
	CanarySQL CanaryType = "sql"
	// CanaryHTTP calls an HTTP endpoint with the new credential.
	CanaryHTTP CanaryType = "http"
	// CanaryMock is a deterministic canary used by tests.
	CanaryMock CanaryType = "mock"

	// PhaseDryRun means the policy is in simulation mode and will not issue credentials.
	PhaseDryRun = "DryRun"

	// DefaultUsernameKey is the Secret key for the current username.
	DefaultUsernameKey = "username"
	// DefaultPasswordKey is the Secret key for the current password.
	DefaultPasswordKey = "password"
	// DefaultPreviousUsernameKey is the Secret key for the previous username.
	DefaultPreviousUsernameKey = "previous-username"
	// DefaultPreviousPasswordKey is the Secret key for the previous password.
	DefaultPreviousPasswordKey = "previous-password"
)

// ProviderType selects the credential backend.
// +kubebuilder:validation:Enum=mock;vaultPostgres;webhook
type ProviderType string

// RolloutStrategy selects how consumers are notified of a new credential.
// +kubebuilder:validation:Enum=rollingRestart;hotReload;none
type RolloutStrategy string

// ProbeType selects the verification probe.
// +kubebuilder:validation:Enum=none;secretKeys;http;mock
type ProbeType string

// CanaryType selects the pre-publish credential check.
// +kubebuilder:validation:Enum=none;sql;http;mock
type CanaryType string

// SecretTarget names the Secret that holds the live credential.
type SecretTarget struct {
	// name of the Secret in the same namespace as the RotationPolicy.
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`

	// namespace of the Secret. Empty means the policy namespace. A different
	// namespace is rejected so a policy cannot write credentials across tenants.
	// +optional
	Namespace string `json:"namespace,omitempty"`

	// usernameKey is the Secret key for the current username. Defaults to "username".
	// +optional
	UsernameKey string `json:"usernameKey,omitempty"`

	// passwordKey is the Secret key for the current password or API key. Defaults to "password".
	// +optional
	PasswordKey string `json:"passwordKey,omitempty"`

	// previousUsernameKey holds the still-valid previous username during grace.
	// +optional
	PreviousUsernameKey string `json:"previousUsernameKey,omitempty"`

	// previousPasswordKey holds the still-valid previous password during grace.
	// +optional
	PreviousPasswordKey string `json:"previousPasswordKey,omitempty"`
}

// MockProviderSpec configures the synthetic provider.
type MockProviderSpec struct {
	// failIssue makes Issue return an error. Used by negative tests.
	// +optional
	FailIssue bool `json:"failIssue,omitempty"`

	// failVerification makes the mock probe fail so rollback can be demonstrated.
	// +optional
	FailVerification bool `json:"failVerification,omitempty"`

	// failCanary makes the mock canary fail so a bad credential is rejected before publish.
	// +optional
	FailCanary bool `json:"failCanary,omitempty"`

	// usernamePrefix is prepended to generated mock usernames.
	// +optional
	UsernamePrefix string `json:"usernamePrefix,omitempty"`
}

// VaultPostgresSpec configures Vault database credentials. Implemented by the Vault provider.
type VaultPostgresSpec struct {
	// address of the Vault API, for example https://vault.vault.svc:8200.
	// +kubebuilder:validation:MinLength=1
	Address string `json:"address"`

	// role is the Vault Kubernetes auth role bound to the operator ServiceAccount.
	// +kubebuilder:validation:MinLength=1
	Role string `json:"role"`

	// mount is the Kubernetes auth mount path. Defaults to "kubernetes".
	// +optional
	Mount string `json:"mount,omitempty"`

	// databaseMount is the database secrets engine mount. Defaults to "database".
	// +optional
	DatabaseMount string `json:"databaseMount,omitempty"`

	// credentialsType is dynamic or static.
	// +kubebuilder:validation:Enum=dynamic;static
	CredentialsType string `json:"credentialsType"`

	// currentRole is the Vault database role used for the active slot.
	// +optional
	CurrentRole string `json:"currentRole,omitempty"`

	// nextRole is the alternate Vault database role used for dual-credential rotation.
	// Static roles that overwrite a single username cannot rotate without downtime.
	// +optional
	NextRole string `json:"nextRole,omitempty"`

	// caSecret names an optional Secret containing Vault CA bundle key "ca.crt".
	// +optional
	CASecret string `json:"caSecret,omitempty"`
}

// WebhookProviderSpec configures the generic HTTP provider.
type WebhookProviderSpec struct {
	// issueURL is called to create a credential.
	// +kubebuilder:validation:MinLength=1
	IssueURL string `json:"issueURL"`

	// revokeURL is called to revoke a credential by ID.
	// +kubebuilder:validation:MinLength=1
	RevokeURL string `json:"revokeURL"`

	// tokenSecretRef names a Secret with key "token" used as a bearer token.
	// +optional
	TokenSecretRef string `json:"tokenSecretRef,omitempty"`

	// timeout for webhook calls.
	// +optional
	Timeout metav1.Duration `json:"timeout,omitempty"`

	// insecureSkipVerify disables TLS verification. Forbidden unless ALLOW_INSECURE_WEBHOOKS=true.
	// +optional
	InsecureSkipVerify bool `json:"insecureSkipVerify,omitempty"`
}

// ProviderSpec selects and configures a credential provider.
type ProviderSpec struct {
	// type of provider.
	Type ProviderType `json:"type"`

	// mock configures the synthetic provider.
	// +optional
	Mock *MockProviderSpec `json:"mock,omitempty"`

	// vaultPostgres configures Vault database credentials.
	// +optional
	VaultPostgres *VaultPostgresSpec `json:"vaultPostgres,omitempty"`

	// webhook configures the generic HTTP provider.
	// +optional
	Webhook *WebhookProviderSpec `json:"webhook,omitempty"`
}

// ScheduleSpec is a cron expression or a fixed interval. Exactly one must be set.
type ScheduleSpec struct {
	// interval between successful rotations, for example 24h.
	// +optional
	Interval *metav1.Duration `json:"interval,omitempty"`

	// cron is a standard five-field cron expression in UTC.
	// +optional
	Cron string `json:"cron,omitempty"`
}

// WorkloadRef identifies a Deployment or StatefulSet to restart or annotate.
type WorkloadRef struct {
	// kind of workload. Deployment or StatefulSet.
	// +kubebuilder:validation:Enum=Deployment;StatefulSet
	// +kubebuilder:default=Deployment
	Kind string `json:"kind,omitempty"`

	// name of the workload in the policy namespace.
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`
}

// RolloutSpec controls how consumers pick up the new credential.
type RolloutSpec struct {
	// strategy used after the Secret is updated.
	// +kubebuilder:default=rollingRestart
	Strategy RolloutStrategy `json:"strategy,omitempty"`

	// workloadRef is required for rollingRestart and hotReload, and for
	// annotation-driven reload of a restart-only workload.
	// +optional
	WorkloadRef *WorkloadRef `json:"workloadRef,omitempty"`

	// hotReloadAnnotation defaults to secret-rotator.io/rotated-at.
	// +optional
	HotReloadAnnotation string `json:"hotReloadAnnotation,omitempty"`

	// timeout is how long to wait for an annotated workload reload to become ready.
	// Defaults to 5m. A timeout restores the previous credential.
	// +optional
	Timeout metav1.Duration `json:"timeout,omitempty"`
}

// HTTPProbeSpec configures an HTTP health check.
type HTTPProbeSpec struct {
	// url to GET. Must be http or https.
	// +kubebuilder:validation:MinLength=1
	URL string `json:"url"`

	// expectedStatus defaults to 200.
	// +optional
	ExpectedStatus int `json:"expectedStatus,omitempty"`
}

// SQLCanarySpec configures a database login check with the newly issued credential.
type SQLCanarySpec struct {
	// host of the database.
	// +kubebuilder:validation:MinLength=1
	Host string `json:"host"`

	// port defaults to 5432.
	// +optional
	Port int `json:"port,omitempty"`

	// database name.
	// +kubebuilder:validation:MinLength=1
	Database string `json:"database"`

	// sslMode is passed to the PostgreSQL driver. Defaults to require.
	// +optional
	SSLMode string `json:"sslMode,omitempty"`
}

// HTTPCanarySpec configures an HTTP check that presents the new credential.
type HTTPCanarySpec struct {
	// url to GET. Must be http or https.
	// +kubebuilder:validation:MinLength=1
	URL string `json:"url"`

	// expectedStatus defaults to 200.
	// +optional
	ExpectedStatus int `json:"expectedStatus,omitempty"`
}

// CanarySpec configures the pre-publish credential check.
type CanarySpec struct {
	// type of canary. Empty or none skips the check.
	// +optional
	Type CanaryType `json:"type,omitempty"`

	// sql is required when type is sql.
	// +optional
	SQL *SQLCanarySpec `json:"sql,omitempty"`

	// http is required when type is http.
	// +optional
	HTTP *HTTPCanarySpec `json:"http,omitempty"`

	// timeout for the canary check. Defaults to 10s.
	// +optional
	Timeout metav1.Duration `json:"timeout,omitempty"`
}

// VerificationSpec configures the post-rollout health probe.
type VerificationSpec struct {
	// type of probe.
	// +kubebuilder:default=secretKeys
	Type ProbeType `json:"type,omitempty"`

	// http is required when type is http.
	// +optional
	HTTP *HTTPProbeSpec `json:"http,omitempty"`

	// timeout for the whole verification window. Defaults to 2m.
	// +optional
	Timeout metav1.Duration `json:"timeout,omitempty"`
}

// RotationPolicySpec defines the desired rotation behavior.
type RotationPolicySpec struct {
	// targetSecret is the Secret that applications consume.
	TargetSecret SecretTarget `json:"targetSecret"`

	// provider issues and revokes credentials.
	Provider ProviderSpec `json:"provider"`

	// schedule controls automatic rotation.
	Schedule ScheduleSpec `json:"schedule"`

	// gracePeriod is how long the previous credential remains valid after verification.
	// +optional
	GracePeriod metav1.Duration `json:"gracePeriod,omitempty"`

	// rollout notifies consumers of the new credential.
	// +optional
	Rollout RolloutSpec `json:"rollout,omitempty"`

	// verification checks application health before the old credential is revoked.
	// +optional
	Verification VerificationSpec `json:"verification,omitempty"`

	// canary tests a newly issued credential before the target Secret is updated.
	// +optional
	Canary CanarySpec `json:"canary,omitempty"`

	// dryRun simulates the next rotation and records a preview in status without
	// issuing credentials or writing the target Secret.
	// +optional
	DryRun bool `json:"dryRun,omitempty"`

	// paused suspends automatic rotation. In-flight rotations still complete.
	// +optional
	Paused bool `json:"paused,omitempty"`
}

// RotationPolicyStatus is the observed state. It never contains secret values.
type RotationPolicyStatus struct {
	// phase of the rotation state machine.
	// +optional
	Phase string `json:"phase,omitempty"`

	// observedGeneration is the spec generation last processed.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// lastRotationTime is when the last successful rotation finished.
	// +optional
	LastRotationTime *metav1.Time `json:"lastRotationTime,omitempty"`

	// nextRotationTime is when the next automatic rotation is due.
	// +optional
	NextRotationTime *metav1.Time `json:"nextRotationTime,omitempty"`

	// lastRotationID identifies the current or last rotation attempt.
	// +optional
	LastRotationID string `json:"lastRotationID,omitempty"`

	// currentCredentialID is the provider ID of the live credential. Not a secret value.
	// +optional
	CurrentCredentialID string `json:"currentCredentialID,omitempty"`

	// previousCredentialID is the provider ID waiting for revocation.
	// +optional
	PreviousCredentialID string `json:"previousCredentialID,omitempty"`

	// graceDeadline is when the previous credential will be revoked.
	// +optional
	GraceDeadline *metav1.Time `json:"graceDeadline,omitempty"`

	// verificationStartedAt is when the current verification window began.
	// +optional
	VerificationStartedAt *metav1.Time `json:"verificationStartedAt,omitempty"`

	// reloadStartedAt is when the operator began an annotated workload reload.
	// +optional
	ReloadStartedAt *metav1.Time `json:"reloadStartedAt,omitempty"`

	// lastError is a sanitized error string with no secret material.
	// +optional
	LastError string `json:"lastError,omitempty"`

	// dryRunPreview describes the rotation the controller would run. No secret values.
	// +optional
	DryRunPreview string `json:"dryRunPreview,omitempty"`

	// conditions represent the current state of the RotationPolicy.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=rotpol
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Provider",type=string,JSONPath=`.spec.provider.type`
// +kubebuilder:printcolumn:name="LastRotation",type=date,JSONPath=`.status.lastRotationTime`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// RotationPolicy is the Schema for the rotationpolicies API.
type RotationPolicy struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of RotationPolicy
	// +required
	Spec RotationPolicySpec `json:"spec"`

	// status defines the observed state of RotationPolicy
	// +optional
	Status RotationPolicyStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// RotationPolicyList contains a list of RotationPolicy.
type RotationPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []RotationPolicy `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &RotationPolicy{}, &RotationPolicyList{})
		return nil
	})
}

// UsernameKey returns the configured current username key.
func (s SecretTarget) UsernameKeyOrDefault() string {
	if s.UsernameKey == "" {
		return DefaultUsernameKey
	}
	return s.UsernameKey
}

// PasswordKeyOrDefault returns the configured current password key.
func (s SecretTarget) PasswordKeyOrDefault() string {
	if s.PasswordKey == "" {
		return DefaultPasswordKey
	}
	return s.PasswordKey
}

// PreviousUsernameKeyOrDefault returns the configured previous username key.
func (s SecretTarget) PreviousUsernameKeyOrDefault() string {
	if s.PreviousUsernameKey == "" {
		return DefaultPreviousUsernameKey
	}
	return s.PreviousUsernameKey
}

// PreviousPasswordKeyOrDefault returns the configured previous password key.
func (s SecretTarget) PreviousPasswordKeyOrDefault() string {
	if s.PreviousPasswordKey == "" {
		return DefaultPreviousPasswordKey
	}
	return s.PreviousPasswordKey
}
