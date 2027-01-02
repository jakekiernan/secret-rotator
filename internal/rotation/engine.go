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
	"fmt"
	"time"

	"github.com/google/uuid"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/recorder"

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
	"github.com/jakekiernan/secret-rotator/internal/audit"
	"github.com/jakekiernan/secret-rotator/internal/metrics"
	"github.com/jakekiernan/secret-rotator/internal/provider"
)

const (
	requeueSoon = 2 * time.Second
)

// Clock supplies the current time.
type Clock interface {
	Now() time.Time
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now().UTC() }

// Engine runs the dual-credential rotation state machine.
type Engine struct {
	Client    client.Client
	Providers provider.Registry
	Recorder  recorder.EventRecorder
	Clock     Clock
	Prober    *Prober
	Canary    *Canary
	Rollout   *Rollout
	Audit     *audit.Logger
}

// Result is the outcome of one reconcile step.
type Result struct {
	RequeueAfter time.Duration
}

func (e *Engine) now() time.Time {
	if e.Clock == nil {
		return realClock{}.Now()
	}
	return e.Clock.Now().UTC()
}

func (e *Engine) prober() *Prober {
	if e.Prober != nil {
		return e.Prober
	}
	return &Prober{Client: e.Client}
}

func (e *Engine) canary() *Canary {
	if e.Canary != nil {
		return e.Canary
	}
	return &Canary{}
}

func (e *Engine) rollout() *Rollout {
	if e.Rollout != nil {
		return e.Rollout
	}
	return &Rollout{Client: e.Client}
}

// Reconcile advances a policy by one state-machine step.
func (e *Engine) Reconcile(ctx context.Context, policy *rotationv1alpha1.RotationPolicy) (Result, error) {
	logger := log.FromContext(ctx).WithValues("policy", policy.Name, "namespace", policy.Namespace)
	now := e.now()

	if err := ValidateSpec(policy.Spec); err != nil {
		e.setCondition(policy, rotationv1alpha1.ConditionReady, metav1.ConditionFalse, "InvalidSpec", err.Error())
		policy.Status.LastError = err.Error()
		policy.Status.Phase = rotationv1alpha1.PhaseDegraded
		return Result{}, e.patchStatus(ctx, policy)
	}

	e.observeAges(policy, now)

	if policy.Spec.DryRun {
		return e.simulate(ctx, policy, now)
	}

	switch policy.Status.Phase {
	case rotationv1alpha1.PhaseRollingOut:
		return e.stepRollingOut(ctx, policy, now)
	case rotationv1alpha1.PhaseVerifying:
		return e.stepVerifying(ctx, policy, now)
	case rotationv1alpha1.PhaseGracePeriod:
		return e.stepGrace(ctx, policy, now)
	case rotationv1alpha1.PhaseRevoking:
		return e.stepRevoke(ctx, policy, now)
	case rotationv1alpha1.PhaseRollingBack:
		return e.stepRollback(ctx, policy, now)
	}

	due := Due(policy, now)
	if !due && !policy.Spec.Paused {
		missing, err := targetSecretMissing(ctx, e.Client, policy)
		if err != nil {
			return Result{}, err
		}
		due = missing
	}
	if !due {
		if policy.Status.Phase == rotationv1alpha1.PhaseDegraded {
			return e.requeueDegraded(ctx, policy, now)
		}
		return e.idle(ctx, policy, now)
	}

	logger.Info("starting rotation", "rotationID", policy.Status.LastRotationID)
	return e.startRotation(ctx, policy, now)
}

func (e *Engine) requeueDegraded(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, now time.Time) (Result, error) {
	wait := time.Minute
	if policy.Status.LastRotationTime != nil {
		next, err := NextRotation(policy.Spec.Schedule, policy.Status.LastRotationTime.Time)
		if err == nil {
			t := metav1.NewTime(next)
			policy.Status.NextRotationTime = &t
			wait = max(next.Sub(now), requeueSoon)
		}
	}
	if err := e.patchStatus(ctx, policy); err != nil {
		return Result{}, err
	}
	return Result{RequeueAfter: wait}, nil
}

func (e *Engine) idle(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, now time.Time) (Result, error) {
	policy.Status.Phase = rotationv1alpha1.PhaseIdle
	policy.Status.ObservedGeneration = policy.Generation
	e.setCondition(policy, rotationv1alpha1.ConditionRotating, metav1.ConditionFalse, "Idle", "no rotation in progress")
	e.setCondition(policy, rotationv1alpha1.ConditionReady, metav1.ConditionTrue, "Idle", "policy is idle")
	if policy.Status.LastRotationTime != nil {
		next, err := NextRotation(policy.Spec.Schedule, policy.Status.LastRotationTime.Time)
		if err == nil {
			t := metav1.NewTime(next)
			policy.Status.NextRotationTime = &t
			if err := e.patchStatus(ctx, policy); err != nil {
				return Result{}, err
			}
			wait := max(next.Sub(now), requeueSoon)
			return Result{RequeueAfter: wait}, nil
		}
	}
	return Result{RequeueAfter: requeueSoon}, e.patchStatus(ctx, policy)
}

func (e *Engine) startRotation(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, now time.Time) (Result, error) {
	prov, err := e.Providers.Get(policy.Spec.Provider.Type)
	if err != nil {
		return e.failIdle(ctx, policy, err)
	}

	rotationID := uuid.NewString()
	cred, err := prov.Issue(ctx, provider.IssueRequest{Policy: policy, RotationID: rotationID})
	if err != nil {
		return e.failIdle(ctx, policy, fmt.Errorf("issue credential failed"))
	}

	if err := e.canary().Verify(ctx, policy, cred); err != nil {
		_ = prov.Revoke(ctx, policy, cred.ID)
		return e.failCanary(ctx, policy, cred.ID)
	}

	previousID, bootstrap, err := publishCredential(ctx, e.Client, policy, cred)
	if err != nil {
		_ = prov.Revoke(ctx, policy, cred.ID)
		return e.failIdle(ctx, policy, fmt.Errorf("publish credential failed"))
	}

	policy.Status.LastRotationID = rotationID
	policy.Status.CurrentCredentialID = cred.ID
	policy.Status.PreviousCredentialID = previousID
	policy.Status.LastError = ""
	policy.Status.ObservedGeneration = policy.Generation
	e.event(policy, corev1.EventTypeNormal, "CredentialIssued", "issued a new credential and updated the target Secret")
	e.audit(policy, "issue", "success", cred.ID, "issued a new credential")

	if bootstrap {
		return e.finishSuccess(ctx, policy, now, "bootstrapped initial credential")
	}

	wantsReload, err := e.rollout().WantsReload(ctx, policy)
	if err != nil {
		policy.Status.Phase = rotationv1alpha1.PhaseRollingBack
		policy.Status.LastError = "reload failed"
		e.event(policy, corev1.EventTypeWarning, "ReloadFailed", "reload target is not readable; restoring previous credential")
		if statusErr := e.patchStatus(ctx, policy); statusErr != nil {
			return Result{}, statusErr
		}
		return Result{RequeueAfter: requeueSoon}, nil
	}
	if wantsReload {
		return e.beginReload(ctx, policy, now)
	}

	if err := e.rollout().Apply(ctx, policy, now); err != nil {
		policy.Status.Phase = rotationv1alpha1.PhaseRollingBack
		policy.Status.LastError = "rollout failed"
		e.event(policy, corev1.EventTypeWarning, "RolloutFailed", "rollout failed; restoring previous credential")
		if statusErr := e.patchStatus(ctx, policy); statusErr != nil {
			return Result{}, statusErr
		}
		return Result{RequeueAfter: requeueSoon}, nil
	}

	policy.Status.Phase = rotationv1alpha1.PhaseRollingOut
	e.setCondition(policy, rotationv1alpha1.ConditionRotating, metav1.ConditionTrue, "RollingOut", "waiting for workload rollout")
	e.setCondition(policy, rotationv1alpha1.ConditionReady, metav1.ConditionFalse, "RollingOut", "rotation in progress")
	e.setCondition(policy, rotationv1alpha1.ConditionDegraded, metav1.ConditionFalse, "RollingOut", "rotation in progress")
	if err := e.patchStatus(ctx, policy); err != nil {
		return Result{}, err
	}
	return Result{RequeueAfter: requeueSoon}, nil
}

func (e *Engine) beginReload(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, now time.Time) (Result, error) {
	started := metav1.NewTime(now)
	policy.Status.ReloadStartedAt = &started
	policy.Status.Phase = rotationv1alpha1.PhaseRollingOut
	e.setCondition(policy, rotationv1alpha1.ConditionReady, metav1.ConditionFalse, "Reloading", "rotation in progress")
	e.setCondition(policy, rotationv1alpha1.ConditionDegraded, metav1.ConditionFalse, "Reloading", "rotation in progress")
	e.setCondition(policy, rotationv1alpha1.ConditionReloaded, metav1.ConditionFalse, "Reloading", "waiting for workload reload")
	return e.stepReload(ctx, policy, now)
}

func (e *Engine) stepRollingOut(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, now time.Time) (Result, error) {
	if policy.Status.ReloadStartedAt != nil {
		return e.stepReload(ctx, policy, now)
	}
	ready, err := e.rollout().Ready(ctx, policy)
	if err != nil {
		policy.Status.Phase = rotationv1alpha1.PhaseRollingBack
		policy.Status.LastError = "rollout status check failed"
		return Result{RequeueAfter: requeueSoon}, e.patchStatus(ctx, policy)
	}
	if !ready {
		return Result{RequeueAfter: requeueSoon}, nil
	}
	started := metav1.NewTime(now)
	policy.Status.Phase = rotationv1alpha1.PhaseVerifying
	policy.Status.VerificationStartedAt = &started
	e.setCondition(policy, rotationv1alpha1.ConditionRotating, metav1.ConditionTrue, "Verifying", "running verification probe")
	if err := e.patchStatus(ctx, policy); err != nil {
		return Result{}, err
	}
	return Result{RequeueAfter: requeueSoon}, nil
}

func (e *Engine) stepReload(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, now time.Time) (Result, error) {
	failed, err := e.rollout().ReloadFailed(ctx, policy)
	if err != nil {
		return e.failReload(ctx, policy, "reload status check failed")
	}
	if failed {
		return e.failReload(ctx, policy, "reload failed")
	}
	if policy.Status.ReloadStartedAt != nil && now.Sub(policy.Status.ReloadStartedAt.Time) >= ReloadTimeout(policy) {
		return e.failReload(ctx, policy, "reload failed")
	}

	blocked, pdbName, err := e.rollout().PDBBlocked(ctx, policy)
	if err != nil {
		return e.failReload(ctx, policy, "reload failed")
	}

	triggered, err := e.rollout().ReloadTriggered(ctx, policy)
	if err != nil {
		return e.failReload(ctx, policy, "reload failed")
	}
	if !triggered {
		if blocked {
			e.eventOnce(policy, "WaitingForPDB", corev1.EventTypeNormal, "ReloadWaitingForPDB", "waiting for PodDisruptionBudget before reload")
			e.setReloadWait(policy, "WaitingForPDB", "waiting for PodDisruptionBudget "+pdbName)
			if statusErr := e.patchStatus(ctx, policy); statusErr != nil {
				return Result{}, statusErr
			}
			return Result{RequeueAfter: requeueSoon}, nil
		}
		if err := e.rollout().ApplyReload(ctx, policy, now); err != nil {
			return e.failReload(ctx, policy, "reload failed")
		}
		e.event(policy, corev1.EventTypeNormal, "ReloadStarted", "patched workload pod template to reload credentials")
		e.setReloadWait(policy, "Reloading", "waiting for workload readiness")
		if statusErr := e.patchStatus(ctx, policy); statusErr != nil {
			return Result{}, statusErr
		}
		return Result{RequeueAfter: requeueSoon}, nil
	}

	ready, err := e.rollout().ReloadReady(ctx, policy)
	if err != nil {
		return e.failReload(ctx, policy, "reload status check failed")
	}
	if !ready {
		reason := "WaitingForReady"
		msg := "waiting for workload readiness before revoking the previous credential"
		if blocked {
			reason = "WaitingForPDB"
			msg = "waiting for PodDisruptionBudget " + pdbName
		}
		e.setReloadWait(policy, reason, msg)
		if statusErr := e.patchStatus(ctx, policy); statusErr != nil {
			return Result{}, statusErr
		}
		return Result{RequeueAfter: requeueSoon}, nil
	}

	started := metav1.NewTime(now)
	policy.Status.Phase = rotationv1alpha1.PhaseVerifying
	policy.Status.VerificationStartedAt = &started
	e.setCondition(policy, rotationv1alpha1.ConditionReloaded, metav1.ConditionTrue, "ReloadReady", "workload reload reached readiness")
	e.setCondition(policy, rotationv1alpha1.ConditionRotating, metav1.ConditionTrue, "Verifying", "running verification probe")
	e.event(policy, corev1.EventTypeNormal, "ReloadReady", "workload reload reached readiness")
	if err := e.patchStatus(ctx, policy); err != nil {
		return Result{}, err
	}
	return Result{RequeueAfter: requeueSoon}, nil
}

func (e *Engine) failReload(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, msg string) (Result, error) {
	policy.Status.Phase = rotationv1alpha1.PhaseRollingBack
	policy.Status.LastError = msg
	e.setCondition(policy, rotationv1alpha1.ConditionReloaded, metav1.ConditionFalse, "ReloadFailed", msg)
	e.event(policy, corev1.EventTypeWarning, "ReloadFailed", "workload reload failed; restoring previous credential")
	if statusErr := e.patchStatus(ctx, policy); statusErr != nil {
		return Result{}, statusErr
	}
	return Result{RequeueAfter: requeueSoon}, nil
}

func (e *Engine) setReloadWait(policy *rotationv1alpha1.RotationPolicy, reason, message string) {
	policy.Status.Phase = rotationv1alpha1.PhaseRollingOut
	e.setCondition(policy, rotationv1alpha1.ConditionRotating, metav1.ConditionTrue, reason, message)
	e.setCondition(policy, rotationv1alpha1.ConditionReady, metav1.ConditionFalse, reason, message)
	e.setCondition(policy, rotationv1alpha1.ConditionReloaded, metav1.ConditionFalse, reason, message)
}

func (e *Engine) stepVerifying(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, now time.Time) (Result, error) {
	err := e.prober().Check(ctx, policy)
	if err == nil {
		deadline := metav1.NewTime(now.Add(policy.Spec.GracePeriod.Duration))
		policy.Status.Phase = rotationv1alpha1.PhaseGracePeriod
		policy.Status.GraceDeadline = &deadline
		e.event(policy, corev1.EventTypeNormal, "VerificationSucceeded", "verification probe succeeded")
		e.setCondition(policy, rotationv1alpha1.ConditionRotating, metav1.ConditionTrue, "GracePeriod", "waiting to revoke previous credential")
		if statusErr := e.patchStatus(ctx, policy); statusErr != nil {
			return Result{}, statusErr
		}
		wait := policy.Spec.GracePeriod.Duration
		if wait <= 0 {
			return Result{RequeueAfter: time.Millisecond}, nil
		}
		return Result{RequeueAfter: wait}, nil
	}

	started := now
	if policy.Status.VerificationStartedAt != nil {
		started = policy.Status.VerificationStartedAt.Time
	}
	if now.Sub(started) < Timeout(policy) {
		return Result{RequeueAfter: requeueSoon}, nil
	}

	policy.Status.Phase = rotationv1alpha1.PhaseRollingBack
	policy.Status.LastError = "verification failed"
	e.event(policy, corev1.EventTypeWarning, "VerificationFailed", "verification probe failed; rolling back")
	if statusErr := e.patchStatus(ctx, policy); statusErr != nil {
		return Result{}, statusErr
	}
	return Result{RequeueAfter: requeueSoon}, nil
}

func (e *Engine) stepGrace(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, now time.Time) (Result, error) {
	if policy.Status.GraceDeadline != nil && now.Before(policy.Status.GraceDeadline.Time) {
		return Result{RequeueAfter: policy.Status.GraceDeadline.Sub(now)}, nil
	}
	policy.Status.Phase = rotationv1alpha1.PhaseRevoking
	if err := e.patchStatus(ctx, policy); err != nil {
		return Result{}, err
	}
	return Result{RequeueAfter: time.Millisecond}, nil
}

func (e *Engine) stepRevoke(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, now time.Time) (Result, error) {
	prov, err := e.Providers.Get(policy.Spec.Provider.Type)
	if err != nil {
		return Result{}, err
	}
	if policy.Status.PreviousCredentialID != "" {
		if err := prov.Revoke(ctx, policy, policy.Status.PreviousCredentialID); err != nil {
			if policy.Status.LastError != "revoke previous credential failed" {
				metrics.FailuresTotal.WithLabelValues(string(policy.Spec.Provider.Type), "revoke").Inc()
			}
			policy.Status.LastError = "revoke previous credential failed"
			e.event(policy, corev1.EventTypeWarning, "RevokeFailed", "failed to revoke previous credential")
			if statusErr := e.patchStatus(ctx, policy); statusErr != nil {
				return Result{}, statusErr
			}
			return Result{RequeueAfter: requeueSoon}, nil
		}
	}
	if err := clearPrevious(ctx, e.Client, policy); err != nil {
		return Result{}, err
	}
	e.event(policy, corev1.EventTypeNormal, "PreviousCredentialRevoked", "revoked the previous credential after grace period")
	return e.finishSuccess(ctx, policy, now, "rotation complete")
}

func (e *Engine) stepRollback(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, now time.Time) (Result, error) {
	if err := restorePrevious(ctx, e.Client, policy); err != nil {
		policy.Status.Phase = rotationv1alpha1.PhaseDegraded
		policy.Status.LastError = "rollback failed"
		e.setCondition(policy, rotationv1alpha1.ConditionDegraded, metav1.ConditionTrue, "RollbackFailed", "rollback failed")
		e.setCondition(policy, rotationv1alpha1.ConditionReady, metav1.ConditionFalse, "RollbackFailed", "rollback failed")
		e.event(policy, corev1.EventTypeWarning, "RollbackFailed", "failed to restore the previous credential")
		return Result{}, e.patchStatus(ctx, policy)
	}

	prov, err := e.Providers.Get(policy.Spec.Provider.Type)
	if err == nil && policy.Status.CurrentCredentialID != "" {
		_ = prov.Revoke(ctx, policy, policy.Status.CurrentCredentialID)
	}

	policy.Status.CurrentCredentialID = policy.Status.PreviousCredentialID
	policy.Status.PreviousCredentialID = ""
	policy.Status.GraceDeadline = nil
	policy.Status.VerificationStartedAt = nil
	reload := policy.Status.ReloadStartedAt != nil
	policy.Status.ReloadStartedAt = nil
	policy.Status.Phase = rotationv1alpha1.PhaseDegraded
	if policy.Status.LastError == "" {
		policy.Status.LastError = "verification failed"
	}
	e.setCondition(policy, rotationv1alpha1.ConditionDegraded, metav1.ConditionTrue, "RolledBack", policy.Status.LastError)
	e.setCondition(policy, rotationv1alpha1.ConditionReady, metav1.ConditionFalse, "RolledBack", "previous credential restored")
	e.setCondition(policy, rotationv1alpha1.ConditionRotating, metav1.ConditionFalse, "RolledBack", "rotation aborted")
	e.event(policy, corev1.EventTypeWarning, "RolledBack", "restored the previous credential after a failed rotation")
	metrics.RotationsTotal.WithLabelValues("rollback", string(policy.Spec.Provider.Type)).Inc()
	reason := "verification"
	if policy.Status.LastError == "reload failed" || policy.Status.LastError == "reload status check failed" {
		reason = "reload"
	}
	metrics.FailuresTotal.WithLabelValues(string(policy.Spec.Provider.Type), reason).Inc()
	e.audit(policy, "rollback", "success", policy.Status.CurrentCredentialID, "restored previous credential")
	if reload {
		_ = e.rollout().ApplyReload(ctx, policy, now)
	} else {
		_ = e.rollout().Apply(ctx, policy, now)
	}
	if err := e.patchStatus(ctx, policy); err != nil {
		return Result{}, err
	}
	_ = clearRotateNow(ctx, e.Client, policy)
	return Result{RequeueAfter: time.Minute}, nil
}

func (e *Engine) finishSuccess(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, now time.Time, msg string) (Result, error) {
	ts := metav1.NewTime(now)
	policy.Status.LastRotationTime = &ts
	policy.Status.PreviousCredentialID = ""
	policy.Status.GraceDeadline = nil
	policy.Status.VerificationStartedAt = nil
	policy.Status.ReloadStartedAt = nil
	policy.Status.LastError = ""
	policy.Status.Phase = rotationv1alpha1.PhaseIdle
	next, err := NextRotation(policy.Spec.Schedule, now)
	if err == nil {
		nt := metav1.NewTime(next)
		policy.Status.NextRotationTime = &nt
	}
	e.setCondition(policy, rotationv1alpha1.ConditionReady, metav1.ConditionTrue, "RotationSucceeded", msg)
	e.setCondition(policy, rotationv1alpha1.ConditionRotating, metav1.ConditionFalse, "RotationSucceeded", msg)
	e.setCondition(policy, rotationv1alpha1.ConditionDegraded, metav1.ConditionFalse, "RotationSucceeded", msg)
	e.event(policy, corev1.EventTypeNormal, "RotationSucceeded", msg)
	metrics.RotationsTotal.WithLabelValues("success", string(policy.Spec.Provider.Type)).Inc()
	metrics.CredentialAgeSeconds.WithLabelValues(policy.Namespace, policy.Name).Set(0)
	metrics.TimeSinceLastRotationSeconds.WithLabelValues(policy.Namespace, policy.Name).Set(0)
	e.audit(policy, "rotate", "success", policy.Status.CurrentCredentialID, msg)
	if err := e.patchStatus(ctx, policy); err != nil {
		return Result{}, err
	}
	if err := clearRotateNow(ctx, e.Client, policy); err != nil {
		return Result{}, err
	}
	wait := requeueSoon
	if policy.Status.NextRotationTime != nil {
		wait = max(policy.Status.NextRotationTime.Sub(now), requeueSoon)
	}
	return Result{RequeueAfter: wait}, nil
}

func (e *Engine) simulate(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, now time.Time) (Result, error) {
	next, err := NextRotation(policy.Spec.Schedule, now)
	preview := fmt.Sprintf(
		"dry-run provider=%s secret=%s/%s rollout=%s canary=%s",
		policy.Spec.Provider.Type,
		policy.Namespace,
		policy.Spec.TargetSecret.Name,
		rolloutStrategy(policy),
		canaryType(policy),
	)
	if err == nil {
		preview = fmt.Sprintf("%s nextRotation=%s", preview, next.UTC().Format(time.RFC3339))
		nt := metav1.NewTime(next)
		policy.Status.NextRotationTime = &nt
	}
	policy.Status.Phase = rotationv1alpha1.PhaseDryRun
	policy.Status.DryRunPreview = preview
	policy.Status.ObservedGeneration = policy.Generation
	policy.Status.LastError = ""
	e.setCondition(policy, rotationv1alpha1.ConditionReady, metav1.ConditionTrue, "DryRun", "simulation only; credentials were not issued")
	e.setCondition(policy, rotationv1alpha1.ConditionRotating, metav1.ConditionFalse, "DryRun", "simulation only")
	e.audit(policy, "dry-run", "success", "", "simulated rotation without writing credentials")
	if err := e.patchStatus(ctx, policy); err != nil {
		return Result{}, err
	}
	return Result{RequeueAfter: time.Minute}, nil
}

func rolloutStrategy(policy *rotationv1alpha1.RotationPolicy) rotationv1alpha1.RolloutStrategy {
	if policy.Spec.Rollout.Strategy == "" {
		return rotationv1alpha1.RolloutRollingRestart
	}
	return policy.Spec.Rollout.Strategy
}

func canaryType(policy *rotationv1alpha1.RotationPolicy) rotationv1alpha1.CanaryType {
	if policy.Spec.Canary.Type == "" {
		return rotationv1alpha1.CanaryNone
	}
	return policy.Spec.Canary.Type
}

func (e *Engine) failCanary(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, credentialID string) (Result, error) {
	policy.Status.LastError = "canary verification failed"
	policy.Status.Phase = rotationv1alpha1.PhaseIdle
	e.setCondition(policy, rotationv1alpha1.ConditionReady, metav1.ConditionFalse, "CanaryFailed", "canary verification failed")
	e.event(policy, corev1.EventTypeWarning, "CanaryFailed", "new credential failed canary verification; target Secret was not updated")
	metrics.RotationsTotal.WithLabelValues("failure", string(policy.Spec.Provider.Type)).Inc()
	metrics.FailuresTotal.WithLabelValues(string(policy.Spec.Provider.Type), "canary").Inc()
	e.audit(policy, "canary", "failure", credentialID, "canary verification failed")
	if statusErr := e.patchStatus(ctx, policy); statusErr != nil {
		return Result{}, statusErr
	}
	_ = clearRotateNow(ctx, e.Client, policy)
	return Result{RequeueAfter: 15 * time.Second}, nil
}

func (e *Engine) failIdle(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, err error) (Result, error) {
	policy.Status.LastError = err.Error()
	policy.Status.Phase = rotationv1alpha1.PhaseIdle
	e.setCondition(policy, rotationv1alpha1.ConditionReady, metav1.ConditionFalse, "RotationFailed", err.Error())
	e.event(policy, corev1.EventTypeWarning, "RotationFailed", err.Error())
	metrics.RotationsTotal.WithLabelValues("failure", string(policy.Spec.Provider.Type)).Inc()
	metrics.FailuresTotal.WithLabelValues(string(policy.Spec.Provider.Type), "issue").Inc()
	e.audit(policy, "rotate", "failure", "", err.Error())
	if statusErr := e.patchStatus(ctx, policy); statusErr != nil {
		return Result{}, statusErr
	}
	return Result{RequeueAfter: 15 * time.Second}, nil
}

func (e *Engine) patchStatus(ctx context.Context, policy *rotationv1alpha1.RotationPolicy) error {
	key := client.ObjectKeyFromObject(policy)
	for range 5 {
		latest := &rotationv1alpha1.RotationPolicy{}
		if err := e.Client.Get(ctx, key, latest); err != nil {
			return err
		}
		latest.Status = policy.Status
		if err := e.Client.Status().Update(ctx, latest); err != nil {
			if apierrors.IsConflict(err) {
				continue
			}
			return err
		}
		policy.ResourceVersion = latest.ResourceVersion
		return nil
	}
	return fmt.Errorf("update status: conflict")
}

func (e *Engine) setCondition(policy *rotationv1alpha1.RotationPolicy, condType string, status metav1.ConditionStatus, reason, message string) {
	meta.SetStatusCondition(&policy.Status.Conditions, metav1.Condition{
		Type:               condType,
		Status:             status,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: policy.Generation,
	})
}

func (e *Engine) observeAges(policy *rotationv1alpha1.RotationPolicy, now time.Time) {
	if policy.Status.LastRotationTime == nil {
		return
	}
	age := now.Sub(policy.Status.LastRotationTime.Time).Seconds()
	if age < 0 {
		age = 0
	}
	metrics.CredentialAgeSeconds.WithLabelValues(policy.Namespace, policy.Name).Set(age)
	metrics.TimeSinceLastRotationSeconds.WithLabelValues(policy.Namespace, policy.Name).Set(age)
}

func (e *Engine) audit(policy *rotationv1alpha1.RotationPolicy, action, result, credentialID, message string) {
	if e.Audit == nil {
		return
	}
	e.Audit.Write(audit.Event{
		Time:         e.now(),
		RotationID:   policy.Status.LastRotationID,
		Namespace:    policy.Namespace,
		Policy:       policy.Name,
		Provider:     string(policy.Spec.Provider.Type),
		Action:       action,
		Result:       result,
		CredentialID: credentialID,
		Message:      message,
	})
}

func (e *Engine) event(policy *rotationv1alpha1.RotationPolicy, eventType, reason, message string) {
	if e.Recorder == nil {
		return
	}
	e.Recorder.Eventf(policy, nil, eventType, reason, reason, message)
}

func (e *Engine) eventOnce(policy *rotationv1alpha1.RotationPolicy, waitReason, eventType, reason, message string) {
	for _, cond := range policy.Status.Conditions {
		if cond.Type == rotationv1alpha1.ConditionRotating && cond.Reason == waitReason {
			return
		}
	}
	e.event(policy, eventType, reason, message)
}
