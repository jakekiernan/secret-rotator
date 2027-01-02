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
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/robfig/cron/v3"
	appsv1 "k8s.io/api/apps/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation/field"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
	"github.com/jakekiernan/secret-rotator/internal/rotation"
)

const (
	defaultMinCronInterval = 5 * time.Minute
	defaultPodGrace        = 30 * time.Second
)

var rotationpolicylog = logf.Log.WithName("rotationpolicy-resource")

// Options configures admission checks that depend on cluster policy.
type Options struct {
	MinGracePeriod    time.Duration
	MinCronInterval   time.Duration
	AllowedNamespaces []string
}

// SetupRotationPolicyWebhookWithManager registers the webhook for RotationPolicy in the manager.
func SetupRotationPolicyWebhookWithManager(mgr ctrl.Manager, opts Options) error {
	if opts.MinCronInterval <= 0 {
		opts.MinCronInterval = defaultMinCronInterval
	}
	return ctrl.NewWebhookManagedBy(mgr, &rotationv1alpha1.RotationPolicy{}).
		WithValidator(&RotationPolicyValidator{
			Client:            mgr.GetClient(),
			MinGracePeriod:    opts.MinGracePeriod,
			MinCronInterval:   opts.MinCronInterval,
			AllowedNamespaces: opts.AllowedNamespaces,
		}).
		Complete()
}

// +kubebuilder:webhook:path=/validate-rotation-secret-rotator-io-v1alpha1-rotationpolicy,mutating=false,failurePolicy=fail,sideEffects=None,groups=rotation.secret-rotator.io,resources=rotationpolicies,verbs=create;update,versions=v1alpha1,name=vrotationpolicy-v1alpha1.kb.io,admissionReviewVersions=v1

// RotationPolicyValidator rejects RotationPolicy specs that would rotate unsafely.
//
// NOTE: The +kubebuilder:object:generate=false marker prevents controller-gen from generating DeepCopy methods,
// as this struct is used only for temporary operations and does not need to be deeply copied.
type RotationPolicyValidator struct {
	Client            client.Client
	MinGracePeriod    time.Duration
	MinCronInterval   time.Duration
	AllowedNamespaces []string
}

// ValidateCreate implements admission.Validator so a webhook will be registered for the type RotationPolicy.
func (v *RotationPolicyValidator) ValidateCreate(ctx context.Context, obj *rotationv1alpha1.RotationPolicy) (admission.Warnings, error) {
	rotationpolicylog.Info("Validating RotationPolicy create", "name", obj.GetName(), "namespace", obj.GetNamespace())
	return v.validate(ctx, obj)
}

// ValidateUpdate implements admission.Validator so a webhook will be registered for the type RotationPolicy.
func (v *RotationPolicyValidator) ValidateUpdate(ctx context.Context, _, newObj *rotationv1alpha1.RotationPolicy) (admission.Warnings, error) {
	rotationpolicylog.Info("Validating RotationPolicy update", "name", newObj.GetName(), "namespace", newObj.GetNamespace())
	return v.validate(ctx, newObj)
}

// ValidateDelete implements admission.Validator so a webhook will be registered for the type RotationPolicy.
func (v *RotationPolicyValidator) ValidateDelete(_ context.Context, _ *rotationv1alpha1.RotationPolicy) (admission.Warnings, error) {
	return nil, nil
}

func (v *RotationPolicyValidator) validate(ctx context.Context, policy *rotationv1alpha1.RotationPolicy) (admission.Warnings, error) {
	var warnings admission.Warnings
	if policy.Spec.DryRun {
		warnings = append(warnings, "dry-run is enabled; the controller will preview rotation without writing credentials")
	}

	var allErrs field.ErrorList
	if err := rotation.ValidateSpec(policy.Spec); err != nil {
		allErrs = append(allErrs, field.Invalid(field.NewPath("spec"), policy.Spec.Provider.Type, err.Error()))
	}
	allErrs = append(allErrs, v.validateNamespace(policy)...)
	allErrs = append(allErrs, v.validateCron(policy)...)
	graceErrs, err := v.validateGrace(ctx, policy)
	if err != nil {
		return warnings, err
	}
	allErrs = append(allErrs, graceErrs...)
	if len(allErrs) == 0 {
		return warnings, nil
	}
	return warnings, apierrors.NewInvalid(
		schema.GroupKind{Group: rotationv1alpha1.SchemeGroupVersion.Group, Kind: "RotationPolicy"},
		policy.Name,
		allErrs,
	)
}

func (v *RotationPolicyValidator) validateNamespace(policy *rotationv1alpha1.RotationPolicy) field.ErrorList {
	var errs field.ErrorList
	if ns := strings.TrimSpace(policy.Spec.TargetSecret.Namespace); ns != "" && ns != policy.Namespace {
		errs = append(errs, field.Invalid(
			field.NewPath("spec", "targetSecret", "namespace"),
			ns,
			"must match the RotationPolicy namespace",
		))
	}
	if len(v.AllowedNamespaces) == 0 || slices.Contains(v.AllowedNamespaces, policy.Namespace) {
		return errs
	}
	errs = append(errs, field.Forbidden(
		field.NewPath("metadata", "namespace"),
		"RotationPolicy namespace is not in the operator allow-list",
	))
	return errs
}

func (v *RotationPolicyValidator) validateCron(policy *rotationv1alpha1.RotationPolicy) field.ErrorList {
	expr := strings.TrimSpace(policy.Spec.Schedule.Cron)
	if expr == "" {
		return nil
	}
	parsed, err := cron.ParseStandard(expr)
	if err != nil {
		return field.ErrorList{field.Invalid(field.NewPath("spec", "schedule", "cron"), expr, "cron expression is invalid")}
	}
	minInterval := v.MinCronInterval
	if minInterval <= 0 {
		minInterval = defaultMinCronInterval
	}
	// Compare consecutive firings so a schedule cannot rotate faster than the configured floor.
	start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	first := parsed.Next(start)
	second := parsed.Next(first)
	if second.Sub(first) < minInterval {
		return field.ErrorList{field.Invalid(
			field.NewPath("spec", "schedule", "cron"),
			expr,
			fmt.Sprintf("cron interval must be at least %s", minInterval),
		)}
	}
	return nil
}

func (v *RotationPolicyValidator) validateGrace(ctx context.Context, policy *rotationv1alpha1.RotationPolicy) (field.ErrorList, error) {
	grace := policy.Spec.GracePeriod.Duration
	if v.MinGracePeriod > 0 && grace < v.MinGracePeriod {
		return field.ErrorList{field.Invalid(
			field.NewPath("spec", "gracePeriod"),
			policy.Spec.GracePeriod.Duration.String(),
			fmt.Sprintf("must be at least the configured minimum %s", v.MinGracePeriod),
		)}, nil
	}

	needed, err := v.workloadGrace(ctx, policy)
	if err != nil {
		return nil, err
	}
	if needed > 0 && grace < needed {
		return field.ErrorList{field.Invalid(
			field.NewPath("spec", "gracePeriod"),
			policy.Spec.GracePeriod.Duration.String(),
			fmt.Sprintf("must be at least the workload terminationGracePeriodSeconds (%s)", needed),
		)}, nil
	}
	return nil, nil
}

func (v *RotationPolicyValidator) workloadGrace(ctx context.Context, policy *rotationv1alpha1.RotationPolicy) (time.Duration, error) {
	if policy.Spec.Rollout.WorkloadRef == nil || policy.Spec.Rollout.WorkloadRef.Name == "" {
		return 0, nil
	}
	if v.Client == nil {
		return 0, nil
	}
	key := types.NamespacedName{Namespace: policy.Namespace, Name: policy.Spec.Rollout.WorkloadRef.Name}
	kind := policy.Spec.Rollout.WorkloadRef.Kind
	if kind == "" {
		kind = rotationv1alpha1.WorkloadDeployment
	}

	var grace *int64
	switch kind {
	case rotationv1alpha1.WorkloadStatefulSet:
		sts := &appsv1.StatefulSet{}
		if err := v.Client.Get(ctx, key, sts); err != nil {
			if apierrors.IsNotFound(err) {
				return 0, workloadNotFound(policy, key.Name)
			}
			return 0, err
		}
		grace = sts.Spec.Template.Spec.TerminationGracePeriodSeconds
	default:
		deploy := &appsv1.Deployment{}
		if err := v.Client.Get(ctx, key, deploy); err != nil {
			if apierrors.IsNotFound(err) {
				return 0, workloadNotFound(policy, key.Name)
			}
			return 0, err
		}
		grace = deploy.Spec.Template.Spec.TerminationGracePeriodSeconds
	}
	seconds := defaultPodGrace
	if grace != nil {
		seconds = time.Duration(*grace) * time.Second
	}
	return seconds, nil
}

func workloadNotFound(policy *rotationv1alpha1.RotationPolicy, name string) error {
	return apierrors.NewInvalid(
		schema.GroupKind{Group: rotationv1alpha1.SchemeGroupVersion.Group, Kind: "RotationPolicy"},
		policy.Name,
		field.ErrorList{field.Invalid(field.NewPath("spec", "rollout", "workloadRef", "name"), name, "workload was not found")},
	)
}
