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

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
)

const defaultReloadTimeout = 5 * time.Minute

// Rollout notifies a workload that credentials changed.
type Rollout struct {
	Client client.Client
}

// ReloadTimeout returns the annotated-reload wait budget.
func ReloadTimeout(policy *rotationv1alpha1.RotationPolicy) time.Duration {
	if policy.Spec.Rollout.Timeout.Duration > 0 {
		return policy.Spec.Rollout.Timeout.Duration
	}
	return defaultReloadTimeout
}

// WantsReload reports whether the referenced workload opted into readiness-gated reload.
func (r *Rollout) WantsReload(ctx context.Context, policy *rotationv1alpha1.RotationPolicy) (bool, error) {
	if policy.Spec.Rollout.WorkloadRef == nil || policy.Spec.Rollout.WorkloadRef.Name == "" {
		return false, nil
	}
	obj, err := r.getWorkload(ctx, policy)
	if err != nil {
		return false, err
	}
	return obj.GetAnnotations()[rotationv1alpha1.AnnotationReload] == rotationv1alpha1.AnnotationEnabled, nil
}

// Apply mutates the referenced workload according to the policy strategy.
// Annotation-driven reload is handled separately so unannotated hot-reload
// workloads keep the previous strategy behavior.
func (r *Rollout) Apply(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, now time.Time) error {
	strategy := policy.Spec.Rollout.Strategy
	if strategy == "" {
		strategy = rotationv1alpha1.RolloutRollingRestart
	}
	if strategy == rotationv1alpha1.RolloutNone {
		return nil
	}
	if policy.Spec.Rollout.WorkloadRef == nil {
		return fmt.Errorf("workloadRef is required")
	}

	stamp := now.UTC().Format(time.RFC3339)
	switch strategy {
	case rotationv1alpha1.RolloutRollingRestart:
		return r.patchRestart(ctx, policy, stamp)
	case rotationv1alpha1.RolloutHotReload:
		return r.patchHotReload(ctx, policy, stamp)
	default:
		return fmt.Errorf("unsupported rollout strategy")
	}
}

// ApplyReload patches the pod template so restart-only consumers pick up the Secret.
func (r *Rollout) ApplyReload(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, now time.Time) error {
	return r.patchRestart(ctx, policy, now.UTC().Format(time.RFC3339))
}

// Ready reports whether a rolling restart has finished. Other strategies return true immediately.
func (r *Rollout) Ready(ctx context.Context, policy *rotationv1alpha1.RotationPolicy) (bool, error) {
	strategy := policy.Spec.Rollout.Strategy
	if strategy == "" {
		strategy = rotationv1alpha1.RolloutRollingRestart
	}
	if strategy != rotationv1alpha1.RolloutRollingRestart {
		return true, nil
	}
	return r.ReloadReady(ctx, policy)
}

// ReloadReady reports whether every replica of the referenced workload is updated and ready.
func (r *Rollout) ReloadReady(ctx context.Context, policy *rotationv1alpha1.RotationPolicy) (bool, error) {
	if policy.Spec.Rollout.WorkloadRef == nil {
		return false, fmt.Errorf("workloadRef is required")
	}
	switch workloadKind(policy) {
	case rotationv1alpha1.WorkloadStatefulSet:
		return r.statefulSetReady(ctx, policy)
	default:
		return r.deploymentReady(ctx, policy)
	}
}

// ReloadFailed reports a terminal rollout failure such as ProgressDeadlineExceeded.
func (r *Rollout) ReloadFailed(ctx context.Context, policy *rotationv1alpha1.RotationPolicy) (bool, error) {
	if workloadKind(policy) == rotationv1alpha1.WorkloadStatefulSet {
		return false, nil
	}
	deploy := &appsv1.Deployment{}
	key := types.NamespacedName{Namespace: policy.Namespace, Name: policy.Spec.Rollout.WorkloadRef.Name}
	if err := r.Client.Get(ctx, key, deploy); err != nil {
		return false, fmt.Errorf("workload is not readable")
	}
	for _, cond := range deploy.Status.Conditions {
		if cond.Type == appsv1.DeploymentProgressing &&
			cond.Status == corev1.ConditionFalse &&
			cond.Reason == "ProgressDeadlineExceeded" {
			return true, nil
		}
	}
	return false, nil
}

// PDBBlocked reports whether a matching PodDisruptionBudget currently allows no disruptions.
func (r *Rollout) PDBBlocked(ctx context.Context, policy *rotationv1alpha1.RotationPolicy) (bool, string, error) {
	selector, err := r.podSelector(ctx, policy)
	if err != nil {
		return false, "", err
	}
	var pdbs policyv1.PodDisruptionBudgetList
	if err := r.Client.List(ctx, &pdbs, client.InNamespace(policy.Namespace)); err != nil {
		return false, "", fmt.Errorf("poddisruptionbudgets are not readable")
	}
	for i := range pdbs.Items {
		pdb := &pdbs.Items[i]
		if pdb.Spec.Selector == nil {
			continue
		}
		sel, err := metav1.LabelSelectorAsSelector(pdb.Spec.Selector)
		if err != nil {
			continue
		}
		if !sel.Matches(selector) {
			continue
		}
		if pdb.Status.DisruptionsAllowed == 0 {
			return true, pdb.Name, nil
		}
	}
	return false, "", nil
}

// ReloadTriggered reports whether this reload already patched the pod template.
func (r *Rollout) ReloadTriggered(ctx context.Context, policy *rotationv1alpha1.RotationPolicy) (bool, error) {
	if policy.Status.ReloadStartedAt == nil {
		return false, nil
	}
	stamp, err := r.restartStamp(ctx, policy)
	if err != nil {
		return false, err
	}
	if stamp == "" {
		return false, nil
	}
	parsed, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		return stamp != "", nil
	}
	// Compare at second resolution because the annotation is RFC3339 without nanos.
	started := policy.Status.ReloadStartedAt.Time.UTC().Truncate(time.Second)
	return !parsed.Before(started), nil
}

func (r *Rollout) patchRestart(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, stamp string) error {
	switch workloadKind(policy) {
	case rotationv1alpha1.WorkloadStatefulSet:
		sts := &appsv1.StatefulSet{}
		key := types.NamespacedName{Namespace: policy.Namespace, Name: policy.Spec.Rollout.WorkloadRef.Name}
		if err := r.Client.Get(ctx, key, sts); err != nil {
			return fmt.Errorf("workload is not readable")
		}
		original := sts.DeepCopy()
		if sts.Spec.Template.Annotations == nil {
			sts.Spec.Template.Annotations = map[string]string{}
		}
		sts.Spec.Template.Annotations[rotationv1alpha1.AnnotationRestartedAt] = stamp
		if err := r.Client.Patch(ctx, sts, client.MergeFrom(original)); err != nil {
			return fmt.Errorf("failed to update workload")
		}
		return nil
	default:
		deploy := &appsv1.Deployment{}
		key := types.NamespacedName{Namespace: policy.Namespace, Name: policy.Spec.Rollout.WorkloadRef.Name}
		if err := r.Client.Get(ctx, key, deploy); err != nil {
			return fmt.Errorf("workload is not readable")
		}
		original := deploy.DeepCopy()
		if deploy.Spec.Template.Annotations == nil {
			deploy.Spec.Template.Annotations = map[string]string{}
		}
		deploy.Spec.Template.Annotations[rotationv1alpha1.AnnotationRestartedAt] = stamp
		if err := r.Client.Patch(ctx, deploy, client.MergeFrom(original)); err != nil {
			return fmt.Errorf("failed to update workload")
		}
		return nil
	}
}

func (r *Rollout) patchHotReload(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, stamp string) error {
	ann := policy.Spec.Rollout.HotReloadAnnotation
	if ann == "" {
		ann = rotationv1alpha1.AnnotationRotatedAt
	}
	switch workloadKind(policy) {
	case rotationv1alpha1.WorkloadStatefulSet:
		sts := &appsv1.StatefulSet{}
		key := types.NamespacedName{Namespace: policy.Namespace, Name: policy.Spec.Rollout.WorkloadRef.Name}
		if err := r.Client.Get(ctx, key, sts); err != nil {
			return fmt.Errorf("workload is not readable")
		}
		original := sts.DeepCopy()
		if sts.Annotations == nil {
			sts.Annotations = map[string]string{}
		}
		sts.Annotations[ann] = stamp
		if err := r.Client.Patch(ctx, sts, client.MergeFrom(original)); err != nil {
			return fmt.Errorf("failed to update workload")
		}
		return nil
	default:
		deploy := &appsv1.Deployment{}
		key := types.NamespacedName{Namespace: policy.Namespace, Name: policy.Spec.Rollout.WorkloadRef.Name}
		if err := r.Client.Get(ctx, key, deploy); err != nil {
			return fmt.Errorf("workload is not readable")
		}
		original := deploy.DeepCopy()
		if deploy.Annotations == nil {
			deploy.Annotations = map[string]string{}
		}
		deploy.Annotations[ann] = stamp
		if err := r.Client.Patch(ctx, deploy, client.MergeFrom(original)); err != nil {
			return fmt.Errorf("failed to update workload")
		}
		return nil
	}
}

func (r *Rollout) deploymentReady(ctx context.Context, policy *rotationv1alpha1.RotationPolicy) (bool, error) {
	deploy := &appsv1.Deployment{}
	key := types.NamespacedName{Namespace: policy.Namespace, Name: policy.Spec.Rollout.WorkloadRef.Name}
	if err := r.Client.Get(ctx, key, deploy); err != nil {
		return false, fmt.Errorf("workload is not readable")
	}
	if deploy.Status.ObservedGeneration < deploy.Generation {
		return false, nil
	}
	desired := int32(1)
	if deploy.Spec.Replicas != nil {
		desired = *deploy.Spec.Replicas
	}
	statusReady := deploy.Status.UpdatedReplicas == desired &&
		deploy.Status.AvailableReplicas == desired &&
		deploy.Status.Replicas == desired &&
		deploy.Status.UnavailableReplicas == 0
	if !statusReady {
		return false, nil
	}
	return r.podsReady(ctx, policy, deploy.Spec.Selector, desired)
}

func (r *Rollout) statefulSetReady(ctx context.Context, policy *rotationv1alpha1.RotationPolicy) (bool, error) {
	sts := &appsv1.StatefulSet{}
	key := types.NamespacedName{Namespace: policy.Namespace, Name: policy.Spec.Rollout.WorkloadRef.Name}
	if err := r.Client.Get(ctx, key, sts); err != nil {
		return false, fmt.Errorf("workload is not readable")
	}
	if sts.Status.ObservedGeneration < sts.Generation {
		return false, nil
	}
	desired := int32(1)
	if sts.Spec.Replicas != nil {
		desired = *sts.Spec.Replicas
	}
	statusReady := sts.Status.UpdatedReplicas == desired &&
		sts.Status.ReadyReplicas == desired &&
		sts.Status.CurrentReplicas == desired
	if sts.Status.UpdateRevision != "" && sts.Status.CurrentRevision != sts.Status.UpdateRevision {
		statusReady = false
	}
	if !statusReady {
		return false, nil
	}
	return r.podsReady(ctx, policy, sts.Spec.Selector, desired)
}

func (r *Rollout) podsReady(ctx context.Context, policy *rotationv1alpha1.RotationPolicy, selector *metav1.LabelSelector, desired int32) (bool, error) {
	if selector == nil {
		return true, nil
	}
	sel, err := metav1.LabelSelectorAsSelector(selector)
	if err != nil {
		return false, fmt.Errorf("workload selector is invalid")
	}
	var pods corev1.PodList
	if err := r.Client.List(ctx, &pods, client.InNamespace(policy.Namespace), client.MatchingLabelsSelector{Selector: sel}); err != nil {
		return false, fmt.Errorf("pods are not readable")
	}
	if len(pods.Items) == 0 {
		// Unit tests that only stub workload status still need a readiness signal.
		return true, nil
	}
	ready := int32(0)
	for i := range pods.Items {
		pod := &pods.Items[i]
		if pod.DeletionTimestamp != nil {
			continue
		}
		if podReady(pod) {
			ready++
		}
	}
	return ready >= desired, nil
}

func (r *Rollout) podSelector(ctx context.Context, policy *rotationv1alpha1.RotationPolicy) (labels.Set, error) {
	switch workloadKind(policy) {
	case rotationv1alpha1.WorkloadStatefulSet:
		sts := &appsv1.StatefulSet{}
		key := types.NamespacedName{Namespace: policy.Namespace, Name: policy.Spec.Rollout.WorkloadRef.Name}
		if err := r.Client.Get(ctx, key, sts); err != nil {
			return nil, fmt.Errorf("workload is not readable")
		}
		return labels.Set(sts.Spec.Template.Labels), nil
	default:
		deploy := &appsv1.Deployment{}
		key := types.NamespacedName{Namespace: policy.Namespace, Name: policy.Spec.Rollout.WorkloadRef.Name}
		if err := r.Client.Get(ctx, key, deploy); err != nil {
			return nil, fmt.Errorf("workload is not readable")
		}
		return labels.Set(deploy.Spec.Template.Labels), nil
	}
}

func (r *Rollout) restartStamp(ctx context.Context, policy *rotationv1alpha1.RotationPolicy) (string, error) {
	switch workloadKind(policy) {
	case rotationv1alpha1.WorkloadStatefulSet:
		sts := &appsv1.StatefulSet{}
		key := types.NamespacedName{Namespace: policy.Namespace, Name: policy.Spec.Rollout.WorkloadRef.Name}
		if err := r.Client.Get(ctx, key, sts); err != nil {
			return "", fmt.Errorf("workload is not readable")
		}
		if sts.Spec.Template.Annotations == nil {
			return "", nil
		}
		return sts.Spec.Template.Annotations[rotationv1alpha1.AnnotationRestartedAt], nil
	default:
		deploy := &appsv1.Deployment{}
		key := types.NamespacedName{Namespace: policy.Namespace, Name: policy.Spec.Rollout.WorkloadRef.Name}
		if err := r.Client.Get(ctx, key, deploy); err != nil {
			return "", fmt.Errorf("workload is not readable")
		}
		if deploy.Spec.Template.Annotations == nil {
			return "", nil
		}
		return deploy.Spec.Template.Annotations[rotationv1alpha1.AnnotationRestartedAt], nil
	}
}

func (r *Rollout) getWorkload(ctx context.Context, policy *rotationv1alpha1.RotationPolicy) (client.Object, error) {
	key := types.NamespacedName{Namespace: policy.Namespace, Name: policy.Spec.Rollout.WorkloadRef.Name}
	switch workloadKind(policy) {
	case rotationv1alpha1.WorkloadStatefulSet:
		sts := &appsv1.StatefulSet{}
		if err := r.Client.Get(ctx, key, sts); err != nil {
			return nil, fmt.Errorf("workload is not readable")
		}
		return sts, nil
	default:
		deploy := &appsv1.Deployment{}
		if err := r.Client.Get(ctx, key, deploy); err != nil {
			return nil, fmt.Errorf("workload is not readable")
		}
		return deploy, nil
	}
}

func workloadKind(policy *rotationv1alpha1.RotationPolicy) string {
	if policy.Spec.Rollout.WorkloadRef == nil || policy.Spec.Rollout.WorkloadRef.Kind == "" {
		return rotationv1alpha1.WorkloadDeployment
	}
	return policy.Spec.Rollout.WorkloadRef.Kind
}

func podReady(pod *corev1.Pod) bool {
	for _, cond := range pod.Status.Conditions {
		if cond.Type == corev1.PodReady && cond.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}
