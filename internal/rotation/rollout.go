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
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
)

// Rollout notifies a workload that credentials changed.
type Rollout struct {
	Client client.Client
}

// Apply mutates the referenced Deployment according to the policy strategy.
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

	deploy := &appsv1.Deployment{}
	key := types.NamespacedName{Namespace: policy.Namespace, Name: policy.Spec.Rollout.WorkloadRef.Name}
	if err := r.Client.Get(ctx, key, deploy); err != nil {
		return fmt.Errorf("workload is not readable")
	}

	original := deploy.DeepCopy()
	stamp := now.UTC().Format(time.RFC3339)
	switch strategy {
	case rotationv1alpha1.RolloutRollingRestart:
		if deploy.Spec.Template.Annotations == nil {
			deploy.Spec.Template.Annotations = map[string]string{}
		}
		deploy.Spec.Template.Annotations[rotationv1alpha1.AnnotationRestartedAt] = stamp
	case rotationv1alpha1.RolloutHotReload:
		ann := policy.Spec.Rollout.HotReloadAnnotation
		if ann == "" {
			ann = rotationv1alpha1.AnnotationRotatedAt
		}
		if deploy.Annotations == nil {
			deploy.Annotations = map[string]string{}
		}
		deploy.Annotations[ann] = stamp
	default:
		return fmt.Errorf("unsupported rollout strategy")
	}

	if err := r.Client.Patch(ctx, deploy, client.MergeFrom(original)); err != nil {
		return fmt.Errorf("failed to update workload")
	}
	return nil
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
	if policy.Spec.Rollout.WorkloadRef == nil {
		return false, fmt.Errorf("workloadRef is required")
	}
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
	return deploy.Status.UpdatedReplicas == desired &&
		deploy.Status.AvailableReplicas == desired &&
		deploy.Status.Replicas == desired, nil
}
