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

package controller

import (
	"context"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/recorder"

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
	"github.com/jakekiernan/secret-rotator/internal/audit"
	"github.com/jakekiernan/secret-rotator/internal/provider"
	"github.com/jakekiernan/secret-rotator/internal/rotation"
)

const policyFinalizer = "rotation.secret-rotator.io/finalizer"

// RotationPolicyReconciler reconciles a RotationPolicy object.
type RotationPolicyReconciler struct {
	client.Client
	Scheme    *runtime.Scheme
	Recorder  recorder.EventRecorder
	Providers provider.Registry
	Engine    *rotation.Engine
	Audit     *audit.Logger
}

// +kubebuilder:rbac:groups=rotation.secret-rotator.io,resources=rotationpolicies,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=rotation.secret-rotator.io,resources=rotationpolicies/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=rotation.secret-rotator.io,resources=rotationpolicies/finalizers,verbs=update
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch;create;update;patch
// +kubebuilder:rbac:groups=apps,resources=deployments,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=apps,resources=statefulsets,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=policy,resources=poddisruptionbudgets,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch

// Reconcile moves the RotationPolicy toward the desired rotation state.
func (r *RotationPolicyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := logf.FromContext(ctx)

	policy := &rotationv1alpha1.RotationPolicy{}
	if err := r.Get(ctx, req.NamespacedName, policy); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	if !policy.DeletionTimestamp.IsZero() {
		if controllerutil.ContainsFinalizer(policy, policyFinalizer) {
			controllerutil.RemoveFinalizer(policy, policyFinalizer)
			if err := r.Update(ctx, policy); err != nil {
				return ctrl.Result{}, err
			}
		}
		return ctrl.Result{}, nil
	}

	if !controllerutil.ContainsFinalizer(policy, policyFinalizer) {
		controllerutil.AddFinalizer(policy, policyFinalizer)
		if err := r.Update(ctx, policy); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: time.Millisecond}, nil
	}

	engine := r.Engine
	if engine == nil {
		engine = &rotation.Engine{
			Client:    r.Client,
			Providers: r.Providers,
			Recorder:  r.Recorder,
			Audit:     r.Audit,
		}
	}

	result, err := engine.Reconcile(ctx, policy)
	if err != nil {
		logger.Error(err, "rotation reconcile failed")
		return ctrl.Result{}, err
	}
	if result.RequeueAfter > 0 {
		return ctrl.Result{RequeueAfter: result.RequeueAfter}, nil
	}
	return ctrl.Result{RequeueAfter: 2 * time.Second}, nil
}

// SetupWithManager sets up the controller with the Manager.
func (r *RotationPolicyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if r.Recorder == nil {
		r.Recorder = mgr.GetEventRecorder("secret-rotator")
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&rotationv1alpha1.RotationPolicy{}).
		Watches(&appsv1.Deployment{}, handler.EnqueueRequestsFromMapFunc(r.mapWorkload)).
		Watches(&appsv1.StatefulSet{}, handler.EnqueueRequestsFromMapFunc(r.mapWorkload)).
		Named("rotationpolicy").
		Complete(r)
}

func (r *RotationPolicyReconciler) mapWorkload(ctx context.Context, obj client.Object) []reconcile.Request {
	var policies rotationv1alpha1.RotationPolicyList
	if err := r.List(ctx, &policies, client.InNamespace(obj.GetNamespace())); err != nil {
		return nil
	}
	var reqs []reconcile.Request
	for i := range policies.Items {
		policy := &policies.Items[i]
		ref := policy.Spec.Rollout.WorkloadRef
		if ref == nil || ref.Name != obj.GetName() {
			continue
		}
		kind := ref.Kind
		if kind == "" {
			kind = rotationv1alpha1.WorkloadDeployment
		}
		switch obj.(type) {
		case *appsv1.Deployment:
			if kind != rotationv1alpha1.WorkloadDeployment {
				continue
			}
		case *appsv1.StatefulSet:
			if kind != rotationv1alpha1.WorkloadStatefulSet {
				continue
			}
		}
		reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(policy)})
	}
	return reqs
}
