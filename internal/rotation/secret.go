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

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
	"github.com/jakekiernan/secret-rotator/internal/provider"
)

func secretKey(policy *rotationv1alpha1.RotationPolicy) types.NamespacedName {
	return types.NamespacedName{Namespace: policy.Namespace, Name: policy.Spec.TargetSecret.Name}
}

func getSecret(ctx context.Context, c client.Client, policy *rotationv1alpha1.RotationPolicy) (*corev1.Secret, error) {
	secret := &corev1.Secret{}
	err := c.Get(ctx, secretKey(policy), secret)
	if err != nil {
		return nil, err
	}
	return secret, nil
}

func targetSecretMissing(ctx context.Context, c client.Client, policy *rotationv1alpha1.RotationPolicy) (bool, error) {
	_, err := getSecret(ctx, c, policy)
	if apierrors.IsNotFound(err) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return false, nil
}

func currentCredentialID(secret *corev1.Secret) string {
	if secret == nil || secret.Annotations == nil {
		return ""
	}
	return secret.Annotations[rotationv1alpha1.AnnotationCredentialID]
}

func publishCredential(
	ctx context.Context,
	c client.Client,
	policy *rotationv1alpha1.RotationPolicy,
	cred *provider.Credential,
) (previousID string, bootstrap bool, err error) {
	secret, err := getSecret(ctx, c, policy)
	if apierrors.IsNotFound(err) {
		secret = &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: policy.Spec.TargetSecret.Name, Namespace: policy.Namespace},
			Type:       corev1.SecretTypeOpaque,
		}
		if err := controllerutil.SetControllerReference(policy, secret, c.Scheme()); err != nil {
			return "", false, fmt.Errorf("set secret owner: %w", err)
		}
		writeCurrent(secret, policy, cred)
		if err := c.Create(ctx, secret); err != nil {
			return "", false, fmt.Errorf("create target secret: %w", err)
		}
		return "", true, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("get target secret: %w", err)
	}

	userKey := policy.Spec.TargetSecret.UsernameKeyOrDefault()
	passKey := policy.Spec.TargetSecret.PasswordKeyOrDefault()
	hasCurrent := len(secret.Data[userKey]) > 0 && len(secret.Data[passKey]) > 0
	previousID = currentCredentialID(secret)

	original := secret.DeepCopy()
	if hasCurrent {
		if secret.Data == nil {
			secret.Data = map[string][]byte{}
		}
		secret.Data[policy.Spec.TargetSecret.PreviousUsernameKeyOrDefault()] = append([]byte(nil), secret.Data[userKey]...)
		secret.Data[policy.Spec.TargetSecret.PreviousPasswordKeyOrDefault()] = append([]byte(nil), secret.Data[passKey]...)
		if secret.Annotations == nil {
			secret.Annotations = map[string]string{}
		}
		if previousID != "" {
			secret.Annotations[rotationv1alpha1.AnnotationPreviousCredentialID] = previousID
		}
	}
	writeCurrent(secret, policy, cred)
	if err := c.Patch(ctx, secret, client.MergeFrom(original)); err != nil {
		return "", false, fmt.Errorf("update target secret: %w", err)
	}
	return previousID, !hasCurrent, nil
}

func writeCurrent(secret *corev1.Secret, policy *rotationv1alpha1.RotationPolicy, cred *provider.Credential) {
	if secret.Data == nil {
		secret.Data = map[string][]byte{}
	}
	if secret.Annotations == nil {
		secret.Annotations = map[string]string{}
	}
	secret.Data[policy.Spec.TargetSecret.UsernameKeyOrDefault()] = []byte(cred.Username)
	secret.Data[policy.Spec.TargetSecret.PasswordKeyOrDefault()] = []byte(cred.Password)
	secret.Annotations[rotationv1alpha1.AnnotationCredentialID] = cred.ID
}

func restorePrevious(ctx context.Context, c client.Client, policy *rotationv1alpha1.RotationPolicy) error {
	secret, err := getSecret(ctx, c, policy)
	if err != nil {
		return fmt.Errorf("get target secret for rollback: %w", err)
	}
	prevUser := secret.Data[policy.Spec.TargetSecret.PreviousUsernameKeyOrDefault()]
	prevPass := secret.Data[policy.Spec.TargetSecret.PreviousPasswordKeyOrDefault()]
	if len(prevUser) == 0 || len(prevPass) == 0 {
		// A retry after a successful restore must not report rollback failure.
		if policy.Status.PreviousCredentialID != "" && currentCredentialID(secret) == policy.Status.PreviousCredentialID {
			return nil
		}
		return fmt.Errorf("previous credential is not available for rollback")
	}
	original := secret.DeepCopy()
	secret.Data[policy.Spec.TargetSecret.UsernameKeyOrDefault()] = append([]byte(nil), prevUser...)
	secret.Data[policy.Spec.TargetSecret.PasswordKeyOrDefault()] = append([]byte(nil), prevPass...)
	delete(secret.Data, policy.Spec.TargetSecret.PreviousUsernameKeyOrDefault())
	delete(secret.Data, policy.Spec.TargetSecret.PreviousPasswordKeyOrDefault())
	if secret.Annotations == nil {
		secret.Annotations = map[string]string{}
	}
	if prevID := secret.Annotations[rotationv1alpha1.AnnotationPreviousCredentialID]; prevID != "" {
		secret.Annotations[rotationv1alpha1.AnnotationCredentialID] = prevID
	}
	delete(secret.Annotations, rotationv1alpha1.AnnotationPreviousCredentialID)
	if err := c.Patch(ctx, secret, client.MergeFrom(original)); err != nil {
		return fmt.Errorf("restore previous credential: %w", err)
	}
	return nil
}

func clearPrevious(ctx context.Context, c client.Client, policy *rotationv1alpha1.RotationPolicy) error {
	secret, err := getSecret(ctx, c, policy)
	if err != nil {
		return fmt.Errorf("get target secret: %w", err)
	}
	original := secret.DeepCopy()
	delete(secret.Data, policy.Spec.TargetSecret.PreviousUsernameKeyOrDefault())
	delete(secret.Data, policy.Spec.TargetSecret.PreviousPasswordKeyOrDefault())
	if secret.Annotations != nil {
		delete(secret.Annotations, rotationv1alpha1.AnnotationPreviousCredentialID)
	}
	if err := c.Patch(ctx, secret, client.MergeFrom(original)); err != nil {
		return fmt.Errorf("clear previous credential keys: %w", err)
	}
	return nil
}

func clearRotateNow(ctx context.Context, c client.Client, policy *rotationv1alpha1.RotationPolicy) error {
	key := client.ObjectKeyFromObject(policy)
	for range 5 {
		latest := &rotationv1alpha1.RotationPolicy{}
		if err := c.Get(ctx, key, latest); err != nil {
			return fmt.Errorf("get policy to clear rotate-now: %w", err)
		}
		if latest.Annotations[rotationv1alpha1.AnnotationRotateNow] != rotationv1alpha1.AnnotationEnabled {
			return nil
		}
		original := latest.DeepCopy()
		delete(latest.Annotations, rotationv1alpha1.AnnotationRotateNow)
		if err := c.Patch(ctx, latest, client.MergeFrom(original)); err != nil {
			if apierrors.IsConflict(err) {
				continue
			}
			return fmt.Errorf("clear rotate-now annotation: %w", err)
		}
		return nil
	}
	return fmt.Errorf("clear rotate-now annotation: conflict")
}
