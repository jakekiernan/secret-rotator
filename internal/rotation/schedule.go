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
	"time"

	"github.com/robfig/cron/v3"

	rotationv1alpha1 "github.com/jakekiernan/secret-rotator/api/v1alpha1"
)

// NextRotation returns the next automatic rotation time after from.
func NextRotation(schedule rotationv1alpha1.ScheduleSpec, from time.Time) (time.Time, error) {
	if schedule.Interval != nil && schedule.Interval.Duration > 0 {
		return from.Add(schedule.Interval.Duration), nil
	}
	if schedule.Cron != "" {
		parsed, err := cron.ParseStandard(schedule.Cron)
		if err != nil {
			return time.Time{}, fmt.Errorf("invalid cron")
		}
		return parsed.Next(from.UTC()), nil
	}
	return time.Time{}, fmt.Errorf("schedule is empty")
}

// Due reports whether a rotation should start now.
func Due(policy *rotationv1alpha1.RotationPolicy, now time.Time) bool {
	if policy.Annotations[rotationv1alpha1.AnnotationRotateNow] == rotationv1alpha1.AnnotationEnabled {
		return true
	}
	if policy.Spec.Paused {
		return false
	}
	if policy.Status.LastRotationTime == nil {
		return true
	}
	next, err := NextRotation(policy.Spec.Schedule, policy.Status.LastRotationTime.Time)
	if err != nil {
		return false
	}
	return !now.Before(next)
}
