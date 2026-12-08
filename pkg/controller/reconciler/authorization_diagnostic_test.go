// Copyright 2026 The Radius Authors.
// Licensed under the Apache License, Version 2.0.

package reconciler

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/radius-project/radius/pkg/authz"
	radappiov1alpha3 "github.com/radius-project/radius/pkg/controller/api/radapp.io/v1alpha3"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func TestC3DiagnosticWritesNeverBlockCompatibility(t *testing.T) {
	for _, mode := range []authz.Mode{authz.ModeOff, authz.ModeDryRun, authz.ModeEnforce} {
		for _, kind := range []string{"template", "orphan"} {
			t.Run(string(mode)+"/"+kind, func(t *testing.T) {
				template := makeDeploymentTemplate(client.ObjectKey{Namespace: "team-a", Name: "source"}, "{}", "{}", nil)
				child := makeDeploymentResource(client.ObjectKey{Namespace: "team-a", Name: "orphan"}, "/legacy")
				condition := metav1.Condition{Type: authorizationCondition, Status: metav1.ConditionFalse, Reason: "Stopped", LastTransitionTime: metav1.Now()}
				template.Status.Conditions, child.Status.Conditions = []metav1.Condition{condition}, []metav1.Condition{condition}
				child.Finalizers, child.DeletionTimestamp = []string{DeploymentResourceFinalizer}, new(metav1.Now())
				var object client.Object = template
				if kind == "orphan" {
					object = child
				}
				c := interceptor.NewClient(c3Client(t, object), interceptor.Funcs{
					SubResourceUpdate: func(context.Context, client.Client, string, client.Object, ...client.SubResourceUpdateOption) error {
						return errors.New("status update unavailable")
					},
				})
				if kind == "template" {
					err := authorizeReconcile(t.Context(), c, c3Authorization(t, mode), template)
					require.Equal(t, mode == authz.ModeEnforce, err != nil)
				} else {
					r := &DeploymentResourceReconciler{Client: c, APIReader: c, Authorization: c3Authorization(t, mode), EventRecorder: record.NewFakeRecorder(5)}
					_, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(child)})
					require.Equal(t, mode == authz.ModeEnforce, err != nil)
					err = c.Get(t.Context(), client.ObjectKeyFromObject(child), child)
					require.Equal(t, mode != authz.ModeEnforce, apierrors.IsNotFound(err), "only compatibility may retire the orphan")
				}
			})
		}
	}
}

func TestC3OffClearsOnlyOwnedDiagnostic(t *testing.T) {
	for _, kind := range []string{"template", "tracker"} {
		t.Run(kind, func(t *testing.T) {
			condition := metav1.Condition{Type: authorizationCondition, Status: metav1.ConditionFalse, Reason: "AuthorizationFailed", Message: "Enforce stopped", LastTransitionTime: metav1.NewTime(time.Now().Truncate(time.Second))}
			unrelated := condition
			unrelated.Type = "OtherController"
			template := makeDeploymentTemplate(client.ObjectKey{Namespace: "team-a", Name: "source"}, "{}", "{}", nil)
			template.Status.Conditions = []metav1.Condition{condition, unrelated}
			child := makeDeploymentResource(client.ObjectKey{Namespace: "team-a", Name: "tracker"}, "/legacy")
			child.Status.Conditions = []metav1.Condition{condition, unrelated}
			child.Status.Phrase, child.Status.Id = radappiov1alpha3.DeploymentResourcePhraseReady, child.Spec.Id
			c := c3Client(t, template, child)
			if kind == "template" {
				require.NoError(t, authorizeReconcile(t.Context(), c, c3Authorization(t, authz.ModeOff), template))
			} else {
				r := &DeploymentResourceReconciler{Client: c, Authorization: c3Authorization(t, authz.ModeOff)}
				_, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(child)})
				require.NoError(t, err)
			}
			var conditions []metav1.Condition
			if kind == "template" {
				require.NoError(t, c.Get(t.Context(), client.ObjectKeyFromObject(template), template))
				conditions = template.Status.Conditions
			} else {
				require.NoError(t, c.Get(t.Context(), client.ObjectKeyFromObject(child), child))
				conditions = child.Status.Conditions
			}
			require.Nil(t, meta.FindStatusCondition(conditions, authorizationCondition))
			require.Equal(t, &unrelated, meta.FindStatusCondition(conditions, unrelated.Type))
		})
	}
}
