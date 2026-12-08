/*
Copyright 2026 The Radius Authors.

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

package reconciler

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"

	v1 "github.com/radius-project/radius/pkg/armrpc/api/v1"
	"github.com/radius-project/radius/pkg/authz"
	kubeauthz "github.com/radius-project/radius/pkg/authz/kubernetes"
	radappiov1alpha3 "github.com/radius-project/radius/pkg/controller/api/radapp.io/v1alpha3"
	"github.com/radius-project/radius/pkg/ucp/ucplog"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func (r *DeploymentTemplateReconciler) enforce() bool {
	return r.Authorization.Options.EffectiveMode() == authz.ModeEnforce
}

// newSourceDeploymentPut builds the deployment PUT for the template's current
// inputs. UCP compares the body with the inputs it loads from the live source,
// so both sides use the same normalization.
func newSourceDeploymentPut(owner *radappiov1alpha3.DeploymentTemplate, resourceID string) (*sourceDeploymentPut, error) {
	inputs, err := kubeauthz.NormalizeDeploymentInputs(owner.Spec)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(strings.ToLower(resourceID), strings.ToLower(inputs.Scope)+"/providers/") {
		return nil, fmt.Errorf("deployment %q is outside the template's scope", resourceID)
	}
	body, err := json.Marshal(inputs.Deployment)
	if err != nil {
		return nil, err
	}
	return &sourceDeploymentPut{resourceID: resourceID, body: body}, nil
}

func sourceOf(owner *radappiov1alpha3.DeploymentTemplate) kubeauthz.SourceIssueSource {
	return kubeauthz.SourceIssueSource{Namespace: owner.Namespace, Name: owner.Name, UID: string(owner.UID)}
}

// issueRecord requests a fresh record for exactly one PUT. Records are never
// reused: each dispatch attempt, including one after a revoked or failed
// record, issues a new one for the inputs it sends.
func (r *DeploymentTemplateReconciler) issueRecord(ctx context.Context, owner *radappiov1alpha3.DeploymentTemplate, resourceID string) (*sourceDeploymentPut, string, error) {
	if r.Authorization.Issuer == nil {
		return nil, "", &SourceIssueError{Code: v1.CodeAuthorizationUnavailable, Message: "UCP execution record issuance is not configured"}
	}
	if _, ok := r.ResourceDeploymentsClient.(rawDeploymentClient); !ok {
		return nil, "", &SourceIssueError{Code: v1.CodeAuthorizationUnavailable, Message: "the deployment client cannot send an exact approved request"}
	}
	put, err := newSourceDeploymentPut(owner, resourceID)
	if err != nil {
		return nil, "", unbindableInputs(err)
	}
	issued, err := r.Authorization.Issuer.IssueSource(ctx, put.issueRequest(sourceOf(owner)))
	if err != nil {
		return nil, "", err
	}
	if issued.RecordID == "" || issued.DryRun {
		return nil, "", &SourceIssueError{Code: v1.CodeAuthorizationUnavailable, Message: "UCP issued no execution record"}
	}
	setExecutionRecord(owner, metav1.ConditionTrue, reasonRecordIssued,
		fmt.Sprintf("UCP issued a single-use execution record for deployment %q.", resourceID))
	return put, issued.RecordID, nil
}

// unbindableInputs refuses template inputs no record can bind.
func unbindableInputs(err error) error {
	return &SourceIssueError{Status: 400, Code: v1.CodeAuthorizationFailed, Message: err.Error()}
}

// refuseRecord stops this attempt before any mutation. Denial, an inactive
// source and unavailability all retry with backoff on a new record; the
// finalizer and outputs are retained and nothing is deleted.
func (r *DeploymentTemplateReconciler) refuseRecord(ctx context.Context, owner *radappiov1alpha3.DeploymentTemplate, err error) (ctrl.Result, error) {
	reason := issueReason(err)
	setExecutionRecord(owner, metav1.ConditionFalse, reason,
		"Enforce stopped before resource changes: "+sanitizeFailureMessage(err))
	ucplog.FromContextOrDiscard(ctx).Info("Execution record refused.", authz.LogFieldMode, authz.ModeEnforce, authz.LogFieldCode, reason)
	return r.failCoordinator(ctx, owner, fmt.Errorf("execution record unavailable: %w", err))
}

// previewRecord asks UCP whether it would issue a record. DryRun reports the
// outcome and continues on the compatibility path either way.
func (r *DeploymentTemplateReconciler) previewRecord(ctx context.Context, owner *radappiov1alpha3.DeploymentTemplate, resourceID string) {
	if r.Authorization.Issuer == nil {
		return
	}
	put, err := newSourceDeploymentPut(owner, resourceID)
	if err == nil {
		request := put.issueRequest(sourceOf(owner))
		request.Preview = true
		_, err = r.Authorization.Issuer.IssueSource(ctx, request)
	}
	if err != nil {
		reason := issueReason(err)
		setExecutionRecord(owner, metav1.ConditionFalse, reason,
			"DryRun: Enforce would stop before resource changes: "+sanitizeFailureMessage(err))
		ucplog.FromContextOrDiscard(ctx).Info("DryRun: execution record would be refused.", authz.LogFieldMode, authz.ModeDryRun, authz.LogFieldCode, reason)
		return
	}
	setExecutionRecord(owner, metav1.ConditionTrue, reasonRecordPreview,
		"DryRun: UCP's issuance checks passed for this deployment; the compatibility path sends it without a record.")
}

// deleteUnavailable stops a per-output delete in Enforce. UCP deletes outputs
// only through the source deletion lifecycle; its output prune route
// (pruneOutputs) only reports them. The controller sends no DELETE of its own
// and the request retries with backoff.
func (r *DeploymentTemplateReconciler) deleteUnavailable(ctx context.Context, owner *radappiov1alpha3.DeploymentTemplate) (ctrl.Result, error) {
	if r.recordDeferredDeletes(owner, true) {
		if err := r.saveCoordinator(ctx, owner); err != nil {
			return ctrl.Result{}, err
		}
	}
	return ctrl.Result{}, authz.Apply(ctx, authz.ModeEnforce, authz.Decision{
		Code: v1.CodeAuthorizationUnavailable, Action: "controller/delete", Target: client.ObjectKeyFromObject(owner).String(),
	})
}

// pruneOutputs asks UCP which recorded outputs this live, up-to-date template
// no longer declares. UCP derives them from its own inventory and the
// template's latest successful deployment; status only reports. UCP deletes
// none of them yet, so outputs stay PendingDelete, and the template
// ReadyPendingCleanup, until UCP reports none left. Outputs UCP reports as
// shared stay listed, because another source still claims them.
func (r *DeploymentTemplateReconciler) pruneOutputs(ctx context.Context, owner *radappiov1alpha3.DeploymentTemplate) (ctrl.Result, error) {
	out, err := r.Authorization.Pruner.PruneSource(ctx, kubeauthz.SourcePruneRequest{Source: sourceOf(owner)})
	if err == nil && out.DryRun {
		err = &SourceIssueError{Code: v1.CodeAuthorizationUnavailable, Message: "UCP previewed the prune instead of running it"}
	}
	before := owner.Status.DeepCopy()
	owner.Status.Phrase = radappiov1alpha3.DeploymentTemplatePhraseReadyPendingCleanup
	owner.Status.ObservedGeneration = owner.Generation
	result, decision := ctrl.Result{RequeueAfter: r.deleteRetryDelay()}, error(nil)
	switch {
	case err != nil:
		reason := issueReason(err)
		setDeletionAuthorized(owner, metav1.ConditionFalse, reason,
			"Enforce retains outputs this template no longer declares: "+sanitizeFailureMessage(err))
		result, decision = ctrl.Result{}, authz.Apply(ctx, authz.ModeEnforce, authz.Decision{
			Code: reason, Action: "controller/delete", Target: client.ObjectKeyFromObject(owner).String(),
		})
	case out.Blocked != "":
		setDeletionAuthorized(owner, metav1.ConditionFalse, out.Blocked,
			"Enforce retains outputs this template no longer declares until UCP holds a completed, successful deployment of the template to prune against.")
	case !out.Pruned:
		message := fmt.Sprintf("Enforce retains %d output(s) this template no longer declares: UCP reports them but does not yet delete the outputs of a live template.",
			len(out.Deferred)+len(out.Pending))
		if len(out.Pending) != 0 {
			message += fmt.Sprintf(" UCP has create or delete work in flight for %d of them.", len(out.Pending))
		}
		setDeletionAuthorized(owner, metav1.ConditionFalse, v1.CodeAuthorizationUnavailable, message)
	default:
		shared := map[string]bool{}
		for _, id := range out.Shared {
			shared[outputIdentity(id)] = true
		}
		var dropped []string
		owner.Status.Coordinator.Outputs = slices.DeleteFunc(owner.Status.Coordinator.Outputs, func(output radappiov1alpha3.DeploymentOutputStatus) bool {
			drop := output.State == outputPendingDelete && !shared[outputIdentity(output.ID)]
			if drop {
				dropped = append(dropped, output.ID)
			}
			return drop
		})
		if len(dropped) != 0 {
			message := fmt.Sprintf("UCP records no output for this template that its latest deployment no longer declares. Status listed %d such output(s); any UCP did not record, such as outputs deployed before Enforce, are retained: %s",
				len(dropped), strings.Join(dropped, ", "))
			ucplog.FromContextOrDiscard(ctx).Info(message, authz.LogFieldMode, authz.ModeEnforce)
			if r.EventRecorder != nil {
				r.EventRecorder.Event(owner, corev1.EventTypeNormal, reasonOutputsRetained, message)
			}
		}
		if slices.ContainsFunc(owner.Status.Coordinator.Outputs, func(output radappiov1alpha3.DeploymentOutputStatus) bool {
			return output.State == outputPendingDelete
		}) {
			setDeletionAuthorized(owner, metav1.ConditionFalse, reasonOutputShared,
				"Enforce retains outputs this template no longer declares while another source still claims them: "+strings.Join(out.Shared, ", "))
		} else {
			owner.Status.Phrase = radappiov1alpha3.DeploymentTemplatePhraseReady
			meta.RemoveStatusCondition(&owner.Status.Conditions, deletionAuthorizedCondition)
			result = r.again()
		}
	}
	if !reflect.DeepEqual(before, &owner.Status) {
		if err := r.saveCoordinator(ctx, owner); err != nil {
			return ctrl.Result{}, err
		}
	}
	return result, decision
}

// recordDeferredDeletes reports whether Enforce is holding output deletions
// and returns true if the condition changed.
func (r *DeploymentTemplateReconciler) recordDeferredDeletes(owner *radappiov1alpha3.DeploymentTemplate, deferred bool) bool {
	if !deferred {
		return meta.RemoveStatusCondition(&owner.Status.Conditions, deletionAuthorizedCondition)
	}
	return meta.SetStatusCondition(&owner.Status.Conditions, metav1.Condition{
		Type: deletionAuthorizedCondition, Status: metav1.ConditionFalse, Reason: v1.CodeAuthorizationUnavailable,
		Message:            "Enforce retains outputs this template no longer declares: the controller sends no DELETE of its own, and UCP output pruning is not configured or has not run.",
		ObservedGeneration: owner.Generation,
	})
}

func setExecutionRecord(owner *radappiov1alpha3.DeploymentTemplate, status metav1.ConditionStatus, reason, message string) {
	meta.SetStatusCondition(&owner.Status.Conditions, metav1.Condition{
		Type: executionRecordCondition, Status: status, Reason: reason, Message: message, ObservedGeneration: owner.Generation,
	})
}
