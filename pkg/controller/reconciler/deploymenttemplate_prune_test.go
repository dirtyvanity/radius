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
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	v1 "github.com/radius-project/radius/pkg/armrpc/api/v1"
	"github.com/radius-project/radius/pkg/authz"
	kubeauthz "github.com/radius-project/radius/pkg/authz/kubernetes"
	radappiov1alpha3 "github.com/radius-project/radius/pkg/controller/api/radapp.io/v1alpha3"
	sdkclients "github.com/radius-project/radius/pkg/sdk/clients"
)

type c10Pruner struct {
	requests []kubeauthz.SourcePruneRequest
	out      kubeauthz.SourcePruneResponse
	err      error
}

// c10Deletes records the compatibility path's DELETE and stops it there.
type c10Deletes struct {
	c6Deployments
	deleted []string
}

func (d *c10Deletes) Delete(_ context.Context, resourceID, _ string) (sdkclients.Poller[sdkclients.ClientDeleteResponse], error) {
	d.deleted = append(d.deleted, resourceID)
	return nil, errors.New("stop after dispatch")
}

func (p *c10Pruner) PruneSource(_ context.Context, request kubeauthz.SourcePruneRequest) (kubeauthz.SourcePruneResponse, error) {
	p.requests = append(p.requests, request)
	return p.out, p.err
}

// TestC10EnforcePrunesUndeclaredOutputs asks UCP for the outputs a live,
// up-to-date template no longer declares. Status only names the source; the
// outputs leave status, and the template becomes Ready, only on UCP's Pruned
// report. Every other answer, including outputs UCP defers deleting, keeps
// them PendingDelete with the finalizer.
func TestC10EnforcePrunesUndeclaredOutputs(t *testing.T) {
	stale := c3Group + "/providers/Applications.Core/containers/old"
	shared := c3Group + "/providers/Applications.Core/containers/shared"
	current := c3Group + "/providers/Applications.Core/containers/web"
	for _, tc := range []struct {
		name      string
		out       kubeauthz.SourcePruneResponse
		err       error
		outputs   []string
		phrase    radappiov1alpha3.DeploymentTemplatePhrase
		condition metav1.ConditionStatus
		reason    string
		message   string
		denied    string
	}{
		{name: "pruned", out: kubeauthz.SourcePruneResponse{Pruned: true}, outputs: []string{current}, phrase: radappiov1alpha3.DeploymentTemplatePhraseReady},
		{name: "deferred", out: kubeauthz.SourcePruneResponse{Deferred: []string{stale}}, outputs: []string{stale, shared, current},
			phrase: radappiov1alpha3.DeploymentTemplatePhraseReadyPendingCleanup, condition: metav1.ConditionFalse, reason: v1.CodeAuthorizationUnavailable,
			message: "Enforce retains 1 output(s) this template no longer declares: UCP reports them but does not yet delete the outputs of a live template."},
		{name: "deferred and pending", out: kubeauthz.SourcePruneResponse{Deferred: []string{stale}, Pending: []string{shared}}, outputs: []string{stale, shared, current},
			phrase: radappiov1alpha3.DeploymentTemplatePhraseReadyPendingCleanup, condition: metav1.ConditionFalse, reason: v1.CodeAuthorizationUnavailable,
			message: "Enforce retains 2 output(s) this template no longer declares: UCP reports them but does not yet delete the outputs of a live template. UCP has create or delete work in flight for 1 of them."},
		{name: "shared", out: kubeauthz.SourcePruneResponse{Pruned: true, Shared: []string{shared}}, outputs: []string{shared, current},
			phrase: radappiov1alpha3.DeploymentTemplatePhraseReadyPendingCleanup, condition: metav1.ConditionFalse, reason: reasonOutputShared},
		{name: "deployment in progress", out: kubeauthz.SourcePruneResponse{Blocked: kubeauthz.PruneDeploymentInProgress}, outputs: []string{stale, shared, current},
			phrase: radappiov1alpha3.DeploymentTemplatePhraseReadyPendingCleanup, condition: metav1.ConditionFalse, reason: kubeauthz.PruneDeploymentInProgress},
		{name: "failed deployment", out: kubeauthz.SourcePruneResponse{Blocked: kubeauthz.PruneDeploymentNotSucceeded}, outputs: []string{stale, shared, current},
			phrase: radappiov1alpha3.DeploymentTemplatePhraseReadyPendingCleanup, condition: metav1.ConditionFalse, reason: kubeauthz.PruneDeploymentNotSucceeded},
		{name: "ucp unavailable", err: &SourceIssueError{Status: http.StatusServiceUnavailable, Code: v1.CodeAuthorizationUnavailable}, outputs: []string{stale, shared, current},
			phrase: radappiov1alpha3.DeploymentTemplatePhraseReadyPendingCleanup, condition: metav1.ConditionFalse, reason: v1.CodeAuthorizationUnavailable, denied: v1.CodeAuthorizationUnavailable},
		{name: "unmapped namespace", err: &SourceIssueError{Status: http.StatusForbidden, Code: v1.CodeAuthorizationFailed}, outputs: []string{stale, shared, current},
			phrase: radappiov1alpha3.DeploymentTemplatePhraseReadyPendingCleanup, condition: metav1.ConditionFalse, reason: v1.CodeAuthorizationFailed, denied: v1.CodeAuthorizationFailed},
		{name: "transport error", err: errors.New("dial tcp: refused"), outputs: []string{stale, shared, current},
			phrase: radappiov1alpha3.DeploymentTemplatePhraseReadyPendingCleanup, condition: metav1.ConditionFalse, reason: v1.CodeAuthorizationUnavailable, denied: v1.CodeAuthorizationUnavailable},
		{name: "preview answer", out: kubeauthz.SourcePruneResponse{DryRun: true, Pruned: true}, outputs: []string{stale, shared, current},
			phrase: radappiov1alpha3.DeploymentTemplatePhraseReadyPendingCleanup, condition: metav1.ConditionFalse, reason: v1.CodeAuthorizationUnavailable, denied: v1.CodeAuthorizationUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pruner := &c10Pruner{out: tc.out, err: tc.err}
			r, template, _ := c6Fixture(t, authz.ModeEnforce, c3Group, &c6Issuer{respond: issued("record")}, &c6Deployments{})
			r.Authorization.Pruner = pruner
			c6Seed(t, r, template, &radappiov1alpha3.DeploymentCoordinatorStatus{
				Phase: coordinatorIdle, Outputs: []radappiov1alpha3.DeploymentOutputStatus{
					{ID: stale, State: outputPendingDelete}, {ID: shared, State: outputPendingDelete}, {ID: current, State: outputCurrent},
				},
			}, nil)

			_, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(template)})
			if tc.denied != "" {
				var denied *authz.DeniedError
				require.ErrorAs(t, err, &denied)
				require.Equal(t, tc.denied, denied.Code)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, []kubeauthz.SourcePruneRequest{{Source: kubeauthz.SourceIssueSource{Namespace: "team-a", Name: "template", UID: c3UID}}}, pruner.requests,
				"the request names only the source")
			live := c6Current(t, r, template)
			var ids []string
			for _, output := range live.Status.Coordinator.Outputs {
				ids = append(ids, output.ID)
			}
			require.Equal(t, tc.outputs, ids)
			require.Equal(t, tc.phrase, live.Status.Phrase)
			require.Contains(t, live.Finalizers, DeploymentTemplateFinalizer)
			condition := meta.FindStatusCondition(live.Status.Conditions, deletionAuthorizedCondition)
			if tc.reason == "" {
				require.Nil(t, condition)
				return
			}
			require.NotNil(t, condition)
			require.Equal(t, tc.condition, condition.Status)
			require.Equal(t, tc.reason, condition.Reason)
			if tc.message != "" {
				require.Equal(t, tc.message, condition.Message)
			}
		})
	}
}

// TestC10PruneStatusWriteFails keeps the outputs PendingDelete when the Ready
// status that follows UCP's Pruned report cannot be written.
func TestC10PruneStatusWriteFails(t *testing.T) {
	stale := c3Group + "/providers/Applications.Core/containers/old"
	pruner := &c10Pruner{out: kubeauthz.SourcePruneResponse{Pruned: true}}
	r, template, _ := c6Fixture(t, authz.ModeEnforce, c3Group, &c6Issuer{respond: issued("record")}, &c6Deployments{})
	r.Authorization.Pruner = pruner
	c6Seed(t, r, template, &radappiov1alpha3.DeploymentCoordinatorStatus{
		Phase: coordinatorIdle, Outputs: []radappiov1alpha3.DeploymentOutputStatus{{ID: stale, State: outputPendingDelete}},
	}, nil)
	written := errors.New("status write failed")
	r.Client = interceptor.NewClient(r.Client.(client.WithWatch), interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			if obj.(*radappiov1alpha3.DeploymentTemplate).Status.Phrase == radappiov1alpha3.DeploymentTemplatePhraseReady {
				return written
			}
			return c.SubResource(sub).Update(ctx, obj, opts...)
		},
	})

	_, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(template)})
	require.ErrorIs(t, err, written)
	require.Len(t, pruner.requests, 1)
	live := c6Current(t, r, template)
	require.Equal(t, []radappiov1alpha3.DeploymentOutputStatus{{ID: stale, State: outputPendingDelete}}, live.Status.Coordinator.Outputs)
	require.Contains(t, live.Finalizers, DeploymentTemplateFinalizer)
}

// TestC10PruneOnlyInEnforce keeps Off and DryRun on the compatibility delete
// path: a configured pruner is never called there.
func TestC10PruneOnlyInEnforce(t *testing.T) {
	output := c3Group + "/providers/Applications.Core/containers/old"
	for _, mode := range []authz.Mode{authz.ModeOff, authz.ModeDryRun} {
		t.Run(string(mode), func(t *testing.T) {
			pruner := &c10Pruner{out: kubeauthz.SourcePruneResponse{Pruned: true}}
			deployments := &c10Deletes{}
			r, template, _ := c6Fixture(t, mode, c3Group, &c6Issuer{respond: issued("record")}, deployments)
			r.Authorization.Pruner = pruner
			c6Seed(t, r, template, &radappiov1alpha3.DeploymentCoordinatorStatus{
				Phase: coordinatorIdle, Outputs: []radappiov1alpha3.DeploymentOutputStatus{{ID: output, State: outputPendingDelete}},
			}, nil)

			_, _ = r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(template)})
			require.Empty(t, pruner.requests)
			live := c6Current(t, r, template)
			require.Nil(t, meta.FindStatusCondition(live.Status.Conditions, deletionAuthorizedCondition))
			require.Equal(t, []string{output}, deployments.deleted, "the controller dispatches the delete itself")
		})
	}
}

func TestSourcePrunerHTTP(t *testing.T) {
	var status int
	var body string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		require.Equal(t, http.MethodPost, req.Method)
		require.Equal(t, "/base"+kubeauthz.SourcePrunePath, req.URL.Path)
		require.Equal(t, "api-version="+kubeauthz.SourceIssueAPIVersion, req.URL.RawQuery)
		var request map[string]any
		require.NoError(t, json.NewDecoder(req.Body).Decode(&request))
		require.Equal(t, map[string]any{"source": map[string]any{"namespace": "team-a", "name": "template", "uid": c3UID}}, request)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	pruner, err := NewSourcePruner(server.URL+"/base/", server.Client())
	require.NoError(t, err)
	request := kubeauthz.SourcePruneRequest{Source: kubeauthz.SourceIssueSource{Namespace: "team-a", Name: "template", UID: c3UID}}

	status, body = http.StatusOK, `{"deferred":["y"],"shared":["x"]}`
	out, err := pruner.PruneSource(t.Context(), request)
	require.NoError(t, err)
	require.Equal(t, kubeauthz.SourcePruneResponse{Deferred: []string{"y"}, Shared: []string{"x"}}, out)

	for _, tc := range []struct {
		status int
		body   string
	}{
		{status: http.StatusServiceUnavailable, body: `{"error":{"code":"AuthorizationUnavailable"}}`},
		{status: http.StatusAccepted, body: `{"pruned":true}`},
		{status: http.StatusOK, body: `{"pruned":`},
	} {
		status, body = tc.status, tc.body
		out, err := pruner.PruneSource(t.Context(), request)
		require.Error(t, err, "status %d never proves a prune", tc.status)
		require.False(t, out.Pruned)
	}

	release := make(chan struct{})
	stalled := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	t.Cleanup(stalled.Close)
	t.Cleanup(func() { close(release) })
	slow, err := NewSourcePruner(stalled.URL, stalled.Client())
	require.NoError(t, err)
	slow.(*httpSourcePruner).timeout = 10 * time.Millisecond
	_, err = slow.PruneSource(t.Context(), request)
	require.ErrorIs(t, err, context.DeadlineExceeded, "a stalled UCP must not hold the reconcile")

	_, err = NewSourcePruner("relative", server.Client())
	require.Error(t, err)
}
