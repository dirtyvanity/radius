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

package kubernetes

import (
	"strings"
	"time"
)

// These are the wire contract between the controller and UCP's controller
// source issuance route. Both sides import them so the request the controller
// presents for issuance and the PUT it sends cannot drift apart.
const (
	// SourceIssuePath is the issuance route below UCP's path base.
	SourceIssuePath = "/internal/execution/sources/issue"

	// SourceDeletePath is the source deletion lifecycle route below UCP's
	// path base.
	SourceDeletePath = "/internal/execution/sources/delete"

	// SourcePrunePath is the route that reports a live source's recorded
	// outputs its latest deployment no longer declares.
	SourcePrunePath = "/internal/execution/sources/prune"

	// SourceIssueAPIVersion is the execution API version the route accepts.
	SourceIssueAPIVersion = "2025-08-01-preview"

	// SourceDeploymentAPIVersion is the only deployment api-version the route
	// issues for.
	SourceDeploymentAPIVersion = "2020-10-01"

	// RecordHeader carries the issued record ID on the deployment PUT. It
	// equals UCP's execution record header.
	RecordHeader = "X-Radius-Execution-Record"

	// AttemptHeader is the execution attempt header. A controller deployment
	// PUT must never carry it.
	AttemptHeader = "X-Radius-Execution-Attempt"
)

// SourceIssueSource names the live DeploymentTemplate. It selects a source
// only; UCP captures its provenance and inputs from the cluster.
type SourceIssueSource struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	UID       string `json:"uid"`
}

// SourceIssueInput is the exact deployment PUT the controller sends with the
// issued record. Path excludes UCP's path base. It carries only the request
// material the execution input hash binds; the controller sends no other
// bound header.
type SourceIssueInput struct {
	Method      string `json:"method"`
	Path        string `json:"path"`
	APIVersion  string `json:"apiVersion"`
	ContentType string `json:"contentType"`
	Body        []byte `json:"body"`
}

// SourceIssueRequest is the issuance request body. Preview asks for the
// issuance checks only: UCP mints no record and creates no group.
type SourceIssueRequest struct {
	Source  SourceIssueSource `json:"source"`
	Request SourceIssueInput  `json:"request"`
	Preview bool              `json:"preview,omitempty"`
}

// SourceDeploymentPrefix is the name prefix of every deployment dispatched
// for the DeploymentTemplate with uid. UCP issues records only for names
// under it, so one template cannot be issued, and the controller will not
// read, another template's deployment.
func SourceDeploymentPrefix(uid string) string {
	return "deploymenttemplate-" + strings.ToLower(strings.ReplaceAll(uid, "-", "")) + "-"
}

// SourceIssueResponse returns the record the controller presents with the
// deployment PUT. DryRun issues no record and reports only the input hash.
type SourceIssueResponse struct {
	RecordID  string     `json:"recordId,omitempty"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	InputHash string     `json:"inputHash"`
	DryRun    bool       `json:"dryRun,omitempty"`
}

// SourceDeleteRequest names a terminating DeploymentTemplate. It carries no
// output IDs, provenance or authority: UCP reads the live source and its own
// inventory and decides every step.
//
// Vanished instead names a template that no longer exists, taken from an
// orphaned inventory tracker's controller owner reference. UCP reads that
// absence itself and reports Released only after its trusted stored state for
// that exact source is settled with no recorded outputs; it may advance that
// source's existing deletion to get there.
//
// Preview asks for DryRun's read-only checks whatever UCP's own mode is; UCP
// then changes nothing and reports DryRun.
type SourceDeleteRequest struct {
	Source   SourceIssueSource `json:"source"`
	Vanished bool              `json:"vanished,omitempty"`
	Preview  bool              `json:"preview,omitempty"`
}

// SourceDeleteResponse reports one UCP deletion step. Released is true only
// when UCP's durable lifecycle reached FinalizerReady for the exact source
// UID; the controller may then remove only that object's finalizer. DryRun
// reports a preview that changed nothing.
type SourceDeleteResponse struct {
	Released bool `json:"released,omitempty"`
	DryRun   bool `json:"dryRun,omitempty"`
}

// SourcePruneRequest names a live DeploymentTemplate whose recorded outputs
// its latest deployment no longer declares. Like SourceDeleteRequest it
// carries no output IDs: UCP derives the stale set from its own inventory and
// the source's latest successful deployment record, so controller status
// cannot select an output.
//
// Preview asks for DryRun's read-only plan whatever UCP's own mode is; UCP
// then changes nothing and reports DryRun.
type SourcePruneRequest struct {
	Source  SourceIssueSource `json:"source"`
	Preview bool              `json:"preview,omitempty"`
}

// Reasons UCP reports in SourcePruneResponse.Blocked. A blocked prune has no
// stale set.
const (
	// PruneNoCompletedDeployment: UCP holds no deployment record for the
	// source to prune against.
	PruneNoCompletedDeployment = "NoCompletedDeployment"
	// PruneDeploymentInProgress: the source's latest deployment has not
	// finished, so its declared outputs are not settled.
	PruneDeploymentInProgress = "DeploymentInProgress"
	// PruneDeploymentNotSucceeded: the source's latest deployment failed or
	// was cancelled, so it may declare only part of the template.
	PruneDeploymentNotSucceeded = "DeploymentNotSucceeded"
	// PruneDeploymentOutdated: the source's latest successful deployment was
	// of another source generation or spec than the live one, so its declared
	// outputs are not the live template's.
	PruneDeploymentOutdated = "DeploymentOutdated"
)

// SourcePruneResponse reports UCP's stale set for a live source. UCP deletes
// none of it yet: Deferred lists stale outputs it would delete, Pending lists
// stale outputs with a create or delete in flight or outside the active
// enforce epoch, and Shared lists stale outputs another source still claims,
// which UCP never deletes for this source. Pruned is true only when Deferred
// and Pending are empty. Blocked names why UCP has no stale set. DryRun
// reports a preview that verified the caller and the source but read no
// execution state.
type SourcePruneResponse struct {
	Pruned   bool     `json:"pruned,omitempty"`
	Pending  []string `json:"pending,omitempty"`
	Deferred []string `json:"deferred,omitempty"`
	Shared   []string `json:"shared,omitempty"`
	Blocked  string   `json:"blocked,omitempty"`
	DryRun   bool     `json:"dryRun,omitempty"`
}
