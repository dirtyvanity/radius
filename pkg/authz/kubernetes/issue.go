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
