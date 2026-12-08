// Copyright 2026 The Radius Authors.
// Licensed under the Apache License, Version 2.0.

package execution

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	v1 "github.com/radius-project/radius/pkg/armrpc/api/v1"
	model "github.com/radius-project/radius/pkg/authz/execution"
	"github.com/radius-project/radius/pkg/components/database"
)

// DeriveSourceDeletion delegates to B's inventory-derived delete-only
// authority for the exact source incarnation the trusted reader confirms is
// terminating or, for a DeploymentTemplate, gone. The request supplies no
// resource IDs, bounds, subject or provenance, and current namespace mappings
// are not consulted. Each result preserves B's subject/application/environment
// inventory partition; callers must retain all records rather than selecting
// one or merging bounds.
//
// Provenance is the one UCP verified and stored when it issued the source's
// records (StoredSourceProvenance), not a live owner-chain read, so recorded
// outputs of a source whose owner UCP cannot read, or of a vanished template,
// can still get delete-only records. B re-verifies that provenance on issuance
// and every use; deletionVerifier accepts it without a live owner read only
// once the source's deletion marker has reached Cleanup. Only a terminating
// source with no stored record falls back to a live, verified capture.
//
// Revocation belongs to the durable SourceDeletionLifecycle, which fences
// creation and revokes the source's sealed work before cleanup begins.
// Derivation deliberately does not revoke: retries reuse active delete
// records.
func (a *ControllerAuthority) DeriveSourceDeletion(ctx context.Context, req *http.Request, source model.ObjectKey) ([]*model.Record, error) {
	prov, err := a.deletionProvenance(ctx, req, source)
	if err != nil {
		return nil, err
	}
	// Guard every canonical inventory read, including B's post-policy and
	// post-write rechecks. Namespace binding is mandatory even when the
	// optional user overlay skips subject resolution.
	authority := *a.authority
	authority.options.Store = deletionInventory{
		recordStore: authority.options.Store,
		namespace:   prov.Namespace.Name,
	}
	return authority.DeriveDeleteOnly(ctx, prov)
}

// deletionProvenance authenticates the caller and returns the provenance
// DeriveSourceDeletion issues under. Stored provenance that binds the source
// UID inconsistently fails closed; it never falls back to a live read.
func (a *ControllerAuthority) deletionProvenance(ctx context.Context, req *http.Request, source model.ObjectKey) (model.Provenance, error) {
	if err := a.authenticateDeletion(ctx, req); err != nil {
		return model.Provenance{}, err
	}
	ref, vanished, err := a.readTrustedSource(ctx, req, source)
	if err != nil {
		return model.Provenance{}, err
	}
	if a.deletions != nil {
		prov, err := a.deletions.StoredSourceProvenance(ctx, ref, a.component)
		if err == nil {
			return prov, nil
		}
		if !errors.Is(err, errNoStoredProvenance) {
			return model.Provenance{}, denial(deletionErrorCode(err), req, err)
		}
	}
	if vanished {
		return model.Provenance{}, denial(v1.CodeGrantScopeExceeded, req, errNoStoredProvenance)
	}
	prov, err := a.readDeletionSource(ctx, req, source)
	if err != nil {
		return model.Provenance{}, err
	}
	if prov.Ref() != ref {
		return model.Provenance{}, denial(v1.CodeGrantScopeExceeded, req, fmt.Errorf("live capture differs from the trusted source read"))
	}
	return prov, nil
}

// CheckSourceDeletionCallback binds a selected record to the exact source
// incarnation whose coordinator is requesting cleanup, as the trusted reader
// confirms it terminating or vanished. It rejects records for another source,
// even if the same controller may otherwise use that record. It requires the
// exact held root operation anchor; controller polling transport must still
// propagate that anchor rather than infer one from status.
func (a *ControllerAuthority) CheckSourceDeletionCallback(ctx context.Context, source model.ObjectKey, anchor CallbackAnchor, req *http.Request) error {
	if err := a.authenticateDeletion(ctx, req); err != nil {
		return err
	}
	ref, _, err := a.readTrustedSource(ctx, req, source)
	if err != nil {
		return err
	}
	held, err := a.authority.anchor(ctx, a.component, anchor, req)
	if err != nil {
		return err
	}
	record := held.Record
	if record.Approval.Provenance == nil || record.Approval.Provenance.Ref() != ref {
		return denial(v1.CodeGrantScopeExceeded, req, fmt.Errorf("delete record belongs to another source"))
	}
	return a.checkDeletionCallback(ctx, anchor, req)
}

// checkDeletionCallback admits only an inventory-derived delete record. It is
// record-scoped; coordinator adapters must use CheckSourceDeletionCallback to
// additionally bind the record to the source currently being reconciled.
// B rechecks the exact action/target, current inventory, live source, record
// lifetime, trusted callback expansion and current subject policy. A polling
// token alone cannot call this path; B requires the active root operation and
// the caller's exact current lease attempt. Unknown inventory is a denial,
// never successful deletion.
func (a *ControllerAuthority) checkDeletionCallback(ctx context.Context, anchor CallbackAnchor, req *http.Request) error {
	if err := a.authenticateDeletion(ctx, req); err != nil {
		return err
	}
	held, err := a.authority.anchor(ctx, a.component, anchor, req)
	if err != nil {
		return err
	}
	record := held.Record
	approval := record.Approval
	if err := model.CheckSourceBinding(approval, a.component, a.authority.options.Controller.ClusterID); err != nil ||
		approval.Provenance == nil || !approval.DeleteOnly {
		return denial(v1.CodeGrantScopeExceeded, req, err)
	}
	if err := checkDeletionSubject(approval.Subject, approval.Provenance.Namespace.Name); err != nil {
		return denial(v1.CodeInvalidAuthenticationInfo, req, err)
	}
	ctx = context.WithValue(ctx, controllerSourceKey{}, *approval.Provenance)
	return a.authority.CheckCallback(ctx, anchor, req)
}

func (a *ControllerAuthority) authenticateDeletion(ctx context.Context, req *http.Request) error {
	if err := a.authority.enabled(); err != nil {
		return err
	}
	if _, ok := (controllerIdentities{component: a.component}).Component(ctx); !ok {
		return denial(v1.CodeInvalidAuthenticationInfo, req, nil)
	}
	return nil
}

// readTrustedSource checks neither mode nor caller.
func (a *ControllerAuthority) readTrustedSource(ctx context.Context, req *http.Request, source model.ObjectKey) (model.SourceRef, bool, error) {
	if err := checkDeletionSourceType(source); err != nil {
		return model.SourceRef{}, false, denial(v1.CodeGrantScopeExceeded, req, err)
	}
	ref, vanished, err := readTrustedDeletionRef(ctx, a.sources, source)
	if err != nil {
		return model.SourceRef{}, false, denial(deletionErrorCode(err), req, err)
	}
	if ref.ClusterID != a.authority.options.Controller.ClusterID {
		return model.SourceRef{}, false, denial(v1.CodeGrantScopeExceeded, req, fmt.Errorf("trusted source reader returned another cluster"))
	}
	return ref, vanished, nil
}

// deletionErrorCode maps an inconsistent stored or read identity to
// GrantScopeExceeded and other failures as sourceErrorCode does.
func deletionErrorCode(err error) string {
	if errors.Is(err, &database.ErrInvalid{}) {
		return v1.CodeGrantScopeExceeded
	}
	return sourceErrorCode(err)
}

// readDeletionSource captures and verifies source and requires the trusted
// reader to observe the same terminating incarnation. It checks neither mode
// nor caller.
func (a *ControllerAuthority) readDeletionSource(ctx context.Context, req *http.Request, source model.ObjectKey) (model.Provenance, error) {
	if err := checkDeletionSourceType(source); err != nil {
		return model.Provenance{}, denial(v1.CodeGrantScopeExceeded, req, err)
	}
	prov, err := a.sources.CaptureSource(ctx, source)
	if err != nil {
		return model.Provenance{}, denial(sourceErrorCode(err), req, err)
	}
	if err := prov.Validate(); err != nil {
		return model.Provenance{}, denial(v1.CodeGrantScopeExceeded, req, err)
	}
	if prov.Source != source || prov.ClusterID != a.authority.options.Controller.ClusterID {
		return model.Provenance{}, denial(v1.CodeGrantScopeExceeded, req, fmt.Errorf("live reader returned another source or cluster"))
	}
	if err := a.sources.VerifySource(ctx, prov); err != nil {
		return model.Provenance{}, denial(sourceErrorCode(err), req, err)
	}
	reader, ok := a.sources.(DeletingSourceReader)
	if !ok {
		return model.Provenance{}, denial(v1.CodeAuthorizationUnavailable, req, fmt.Errorf("trusted terminating-source reader is unavailable"))
	}
	ref, err := reader.CaptureDeletingSource(ctx, source)
	if err != nil {
		return model.Provenance{}, denial(sourceErrorCode(err), req, err)
	}
	if err := ref.Validate(); err != nil || ref != prov.Ref() {
		return model.Provenance{}, denial(v1.CodeGrantScopeExceeded, req, fmt.Errorf("terminating-source read differs from captured provenance"))
	}
	return prov, nil
}

func checkDeletionSourceType(source model.ObjectKey) error {
	if source.Group != "radapp.io" || (source.Kind != "DeploymentTemplate" && source.Kind != "DeploymentResource") {
		return fmt.Errorf("unsupported controller source type")
	}
	return nil
}

// deletionInventory delegates all storage and fence behavior to B. It only
// enforces the controller's namespace-principal contract on returned outputs.
type deletionInventory struct {
	recordStore
	namespace string
}

func (s deletionInventory) ListOwnedOutputs(ctx context.Context, source model.SourceRef) ([]model.OwnedOutput, error) {
	outputs, err := s.recordStore.ListOwnedOutputs(ctx, source)
	if err != nil {
		return nil, err
	}
	for _, output := range outputs {
		if err := checkDeletionSubject(output.Subject, s.namespace); err != nil {
			return nil, err
		}
	}
	return outputs, nil
}

func checkDeletionSubject(subject, namespace string) error {
	principal, err := decodeSubject(subject)
	if err != nil {
		return err
	}
	if !namespacePrincipal(principal) || *principal.Subject != namespace {
		return fmt.Errorf("inventory subject differs from the live source namespace")
	}
	return nil
}
