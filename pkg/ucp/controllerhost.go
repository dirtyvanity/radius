// Copyright 2026 The Radius Authors.
// Licensed under the Apache License, Version 2.0.

package ucp

import (
	"context"
	"fmt"
	"time"

	"github.com/radius-project/radius/pkg/authz"
	kubeauthz "github.com/radius-project/radius/pkg/authz/kubernetes"
	"github.com/radius-project/radius/pkg/components/database"
	"github.com/radius-project/radius/pkg/kubeutil"
	"github.com/radius-project/radius/pkg/ucp/authorization"
	"github.com/radius-project/radius/pkg/ucp/internal/execution"
	"github.com/radius-project/radius/pkg/ucp/ucplog"
	kube_rest "k8s.io/client-go/rest"
)

// ControllerClusterID names the control-plane cluster in controller source
// provenance. Controller sources are read only from the cluster UCP runs in.
const ControllerClusterID = "radius-control-plane"

// newControllerHost builds the controller host when component authorization
// is not off. A construction failure is logged and returns nil, leaving
// controller execution unavailable without stopping UCP.
func newControllerHost(ctx context.Context, config *Config, db database.Client, restConfig *kube_rest.Config) *execution.ControllerHost {
	if config.Authorization.EffectiveMode() == authz.ModeOff {
		return nil
	}
	host, err := buildControllerHost(config, db, restConfig)
	if err != nil {
		ucplog.FromContextOrDiscard(ctx).Error(err, "Controller execution authority unavailable")
		return nil
	}
	return host
}

func buildControllerHost(config *Config, db database.Client, restConfig *kube_rest.Config) (*execution.ControllerHost, error) {
	if restConfig == nil {
		var err error
		restConfig, err = kubeutil.NewClientConfig(&kubeutil.ConfigOptions{
			QPS:   kubeutil.DefaultServerQPS,
			Burst: kubeutil.DefaultServerBurst,
		})
		if err != nil {
			return nil, fmt.Errorf("get control-plane Kubernetes config: %w", err)
		}
	}
	sources, err := kubeauthz.NewSourceVerifier(ControllerClusterID, restConfig)
	if err != nil {
		return nil, err
	}
	catalog, err := authorization.NewCatalog(nil)
	if err != nil {
		return nil, fmt.Errorf("create controller catalog: %w", err)
	}
	return execution.NewControllerHost(execution.ControllerHostOptions{
		Store:         execution.NewStore(db, time.Now).WithNonEnforceConfirmation(config.ExecutionModeFence.ConfirmNonEnforceStopped),
		Catalog:       catalog,
		Sources:       sources,
		Authorization: config.Authorization,
		ClusterID:     ControllerClusterID,
		Now:           time.Now,
	})
}
