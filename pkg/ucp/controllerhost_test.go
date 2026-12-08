// Copyright 2026 The Radius Authors.
// Licensed under the Apache License, Version 2.0.

package ucp

import (
	"testing"

	"github.com/radius-project/radius/pkg/authz"
	"github.com/radius-project/radius/pkg/components/database/inmemory"
	"github.com/radius-project/radius/pkg/ucp/internal/execution"
	"github.com/stretchr/testify/require"
	kube_rest "k8s.io/client-go/rest"
)

func TestNewControllerHost(t *testing.T) {
	// Outside a cluster, the default in-cluster config cannot be read.
	t.Setenv("KUBERNETES_SERVICE_HOST", "127.0.0.1")
	t.Setenv("KUBERNETES_SERVICE_PORT", "1")
	restConfig := &kube_rest.Config{Host: "https://127.0.0.1:1"}
	enforce := authz.Options{Mode: authz.ModeEnforce, Namespace: "radius-system"}
	for name, test := range map[string]struct {
		authorization authz.Options
		restConfig    *kube_rest.Config
		inCluster     bool
		want          bool
	}{
		"off":     {authorization: authz.Options{Mode: authz.ModeOff, Namespace: "radius-system"}},
		"default": {authorization: authz.Options{Namespace: "radius-system"}},
		"dry run": {authorization: authz.Options{Mode: authz.ModeDryRun, Namespace: "radius-system"}, want: true},
		"enforce": {authorization: authz.Options{Mode: authz.ModeEnforce, Namespace: "radius-system",
			NamespaceMappings: authz.NamespaceMappings{"team-a": {Revision: 1, ResourceGroups: []string{"/planes/radius/local/resourceGroups/dev"}}}}, want: true},
		"invalid mapping fails closed": {authorization: authz.Options{Mode: authz.ModeEnforce, Namespace: "radius-system",
			NamespaceMappings: authz.NamespaceMappings{"radius-system": {Revision: 1, ResourceGroups: []string{"/planes/radius/local/resourceGroups/dev"}}}}},
		"unreadable in-cluster config fails closed": {authorization: enforce, inCluster: true},
		"invalid client config fails closed": {authorization: enforce,
			restConfig: &kube_rest.Config{Host: "https://127.0.0.1:1", TLSClientConfig: kube_rest.TLSClientConfig{CAData: []byte("not a certificate")}}},
	} {
		t.Run(name, func(t *testing.T) {
			if test.restConfig == nil && !test.inCluster {
				test.restConfig = restConfig
			}
			host := newControllerHost(t.Context(), &Config{Authorization: test.authorization}, inmemory.NewClient(), test.restConfig)
			require.Equal(t, test.want, host != nil)
			_, err := host.Authority()
			require.ErrorIs(t, err, execution.ErrControllerAuthorityUnavailable, "no authority before publication")
		})
	}
}
