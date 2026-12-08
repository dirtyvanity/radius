// Copyright 2026 The Radius Authors.
// Licensed under the Apache License, Version 2.0.

package ucp

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/radius-project/radius/pkg/authz"
	"github.com/radius-project/radius/pkg/authz/mtls"
	"github.com/radius-project/radius/pkg/components/database"
	"github.com/radius-project/radius/pkg/components/database/inmemory"
	"github.com/radius-project/radius/pkg/ucp/authorization"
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
			host := newControllerHost(t.Context(), &Config{Authorization: test.authorization}, inmemory.NewClient(), test.restConfig, nil, nil)
			require.Equal(t, test.want, host != nil)
			_, err := host.Authority()
			require.ErrorIs(t, err, execution.ErrControllerAuthorityUnavailable, "no authority before publication")
		})
	}
}

func TestControllerWork(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	require.NoError(t, os.WriteFile(key, bytes.Repeat([]byte{'k'}, execution.MinSlotKeyBytes), 0o600))
	short := filepath.Join(dir, "short")
	require.NoError(t, os.WriteFile(short, []byte("short"), 0o600))
	catalog, err := authorization.NewCatalog(nil)
	require.NoError(t, err)

	for name, test := range map[string]struct {
		keyFile, downstream     string
		db                      database.Client
		engine                  bool
		work, key, environments bool
	}{
		"all":           {keyFile: key, downstream: "http://applications-rp:5443", db: inmemory.NewClient(), engine: true, work: true, key: true, environments: true},
		"no engine":     {keyFile: key, downstream: "http://applications-rp:5443", db: inmemory.NewClient(), key: true, environments: true},
		"no key file":   {keyFile: filepath.Join(dir, "missing"), downstream: "http://applications-rp:5443", db: inmemory.NewClient(), environments: true},
		"short key":     {keyFile: short, downstream: "http://applications-rp:5443", db: inmemory.NewClient(), environments: true},
		"no downstream": {keyFile: key, db: inmemory.NewClient(), key: true},
		"no database":   {keyFile: key, downstream: "http://applications-rp:5443", key: true},
	} {
		t.Run(name, func(t *testing.T) {
			config := &Config{
				Authorization: authz.Options{Mode: authz.ModeEnforce, TLSProvider: authz.TLSProviderExternal,
					Namespace: "radius-system", TokenDirectory: t.TempDir()},
				ExecutionSlotKeyFile: test.keyFile,
			}
			config.Routing.AuthenticateDeploymentEngine = test.engine
			config.Initialization.Planes = []Plane{{ID: "/planes/radius/local", Properties: PlaneProperties{
				ResourceProviders: map[string]string{"Microsoft.Resources": "http://bicep-de.radius-system.svc:6443"},
			}}}
			for _, receiver := range append(authenticatedDownstreams, "bicep-de") {
				require.NoError(t, os.Mkdir(filepath.Join(config.Authorization.TokenDirectory, receiver), 0o700))
				require.NoError(t, os.WriteFile(filepath.Join(config.Authorization.TokenDirectory, receiver, mtls.TokenFile), []byte("test-token"), 0o600))
			}
			config.Routing.DefaultDownstreamEndpoint = test.downstream
			work, slotKey, environments := controllerWork(config, test.db, catalog, nil)
			require.Equal(t, test.work, work != nil, "preflight only with an authenticated deployment engine")
			require.Equal(t, test.key, slotKey != nil)
			require.Equal(t, test.environments, environments != nil)
		})
	}
}

func TestControllerSource(t *testing.T) {
	restConfig := &kube_rest.Config{Host: "https://127.0.0.1:1"}
	for name, test := range map[string]struct {
		authorization authz.Options
		want          bool
	}{
		"off":     {authorization: authz.Options{Mode: authz.ModeOff, Namespace: "radius-system"}},
		"dry run": {authorization: authz.Options{Mode: authz.ModeDryRun, Namespace: "radius-system"}, want: true},
		"enforce": {authorization: authz.Options{Mode: authz.ModeEnforce, Namespace: "radius-system"}, want: true},
		"host build failure": {authorization: authz.Options{Mode: authz.ModeEnforce, Namespace: "radius-system",
			NamespaceMappings: authz.NamespaceMappings{"radius-system": {ResourceGroups: []string{"/planes/radius/local/resourceGroups/dev"}}}}},
	} {
		t.Run(name, func(t *testing.T) {
			config := &Config{Authorization: test.authorization}
			host := newControllerHost(t.Context(), config, inmemory.NewClient(), restConfig, nil, nil)
			source := controllerSource(host)
			if test.want {
				require.NotNil(t, host)
				require.Equal(t, ControllerClusterID, source.ClusterID)
				require.NotNil(t, source.Verifier)
				require.True(t, source.Verifier == host.Sources().Verifier, "the runtime shares the host's verifier")
			} else {
				require.Nil(t, host)
				require.Equal(t, ControllerSource{}, source)
			}
			_, err := NewExecutionRuntime(config, inmemory.NewClient(), nil, nil, source)
			require.NoError(t, err)
		})
	}
}
