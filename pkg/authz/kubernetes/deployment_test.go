// Copyright 2026 The Radius Authors.
// Licensed under the Apache License, Version 2.0.

package kubernetes

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armdeployments/v3"
	"github.com/radius-project/radius/pkg/authz"
	model "github.com/radius-project/radius/pkg/authz/execution"
	sdkclients "github.com/radius-project/radius/pkg/sdk/clients"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const deploymentScope = "/planes/radius/local/resourceGroups/team-a"

func deploymentFixture(t *testing.T) (*SourceVerifier, client.Client, model.Provenance) {
	t.Helper()
	v, c, key := sourceFixture(t)
	object, err := v.readObject(t.Context(), key)
	require.NoError(t, err)
	object.Object["spec"] = map[string]any{
		"template":       `{"resources":[],"variables":{"exact":9007199254740993}}`,
		"parameters":     map[string]any{"name": "literal", "json": `{"not":"decoded"}`},
		"providerConfig": `{"deployments":{"type":"UCP","value":{"scope":"` + deploymentScope + `"}},"radius":{"type":"UCP","value":{"scope":"` + deploymentScope + `"}}}`,
		"repository":     "https://untrusted.example/audit-only",
	}
	require.NoError(t, c.Update(t.Context(), object))
	prov, err := v.CaptureSource(t.Context(), key)
	require.NoError(t, err)
	return v, c, prov
}

func editDeployment(t *testing.T, v *SourceVerifier, c client.Client, prov model.Provenance, field string, value any) model.Provenance {
	t.Helper()
	object, err := v.readObject(t.Context(), prov.Source)
	require.NoError(t, err)
	spec := object.Object["spec"].(map[string]any)
	if value == nil {
		delete(spec, field)
	} else {
		spec[field] = value
	}
	require.NoError(t, c.Update(t.Context(), object))
	prov, err = v.CaptureSource(t.Context(), prov.Source)
	require.NoError(t, err)
	return prov
}

func TestLoadDeploymentInputsExactAndIsolated(t *testing.T) {
	t.Parallel()
	v, c, prov := deploymentFixture(t)
	input, err := v.LoadDeploymentInputs(t.Context(), prov)
	require.NoError(t, err)
	require.Equal(t, deploymentScope, input.Scope)
	require.Equal(t, armdeployments.DeploymentModeIncremental, input.Deployment.Properties.Mode)
	body := input.Deployment.Properties.Template.(map[string]any)
	require.Equal(t, json.Number("9007199254740993"), body["variables"].(map[string]any)["exact"])
	parameters := input.Deployment.Properties.Parameters.(map[string]map[string]string)
	require.Equal(t, map[string]map[string]string{
		"name": {"value": "literal"}, "json": {"value": `{"not":"decoded"}`},
	}, parameters, "controller CR parameters are literal strings, not a second JSON payload")
	config := input.Deployment.Properties.ProviderConfig.(sdkclients.ProviderConfig)
	require.Equal(t, deploymentScope, config.Radius.Value.Scope)
	body["variables"].(map[string]any)["exact"] = "forged"
	parameters["name"]["value"] = "forged"
	config.Deployments.Value.Scope = "/planes/radius/local/resourceGroups/forged"
	again, err := v.LoadDeploymentInputs(t.Context(), prov)
	require.NoError(t, err)
	require.Equal(t, json.Number("9007199254740993"), again.Deployment.Properties.Template.(map[string]any)["variables"].(map[string]any)["exact"])
	require.Equal(t, "literal", again.Deployment.Properties.Parameters.(map[string]map[string]string)["name"]["value"])
	require.Equal(t, deploymentScope, again.Deployment.Properties.ProviderConfig.(sdkclients.ProviderConfig).Deployments.Value.Scope)
	source, err := v.readObject(t.Context(), prov.Source)
	require.NoError(t, err)
	source.Object["status"] = map[string]any{"outputResources": []any{"forged"}}
	require.NoError(t, c.Update(t.Context(), source))
	_, err = v.LoadDeploymentInputs(t.Context(), prov)
	require.NoError(t, err, "status and audit fields cannot select deployment inputs")
	prov = editDeployment(t, v, c, prov, "parameterReferences", map[string]any{})
	_, err = v.LoadDeploymentInputs(t.Context(), prov)
	require.NoError(t, err, "an empty reference map leaves literal-only inputs unchanged")
}

func TestLoadDeploymentInputsRequiresBoundSnapshot(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"missing snapshot", "missing digest", "missing generation", "source UID", "namespace UID", "owner UID", "spec", "generation"} {
		t.Run(change, func(t *testing.T) {
			t.Parallel()
			v, c, prov := deploymentFixture(t)
			changeSource(t, v, c, &prov, change)
			_, err := v.LoadDeploymentInputs(t.Context(), prov)
			require.ErrorIs(t, err, model.ErrSourceChanged)
		})
	}
}

func TestLoadedDeploymentNamespaceTargets(t *testing.T) {
	t.Parallel()
	const other = "/planes/radius/local/resourceGroups/other"
	const azure = "/planes/azure/azurecloud/subscriptions/sub/resourceGroups/foreign"
	for _, tc := range []struct {
		name, deployments, radius, az, aws string
		groups                             []string
		allowed, unsupported               bool
	}{
		{name: "both scopes mapped", deployments: deploymentScope, radius: other, groups: []string{deploymentScope, other}, allowed: true},
		{name: "optional Radius provider", deployments: deploymentScope, groups: []string{deploymentScope}, allowed: true},
		{name: "unmapped deployment", deployments: other, radius: deploymentScope, groups: []string{deploymentScope}},
		{name: "unmapped Radius", deployments: deploymentScope, radius: other, groups: []string{deploymentScope}},
		{name: "non-Radius deployment", deployments: azure, radius: deploymentScope, groups: []string{deploymentScope}},
		{name: "non-Radius Radius provider", deployments: deploymentScope, radius: azure, groups: []string{deploymentScope}},
		{name: "Azure", deployments: deploymentScope, az: azure, unsupported: true},
		{name: "AWS", deployments: deploymentScope, aws: "/planes/aws/aws/accounts/123456789012/regions/us-west-2", unsupported: true},
		{name: "cloud key with Radius scope", deployments: deploymentScope, az: deploymentScope, unsupported: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			v, c, prov := deploymentFixture(t)
			config := sdkclients.ProviderConfig{Deployments: &sdkclients.Deployments{Value: sdkclients.Value{Scope: tc.deployments}}}
			if tc.radius != "" {
				config.Radius = &sdkclients.Radius{Value: sdkclients.Value{Scope: tc.radius}}
			}
			if tc.az != "" {
				config.Az = &sdkclients.Az{Value: sdkclients.Value{Scope: tc.az}}
			}
			if tc.aws != "" {
				config.AWS = &sdkclients.AWS{Value: sdkclients.Value{Scope: tc.aws}}
			}
			data, err := json.Marshal(config)
			require.NoError(t, err)
			prov = editDeployment(t, v, c, prov, "providerConfig", string(data))
			input, err := v.LoadDeploymentInputs(t.Context(), prov)
			require.NoError(t, err, "trusted acquisition must not silently change compatibility-mode inputs")
			targets, err := input.NamespaceTargets()
			if tc.unsupported {
				require.Error(t, err)
				require.Empty(t, targets)
				return
			}
			require.NoError(t, err)
			options := authz.Options{NamespaceMappings: authz.NamespaceMappings{
				prov.Namespace.Name: {Revision: 1, ResourceGroups: tc.groups},
			}}
			policy, err := options.NewNamespacePolicy()
			require.NoError(t, err)
			require.Equal(t, tc.allowed, policy.Check(prov.Namespace.Name, "controller/reconcile", targets).Allowed)
		})
	}
}

func TestDeploymentNamespaceTargetsRequireDecodedInputs(t *testing.T) {
	t.Parallel()
	for _, input := range []DeploymentInputs{
		{},
		{Scope: deploymentScope, Deployment: sdkclients.Deployment{Properties: &sdkclients.DeploymentProperties{ProviderConfig: `{}`}}},
		{Scope: deploymentScope, Deployment: sdkclients.Deployment{Properties: &sdkclients.DeploymentProperties{ProviderConfig: sdkclients.ProviderConfig{}}}},
		{Scope: deploymentScope, Deployment: sdkclients.Deployment{Properties: &sdkclients.DeploymentProperties{ProviderConfig: sdkclients.ProviderConfig{
			Deployments: &sdkclients.Deployments{Value: sdkclients.Value{Scope: deploymentScope + "-other"}},
		}}}},
	} {
		targets, err := input.NamespaceTargets()
		require.Error(t, err)
		require.Empty(t, targets)
	}
}

func TestLoadDeploymentInputsPreservesNumericTokenSpelling(t *testing.T) {
	t.Parallel()
	for _, token := range []string{"1", "1.0", "-0", "1E+2"} {
		t.Run(token, func(t *testing.T) {
			t.Parallel()
			v, c, prov := deploymentFixture(t)
			prov = editDeployment(t, v, c, prov, "template", `{"variables":{"number":`+token+`},"resources":[]}`)
			input, err := v.LoadDeploymentInputs(t.Context(), prov)
			require.NoError(t, err)
			template := input.Deployment.Properties.Template.(map[string]any)
			require.Equal(t, json.Number(token), template["variables"].(map[string]any)["number"])
			encoded, err := json.Marshal(template)
			require.NoError(t, err)
			require.Contains(t, string(encoded), `"number":`+token)
		})
	}
}

func TestLoadDeploymentInputsRejectsInvalidInput(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, field string
		value       any
	}{
		{"missing template", "template", nil},
		{"malformed template", "template", "{"},
		{"null template", "template", "null"},
		{"array template", "template", "[]"},
		{"trailing template", "template", "{} {}"},
		{"ambiguous template", "template", `{"resources":[],"resources":[{"type":"forged"}]}`},
		{"missing config", "providerConfig", nil},
		{"malformed config", "providerConfig", "{"},
		{"ambiguous config", "providerConfig", `{"deployments":{"value":{"scope":"` + deploymentScope + `","scope":"/planes/radius/local/resourceGroups/forged"}}}`},
		{"unknown provider", "providerConfig", `{"deployments":{"value":{"scope":"` + deploymentScope + `"}},"typo":{"value":{"scope":"` + deploymentScope + `"}}}`},
		{"missing deployment scope", "providerConfig", `{"radius":{"value":{"scope":"` + deploymentScope + `"}}}`},
		{"resource not scope", "providerConfig", `{"deployments":{"value":{"scope":"` + deploymentScope + `/providers/Radius.Core/applications/app"}}}`},
		{"uncanonical scope", "providerConfig", `{"deployments":{"value":{"scope":" ` + deploymentScope + `"}}}`},
		{"escaped scope", "providerConfig", `{"deployments":{"value":{"scope":"/planes/radius/local/resourceGroups/team%2da"}}}`},
		{"dot scope", "providerConfig", `{"deployments":{"value":{"scope":"/planes/radius/local/resourceGroups/.."}}}`},
		{"invalid second scope", "providerConfig", `{"deployments":{"value":{"scope":"` + deploymentScope + `"}},"aws":{"value":{"scope":"bad"}}}`},
		{"typed parameter", "parameters", map[string]any{"name": int64(1)}},
		{"secret parameter reference", "parameterReferences", map[string]any{"password": map[string]any{"secretKeyRef": map[string]any{"name": "db", "key": "password"}}}},
		{"empty secret selector", "parameterReferences", map[string]any{"name": map[string]any{}}},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			v, c, prov := deploymentFixture(t)
			prov = editDeployment(t, v, c, prov, tt.field, tt.value)
			input, err := v.LoadDeploymentInputs(t.Context(), prov)
			require.ErrorIs(t, err, ErrInvalidDeploymentInputs, "unchanged malformed inputs are caller errors, not outages")
			require.NotErrorIs(t, err, model.ErrSourceChanged, "the bound source is unchanged but invalid")
			require.Empty(t, input, "invalid sources must not return incomplete deployment inputs")
			if tt.field == "parameterReferences" {
				require.ErrorIs(t, err, ErrSecretParameterReferences)
			}
		})
	}
}

func TestLoadDeploymentInputsRechecksIntermediateAndFinalRead(t *testing.T) {
	t.Parallel()
	for _, when := range []string{"intermediate spec", "intermediate owner", "intermediate unavailable", "intermediate unreadable", "final owner"} {
		t.Run(when, func(t *testing.T) {
			t.Parallel()
			v, c, prov := deploymentFixture(t)
			guard := &deploymentReadGuard{Reader: c, onSource: func(read int, object *unstructured.Unstructured) {
				if when == "intermediate spec" && read == 2 {
					object.Object["spec"].(map[string]any)["template"] = `{"resources":[{"type":"forged"}]}`
				}
				if when == "intermediate owner" && read == 2 {
					object.SetOwnerReferences(nil)
				}
				if when == "final owner" && read == 3 {
					object.SetOwnerReferences(nil)
				}
				if when == "intermediate unreadable" && read == 2 {
					delete(object.Object, "spec")
				}
			}}
			if when == "intermediate unavailable" {
				guard.failOn, guard.err = 2, model.ErrSourceChanged
			}
			v.reader = guard
			_, err := v.LoadDeploymentInputs(t.Context(), prov)
			require.ErrorIs(t, err, model.ErrSourceChanged, "bracketing reads cannot authorize a different intermediate snapshot")
		})
	}
}

func TestLoadDeploymentInputsPreservesUnavailable(t *testing.T) {
	t.Parallel()
	v, _, prov := deploymentFixture(t)
	unavailable := errors.New("source API unavailable")
	v.reader = failingReader{err: unavailable}
	_, err := v.LoadDeploymentInputs(t.Context(), prov)
	require.ErrorIs(t, err, unavailable)
	require.NotErrorIs(t, err, model.ErrSourceChanged)
}

func TestLoadDeploymentInputsFinalReadUnavailable(t *testing.T) {
	t.Parallel()
	v, c, prov := deploymentFixture(t)
	unavailable := errors.New("final source API read unavailable")
	reads := 0
	v.reader = &deploymentReadGuard{Reader: c, onSource: func(_ int, _ *unstructured.Unstructured) {
		reads++
		if reads == 2 {
			v.reader = failingReader{err: unavailable}
		}
	}}
	input, err := v.LoadDeploymentInputs(t.Context(), prov)
	require.ErrorIs(t, err, unavailable)
	require.NotErrorIs(t, err, model.ErrSourceChanged)
	require.Nil(t, input.Deployment.Properties, "no inputs escape an unavailable final guard")
}

type deploymentReadGuard struct {
	client.Reader
	reads    int
	failOn   int
	err      error
	onSource func(int, *unstructured.Unstructured)
}

func (r *deploymentReadGuard) Get(ctx context.Context, key client.ObjectKey, object client.Object, opts ...client.GetOption) error {
	if err := r.Reader.Get(ctx, key, object, opts...); err != nil {
		return err
	}
	if source, ok := object.(*unstructured.Unstructured); ok && source.GetKind() == "DeploymentTemplate" {
		r.reads++
		if r.reads == r.failOn {
			return r.err
		}
		if r.onSource != nil {
			r.onSource(r.reads, source)
		}
	}
	return nil
}
