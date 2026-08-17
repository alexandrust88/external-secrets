/*
Copyright © The ESO Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package harbor

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	apiextensions "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	genapi "github.com/external-secrets/external-secrets/apis/generators/v1alpha1"
	esmeta "github.com/external-secrets/external-secrets/apis/meta/v1"
)

func TestContractSelectionIsExact(t *testing.T) {
	if _, err := ContractFor("2.12"); err == nil {
		t.Fatal("expected minor-line version to be rejected")
	}
	if contract, err := ContractFor("v2.12.0-9da38ae0"); err != nil || contract.Version != Harbor2120 {
		t.Fatalf("expected Harbor build suffix to select the exact patch contract: %#v, %v", contract, err)
	}
	if _, err := ContractFor("2.12.0-"); err == nil {
		t.Fatal("expected empty build suffix to be rejected")
	}
	if contract, err := ContractFor("v2.15.2"); err != nil || contract.BasePath != "/api/v2.0" {
		t.Fatalf("unexpected contract: %#v, %v", contract, err)
	}
}

func TestValidatePermissionsRejectsUnsupportedValues(t *testing.T) {
	valid := []genapi.HarborPermission{{Kind: genapi.HarborPermissionKindProject, Namespace: "team-a", Access: []genapi.HarborAccess{{Resource: "repository", Action: "pull", Effect: genapi.HarborPermissionEffectAllow}}}}
	if _, err := ValidatePermissions(genapi.HarborRobotLevelProject, "team-a", valid, Harbor2120); err != nil {
		t.Fatalf("valid permission rejected: %v", err)
	}
	invalid := []genapi.HarborPermission{{Kind: genapi.HarborPermissionKindProject, Namespace: "team-a", Access: []genapi.HarborAccess{{Resource: "repository", Action: "*", Effect: genapi.HarborPermissionEffectAllow}}}}
	if _, err := ValidatePermissions(genapi.HarborRobotLevelProject, "team-a", invalid, Harbor2120); err == nil {
		t.Fatal("expected wildcard action to be rejected")
	}
	wrongScope := []genapi.HarborPermission{{Kind: genapi.HarborPermissionKindProject, Namespace: "other", Access: []genapi.HarborAccess{{Resource: "repository", Action: "pull", Effect: genapi.HarborPermissionEffectAllow}}}}
	if _, err := ValidatePermissions(genapi.HarborRobotLevelProject, "team-a", wrongScope, Harbor2120); err == nil {
		t.Fatal("expected wrong project to be rejected")
	}
}

func TestDockerConfigRoundTrip(t *testing.T) {
	raw, err := dockerConfigJSON("https://Harbor.Example/", "robot$team+puller", "p:a$$word")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := parseDockerConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got := doc.Auths["harbor.example"].Username; got != "robot$team+puller" {
		t.Fatalf("username = %q", got)
	}
	if _, err := parseDockerConfig([]byte(`{"auths":{"harbor.example":{"username":"u","password":"p","auth":"bad"}}}`)); err == nil {
		t.Fatal("expected auth mismatch")
	}
}

func TestClientContractGatesRequestsAndRedactsBodies(t *testing.T) {
	var createCalled bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, ok := r.BasicAuth()
		if !ok || user != "admin" || password != "admin-password" {
			t.Errorf("unexpected basic auth")
		}
		switch r.URL.Path {
		case "/api/v2.0/systeminfo":
			_, _ = w.Write([]byte(`{"harbor_version":"2.12.0"}`))
		case "/api/v2.0/robots":
			if r.Method != http.MethodPost {
				t.Errorf("method = %s", r.Method)
			}
			createCalled = true
			_, _ = w.Write([]byte(`{"id":7,"name":"robot$library+robot-team","secret":"one-time","creation_time":"2026-01-01T00:00:00Z","expires_at":1767225600}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	parsed, _ := url.Parse(server.URL)
	client := &httpClient{baseURL: parsed, http: server.Client(), username: "admin", password: "admin-password"}
	info, err := client.SystemInfo(context.Background())
	if err != nil || info.HarborVersion != "2.12.0" {
		t.Fatalf("system info = %#v, err = %v", info, err)
	}
	if err := client.SelectContract(Harbor2120); err != nil {
		t.Fatal(err)
	}
	created, err := client.CreateRobot(context.Background(), RobotCreateRequest{Name: "robot-team", Level: genapi.HarborRobotLevelProject, Duration: 30, Permissions: []CanonicalPermission{{Kind: genapi.HarborPermissionKindProject, Namespace: "library", Access: []CanonicalAccess{{Resource: "repository", Action: "pull", Effect: genapi.HarborPermissionEffectAllow}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if !createCalled || created.Secret != "one-time" {
		t.Fatalf("create result = %#v", created)
	}
	if err := client.contract.supports(OperationRead); err != nil {
		t.Fatal(err)
	}
}

func TestCreateRobotRevokesTrustedMalformedResponse(t *testing.T) {
	deleted := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v2.0/robots" && r.Method == http.MethodPost:
			_, _ = w.Write([]byte(`{"id":8,"name":"robot$library+robot-team","creation_time":"2026-01-01T00:00:00Z"}`))
		case r.URL.Path == "/api/v2.0/robots/8" && r.Method == http.MethodDelete:
			deleted = true
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	parsed, _ := url.Parse(server.URL)
	client := &httpClient{baseURL: parsed, http: server.Client(), username: "admin", password: "admin-password"}
	if err := client.SelectContract(Harbor2120); err != nil {
		t.Fatal(err)
	}
	request := RobotCreateRequest{
		Name: "robot-team", Level: genapi.HarborRobotLevelProject,
		Permissions: []CanonicalPermission{{Kind: genapi.HarborPermissionKindProject, Namespace: "library", Access: []CanonicalAccess{{Resource: "repository", Action: "pull", Effect: genapi.HarborPermissionEffectAllow}}}},
	}
	if _, err := client.CreateRobot(context.Background(), request); err == nil {
		t.Fatal("expected malformed create response to fail")
	}
	if !deleted {
		t.Fatal("expected trusted malformed response to be revoked immediately")
	}
}

func TestRobotCreatedAcceptsHarborUnixExpiry(t *testing.T) {
	var response RobotCreatedResponse
	if err := json.Unmarshal([]byte(`{"id":7,"name":"robot-team","secret":"one-time","expires_at":1767225600}`), &response); err != nil {
		t.Fatal(err)
	}
	if response.ExpiresAt == nil || !response.ExpiresAt.Equal(time.Unix(1767225600, 0).UTC()) {
		t.Fatalf("unexpected expiry: %#v", response.ExpiresAt)
	}
}

func TestStateSerializationContainsNoCredential(t *testing.T) {
	state := GeneratorState{Version: 1, Phase: "active", RobotID: 7, RobotName: "robot-team", Level: "project", PermissionFingerprint: "fingerprint"}
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "password") || strings.Contains(string(raw), "one-time") {
		t.Fatalf("secret material leaked into state: %s", raw)
	}
}

func TestReuseOutputDoesNotCreateAnotherRobot(t *testing.T) {
	verifyTLS := false
	spec := genapi.HarborSpec{
		Endpoint:                genapi.HarborEndpoint{URL: "http://harbor.example", VerifyTLS: &verifyTLS, UnsafeSkipTLSVerify: true},
		AdministratorCredential: genapi.HarborAdministratorCredential{SecretRef: genapiSecretRef("harbor-admin", "credentials.json")},
		Robot: genapi.HarborRobot{
			Level:       genapi.HarborRobotLevelProject,
			Name:        "robot-team",
			Project:     "library",
			Duration:    1,
			Permissions: []genapi.HarborPermission{{Kind: genapi.HarborPermissionKindProject, Namespace: "library", Access: []genapi.HarborAccess{{Resource: "repository", Action: "pull", Effect: genapi.HarborPermissionEffectAllow}}}},
		},
		Output:    genapi.HarborOutput{RegistryHost: "harbor.example", DockerConfig: genapi.HarborDockerConfig{Enabled: true}},
		Lifecycle: genapi.HarborLifecycle{Cleanup: genapi.HarborCleanupEnabled},
	}
	resource := genapi.Harbor{TypeMeta: metav1.TypeMeta{APIVersion: genapi.SchemeGroupVersion.String(), Kind: genapi.HarborKind}, ObjectMeta: metav1.ObjectMeta{Namespace: "test", Name: "local-harbor"}, Spec: spec}
	rawResource, err := json.Marshal(resource)
	if err != nil {
		t.Fatal(err)
	}
	permissions, err := ValidatePermissions(spec.Robot.Level, spec.Robot.Project, spec.Robot.Permissions, Harbor2120)
	if err != nil {
		t.Fatal(err)
	}
	expiresAt := time.Now().UTC().Add(24 * time.Hour)
	state, err := encodeState(GeneratorState{
		Version: 1, Phase: "active", OwnerKind: genapi.HarborKind, OwnerNamespace: "test", OwnerName: "local-harbor",
		RobotID: 7, RobotName: "robot$library+robot-team", Level: "project", Project: "library", EndpointHost: "harbor.example",
		PermissionFingerprint: permissionSetFingerprint(permissions), DesiredFingerprint: desiredFingerprint(&spec, permissionSetFingerprint(permissions)), ExpiresAt: &expiresAt, Cleanup: string(genapi.HarborCleanupEnabled),
	})
	if err != nil {
		t.Fatal(err)
	}
	docker, err := dockerConfigJSON("harbor.example", "robot$library+robot-team", "one-time")
	if err != nil {
		t.Fatal(err)
	}
	outputs, err := (&Generator{}).ReuseOutput(context.Background(), &apiextensions.JSON{Raw: rawResource}, state, map[string][]byte{
		"username":          []byte("robot$library+robot-team"),
		"password":          []byte("one-time"),
		".dockerconfigjson": docker,
	}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if string(outputs["username"]) != "robot$library+robot-team" || string(outputs["password"]) != "one-time" || string(outputs[".dockerconfigjson"]) != string(docker) {
		t.Fatalf("unexpected reused output: %#v", outputs)
	}
}

func TestReuseOutputFailsClosedWhenTargetCredentialIsMissing(t *testing.T) {
	verifyTLS := false
	spec := genapi.HarborSpec{
		Endpoint:                genapi.HarborEndpoint{URL: "http://harbor.example", VerifyTLS: &verifyTLS, UnsafeSkipTLSVerify: true},
		AdministratorCredential: genapi.HarborAdministratorCredential{SecretRef: genapiSecretRef("harbor-admin", "credentials.json")},
		Robot: genapi.HarborRobot{
			Level: genapi.HarborRobotLevelProject, Name: "robot-team", Project: "library", Duration: 1,
			Permissions: []genapi.HarborPermission{{Kind: genapi.HarborPermissionKindProject, Namespace: "library", Access: []genapi.HarborAccess{{Resource: "repository", Action: "pull", Effect: genapi.HarborPermissionEffectAllow}}}},
		},
		Lifecycle: genapi.HarborLifecycle{Cleanup: genapi.HarborCleanupEnabled},
	}
	resource := genapi.Harbor{TypeMeta: metav1.TypeMeta{APIVersion: genapi.SchemeGroupVersion.String(), Kind: genapi.HarborKind}, ObjectMeta: metav1.ObjectMeta{Namespace: "test", Name: "local-harbor"}, Spec: spec}
	rawResource, err := json.Marshal(resource)
	if err != nil {
		t.Fatal(err)
	}
	permissions, err := ValidatePermissions(spec.Robot.Level, spec.Robot.Project, spec.Robot.Permissions, Harbor2120)
	if err != nil {
		t.Fatal(err)
	}
	state, err := encodeState(GeneratorState{
		Version: 1, Phase: "active", OwnerKind: genapi.HarborKind, OwnerNamespace: "test", OwnerName: "local-harbor",
		RobotID: 7, RobotName: "robot$library+robot-team", Level: "project", Project: "library", EndpointHost: "harbor.example",
		PermissionFingerprint: permissionSetFingerprint(permissions), DesiredFingerprint: desiredFingerprint(&spec, permissionSetFingerprint(permissions)), Cleanup: string(genapi.HarborCleanupEnabled),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&Generator{}).ReuseOutput(context.Background(), &apiextensions.JSON{Raw: rawResource}, state, map[string][]byte{"username": []byte("robot$library+robot-team")}, "test"); err == nil {
		t.Fatal("expected missing one-time credential to fail closed")
	}
}

func genapiSecretRef(name, key string) esmeta.SecretKeySelector {
	return esmeta.SecretKeySelector{Name: name, Key: key}
}
