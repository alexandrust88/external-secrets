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

// Package harbor implements a contract-gated Harbor robot-account generator.
package harbor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	apiextensions "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	genapi "github.com/external-secrets/external-secrets/apis/generators/v1alpha1"
	esmeta "github.com/external-secrets/external-secrets/apis/meta/v1"
	"github.com/external-secrets/external-secrets/runtime/esutils/resolvers"
)

// Generator implements Harbor robot-account generation.
type Generator struct{}

func (g *Generator) Generate(ctx context.Context, jsonSpec *apiextensions.JSON, kube client.Client, namespace string) (outputs map[string][]byte, providerState genapi.GeneratorProviderState, generateErr error) {
	spec, err := parseSpec(jsonSpec)
	if err != nil {
		return nil, nil, err
	}
	if err := validateSpec(spec); err != nil {
		return nil, nil, err
	}
	identity, err := identityFromResource(jsonSpec.Raw)
	if err != nil {
		return nil, nil, err
	}
	version := Harbor2120
	permissions, err := ValidatePermissions(spec.Robot.Level, spec.Robot.Project, spec.Robot.Permissions, version)
	if err != nil {
		return nil, nil, err
	}
	permissionFingerprint := permissionSetFingerprint(permissions)
	name, err := robotName(spec.Robot, identity, permissionFingerprint)
	if err != nil {
		return nil, nil, err
	}
	cl, err := newHTTPClient(ctx, *spec, kube, namespace)
	if err != nil {
		return nil, nil, err
	}
	info, err := cl.SystemInfo(ctx)
	if err != nil {
		return nil, nil, err
	}
	contract, err := ContractFor(info.HarborVersion)
	if err != nil {
		return nil, nil, err
	}
	if err := cl.SelectContract(contract.Version); err != nil {
		return nil, nil, err
	}
	// Re-run against the selected exact contract. This makes version selection a
	// pre-mutation gate even when a future patch changes the catalog.
	permissions, err = ValidatePermissions(spec.Robot.Level, spec.Robot.Project, spec.Robot.Permissions, contract.Version)
	if err != nil {
		return nil, nil, err
	}
	permissionFingerprint = permissionSetFingerprint(permissions)
	name, err = robotName(spec.Robot, identity, permissionFingerprint)
	if err != nil {
		return nil, nil, err
	}

	customSecret := ""
	if spec.Robot.Secret != nil {
		customSecret, err = resolvers.SecretKeyRef(ctx, kube, resolvers.EmptyStoreKind, namespace, spec.Robot.Secret)
	} else if spec.Robot.SecretWO != nil {
		customSecret, err = resolvers.SecretKeyRef(ctx, kube, resolvers.EmptyStoreKind, namespace, spec.Robot.SecretWO)
	}
	if err != nil {
		return nil, nil, newError(ErrAuthentication, "custom robot credential could not be resolved")
	}

	created, err := cl.CreateRobot(ctx, RobotCreateRequest{Name: name, Description: spec.Robot.Description, Secret: customSecret, Level: spec.Robot.Level, Disable: spec.Robot.Disable, Duration: spec.Robot.Duration, Permissions: permissions})
	if err != nil {
		return nil, nil, err
	}
	cleanupCreated := true
	defer func() {
		if !cleanupCreated {
			return
		}
		if cleanupErr := cl.DeleteRobot(ctx, created.ID); cleanupErr != nil {
			generateErr = newError(ErrCleanup, "Harbor credential creation failed and immediate revocation failed")
		}
		outputs = nil
		providerState = nil
	}()
	if spec.Robot.Duration > 0 && created.ExpiresAt == nil {
		return nil, nil, newError(ErrContract, "Harbor create response omitted the required credential expiry")
	}
	outputs = map[string][]byte{"username": []byte(created.Name), "password": []byte(created.Secret)}
	if spec.Output.DockerConfig.Enabled {
		docker, dockerErr := dockerConfigJSON(spec.Output.RegistryHost, created.Name, created.Secret)
		if dockerErr != nil {
			return nil, nil, dockerErr
		}
		key := spec.Output.DockerConfig.Key
		if key == "" {
			key = ".dockerconfigjson"
		}
		outputs[key] = docker
	}
	state := GeneratorState{Version: 1, Phase: "active", OwnerKind: identity.Kind, OwnerNamespace: identity.Namespace, OwnerName: identity.Name, RobotID: created.ID, RobotName: created.Name, Level: string(spec.Robot.Level), Project: spec.Robot.Project, EndpointHost: endpointHost(spec.Endpoint.URL), PermissionFingerprint: permissionFingerprint, DesiredFingerprint: desiredFingerprint(spec, permissionFingerprint), CreatedAt: time.Now().UTC(), Cleanup: string(spec.Lifecycle.Cleanup)}
	if created.ExpiresAt != nil {
		expiresAt := created.ExpiresAt.Time
		state.ExpiresAt = &expiresAt
	}
	encoded, err := encodeState(state)
	if err != nil {
		return nil, nil, err
	}
	cleanupCreated = false
	return outputs, encoded, nil
}

// ReuseOutput returns the already-published credential without contacting
// Harbor. A one-time Harbor secret cannot be reconstructed from GeneratorState;
// creating another robot during a normal ESO refresh would therefore leak an
// untracked account. Reuse is allowed only when the state, target output, and
// current desired configuration all match. Any inconsistency fails closed and
// leaves the existing account for explicit cleanup or an approved rotation.
func (g *Generator) ReuseOutput(_ context.Context, jsonSpec *apiextensions.JSON, rawState genapi.GeneratorProviderState, targetData map[string][]byte, namespace string) (map[string][]byte, error) {
	spec, err := parseSpec(jsonSpec)
	if err != nil {
		return nil, err
	}
	if err := validateSpec(spec); err != nil {
		return nil, err
	}
	state, err := decodeState(rawState)
	if err != nil {
		return nil, err
	}
	identity, err := identityFromResource(jsonSpec.Raw)
	if err != nil {
		return nil, err
	}
	if identity.Namespace != namespace || state.OwnerKind != identity.Kind || state.OwnerNamespace != identity.Namespace || state.OwnerName != identity.Name {
		return nil, newError(ErrStateConflict, "Harbor output state owner does not match the current resource")
	}
	permissions, err := ValidatePermissions(spec.Robot.Level, spec.Robot.Project, spec.Robot.Permissions, Harbor2120)
	if err != nil {
		return nil, err
	}
	if state.Level != string(spec.Robot.Level) || state.Project != spec.Robot.Project || state.EndpointHost != endpointHost(spec.Endpoint.URL) || state.PermissionFingerprint != permissionSetFingerprint(permissions) || state.DesiredFingerprint != desiredFingerprint(spec, permissionSetFingerprint(permissions)) {
		return nil, newError(ErrStateConflict, "Harbor output state does not match the current desired configuration")
	}
	if state.Cleanup != string(spec.Lifecycle.Cleanup) {
		return nil, newError(ErrStateConflict, "Harbor output state cleanup policy changed without an approved rotation")
	}
	if state.ExpiresAt != nil {
		renewalWindow := time.Duration(0)
		if spec.Lifecycle.RenewalWindow != "" {
			renewalWindow, err = time.ParseDuration(spec.Lifecycle.RenewalWindow)
			if err != nil {
				return nil, newError(ErrValidation, "lifecycle.renewalWindow is not a valid duration")
			}
		}
		if !time.Now().UTC().Before(state.ExpiresAt.Add(-renewalWindow)) {
			return nil, newError(ErrStateConflict, "Harbor credential reached its renewal window; refusing to create an untracked replacement")
		}
	} else if spec.Robot.Duration > 0 {
		return nil, newError(ErrStateConflict, "Harbor output state has no expiry for a finite-lived credential")
	}

	username, usernameOK := targetData["username"]
	password, passwordOK := targetData["password"]
	if !usernameOK || !passwordOK || len(username) == 0 || len(password) == 0 || string(username) != state.RobotName {
		return nil, newError(ErrStateConflict, "owned Harbor target Secret does not contain the state-bound credential")
	}
	outputs := map[string][]byte{
		"username": append([]byte(nil), username...),
		"password": append([]byte(nil), password...),
	}
	if spec.Output.DockerConfig.Enabled {
		key := spec.Output.DockerConfig.Key
		if key == "" {
			key = ".dockerconfigjson"
		}
		rawDocker, ok := targetData[key]
		if !ok {
			return nil, newError(ErrStateConflict, "owned Harbor target Secret is missing its Docker config output")
		}
		docker, parseErr := parseDockerConfig(rawDocker)
		if parseErr != nil {
			return nil, newError(ErrStateConflict, "owned Harbor target Secret has invalid Docker config output")
		}
		host, hostErr := normalizeRegistryHost(spec.Output.RegistryHost)
		if hostErr != nil {
			return nil, hostErr
		}
		auth, ok := docker.Auths[host]
		if !ok || auth.Username != string(username) || auth.Password != string(password) {
			return nil, newError(ErrStateConflict, "owned Harbor Docker config is not bound to the state credential")
		}
		outputs[key] = append([]byte(nil), rawDocker...)
	}
	return outputs, nil
}

func (g *Generator) Cleanup(ctx context.Context, jsonSpec *apiextensions.JSON, previousState genapi.GeneratorProviderState, kube client.Client, namespace string) error {
	spec, err := parseSpec(jsonSpec)
	if err != nil {
		return err
	}
	state, err := decodeState(previousState)
	if err != nil {
		return err
	}
	identity, err := identityFromResource(jsonSpec.Raw)
	if err != nil {
		return err
	}
	if state.OwnerKind != identity.Kind || state.OwnerNamespace != identity.Namespace || state.OwnerName != identity.Name {
		return newError(ErrStateConflict, "Harbor generator state owner does not match the current resource")
	}
	if spec.Lifecycle.Cleanup == genapi.HarborCleanupDisabled || state.Cleanup == string(genapi.HarborCleanupDisabled) {
		return nil
	}
	cl, err := newHTTPClient(ctx, *spec, kube, namespace)
	if err != nil {
		return err
	}
	info, err := cl.SystemInfo(ctx)
	if err != nil {
		return err
	}
	contract, err := ContractFor(info.HarborVersion)
	if err != nil {
		return err
	}
	if err := cl.SelectContract(contract.Version); err != nil {
		return err
	}
	robot, err := cl.GetRobot(ctx, state.RobotID)
	if e, ok := err.(*Error); ok && e.Kind == ErrNotFound {
		return nil
	}
	if err != nil {
		return err
	}
	if robot.Name != state.RobotName || robot.Level != genapi.HarborRobotLevel(state.Level) {
		return newError(ErrStateConflict, "Harbor robot identity does not match generator state")
	}
	if len(robot.Permissions) == 0 || permissionSetFingerprint(robot.Permissions) != state.PermissionFingerprint {
		return newError(ErrStateConflict, "Harbor robot permissions do not match generator state")
	}
	if err := cl.DeleteRobot(ctx, state.RobotID); err != nil {
		return fmt.Errorf("%w: Harbor cleanup failed", err)
	}
	return nil
}

func parseSpec(raw *apiextensions.JSON) (*genapi.HarborSpec, error) {
	if raw == nil || len(raw.Raw) == 0 {
		return nil, newError(ErrValidation, "Harbor generator spec is empty")
	}
	var generator genapi.Harbor
	if err := json.Unmarshal(raw.Raw, &generator); err != nil {
		return nil, newError(ErrValidation, "Harbor generator spec is malformed")
	}
	return &generator.Spec, nil
}

func validateSpec(spec *genapi.HarborSpec) error {
	if spec.Endpoint.URL == "" {
		return newError(ErrValidation, "endpoint.url is required")
	}
	if spec.Endpoint.VerifyTLS == nil {
		return newError(ErrValidation, "endpoint.verifyTLS must be explicit")
	}
	if spec.Endpoint.UnsafeSkipTLSVerify && *spec.Endpoint.VerifyTLS {
		return newError(ErrValidation, "endpoint.unsafeSkipTLSVerify requires endpoint.verifyTLS=false")
	}
	if spec.Endpoint.CARef != nil {
		if err := validateSecretRef(*spec.Endpoint.CARef, "endpoint.caRef"); err != nil {
			return err
		}
	}
	if err := validateSecretRef(spec.AdministratorCredential.SecretRef, "administratorCredential.secretRef"); err != nil {
		return err
	}
	if spec.Robot.Level != genapi.HarborRobotLevelProject && spec.Robot.Level != genapi.HarborRobotLevelSystem {
		return newError(ErrValidation, "robot.level must be project or system")
	}
	if spec.Robot.Level == genapi.HarborRobotLevelProject && spec.Robot.Project == "" {
		return newError(ErrValidation, "robot.project is required for project-level robots")
	}
	if spec.Robot.Level == genapi.HarborRobotLevelSystem && spec.Robot.Project != "" {
		return newError(ErrValidation, "robot.project is not permitted for system-level robots")
	}
	if spec.Robot.Secret != nil && spec.Robot.SecretWO != nil {
		return newError(ErrValidation, "robot.secret and robot.secretWO are mutually exclusive")
	}
	if spec.Robot.Secret != nil {
		if err := validateSecretRef(*spec.Robot.Secret, "robot.secret"); err != nil {
			return err
		}
	}
	if spec.Robot.SecretWO != nil {
		if err := validateSecretRef(*spec.Robot.SecretWO, "robot.secretWO"); err != nil {
			return err
		}
		if spec.Robot.SecretWOVersion == "" {
			return newError(ErrValidation, "robot.secretWOVersion is required with robot.secretWO")
		}
	} else if spec.Robot.SecretWOVersion != "" {
		return newError(ErrValidation, "robot.secretWOVersion requires robot.secretWO")
	}
	if spec.Robot.Duration == 0 || spec.Robot.Duration < -1 {
		return newError(ErrValidation, "robot.duration must be -1 or a positive number of days")
	}
	if spec.Output.DockerConfig.Enabled {
		if spec.Output.RegistryHost == "" {
			return newError(ErrValidation, "output.registryHost is required when dockerConfig is enabled")
		}
		key := spec.Output.DockerConfig.Key
		if key == "username" || key == "password" {
			return newError(ErrValidation, "dockerConfig.key cannot overwrite username or password")
		}
	}
	if spec.Lifecycle.Cleanup != genapi.HarborCleanupEnabled && spec.Lifecycle.Cleanup != genapi.HarborCleanupDisabled {
		return newError(ErrValidation, "lifecycle.cleanup must be explicit")
	}
	if spec.Lifecycle.RenewalWindow != "" {
		duration, err := time.ParseDuration(spec.Lifecycle.RenewalWindow)
		if err != nil || duration <= 0 {
			return newError(ErrValidation, "lifecycle.renewalWindow is not a valid duration")
		}
	}
	return nil
}

func validateSecretRef(ref esmeta.SecretKeySelector, field string) error {
	if ref.Name == "" || ref.Key == "" || ref.Namespace != nil {
		return newError(ErrValidation, field+" must be a same-namespace name/key reference")
	}
	return nil
}

func endpointHost(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(parsed.Host)
}

func fingerprint(value any) string {
	raw, _ := json.Marshal(value)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func desiredFingerprint(spec *genapi.HarborSpec, permissionFingerprint string) string {
	return fingerprint(struct {
		Endpoint, EndpointCA, Level, Project, Name, Prefix, Description, Duration, Disable, Permission string
		Output, DockerKey, Secret, SecretWO, SecretWOVersion, Cleanup, RenewalWindow                   string
		DockerEnabled, VerifyTLS, UnsafeSkipTLSVerify                                                  bool
	}{
		Endpoint: endpointHost(spec.Endpoint.URL), EndpointCA: secretRefIdentity(spec.Endpoint.CARef), Level: string(spec.Robot.Level), Project: spec.Robot.Project,
		Name: spec.Robot.Name, Prefix: spec.Robot.GeneratedNamePrefix, Description: spec.Robot.Description,
		Duration: fmt.Sprint(spec.Robot.Duration), Disable: fmt.Sprint(spec.Robot.Disable), Permission: permissionFingerprint,
		Output: spec.Output.RegistryHost, DockerKey: spec.Output.DockerConfig.Key,
		Secret: secretRefIdentity(spec.Robot.Secret), SecretWO: secretRefIdentity(spec.Robot.SecretWO),
		SecretWOVersion: spec.Robot.SecretWOVersion, Cleanup: string(spec.Lifecycle.Cleanup), RenewalWindow: spec.Lifecycle.RenewalWindow,
		DockerEnabled: spec.Output.DockerConfig.Enabled, VerifyTLS: spec.Endpoint.VerifyTLS != nil && *spec.Endpoint.VerifyTLS, UnsafeSkipTLSVerify: spec.Endpoint.UnsafeSkipTLSVerify,
	})
}

func secretRefIdentity(ref *esmeta.SecretKeySelector) string {
	if ref == nil {
		return ""
	}
	return ref.Name + "/" + ref.Key
}

func NewGenerator() genapi.Generator             { return &Generator{} }
func Kind() string                               { return genapi.HarborKind }
func (g *Generator) RequiresOutputHandoff() bool { return true }

var _ genapi.OutputHandoffGenerator = (*Generator)(nil)
var _ genapi.OutputReuseGenerator = (*Generator)(nil)
