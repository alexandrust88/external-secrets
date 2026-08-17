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

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	esmeta "github.com/external-secrets/external-secrets/apis/meta/v1"
)

// HarborRobotLevel identifies the scope of a Harbor robot account.
// +kubebuilder:validation:Enum=project;system
type HarborRobotLevel string

const (
	HarborRobotLevelProject HarborRobotLevel = "project"
	HarborRobotLevelSystem  HarborRobotLevel = "system"
)

// HarborPermissionKind identifies the scope represented by a permission entry.
// +kubebuilder:validation:Enum=project;system
type HarborPermissionKind string

const (
	HarborPermissionKindProject HarborPermissionKind = "project"
	HarborPermissionKindSystem  HarborPermissionKind = "system"
)

// HarborPermissionEffect is deliberately explicit. Harbor API support is
// checked by the versioned permission catalog before any mutation.
// +kubebuilder:validation:Enum=allow;deny
type HarborPermissionEffect string

const (
	HarborPermissionEffectAllow HarborPermissionEffect = "allow"
	HarborPermissionEffectDeny  HarborPermissionEffect = "deny"
)

// HarborCleanupMode controls whether owned Harbor accounts are revoked when
// ESO disposes of generator state.
// +kubebuilder:validation:Enum=enabled;disabled
type HarborCleanupMode string

const (
	HarborCleanupEnabled  HarborCleanupMode = "enabled"
	HarborCleanupDisabled HarborCleanupMode = "disabled"
)

// HarborSpec configures a Harbor robot-account generator.
type HarborSpec struct {
	// Endpoint is the Harbor API endpoint and trust policy.
	Endpoint HarborEndpoint `json:"endpoint"`
	// AdministratorCredential is the same-namespace Secret containing the
	// Harbor administrator username and password.
	AdministratorCredential HarborAdministratorCredential `json:"administratorCredential"`
	// Robot contains the desired robot-account identity and permissions.
	Robot HarborRobot `json:"robot"`
	// Output controls the generated registry Secret keys.
	Output HarborOutput `json:"output"`
	// Lifecycle controls cleanup and renewal behavior.
	Lifecycle HarborLifecycle `json:"lifecycle"`
}

// HarborEndpoint describes the Harbor URL and TLS policy.
// +kubebuilder:validation:XValidation:rule="self.verifyTLS == true || self.unsafeSkipTLSVerify",message="endpoint.verifyTLS must be true unless unsafeSkipTLSVerify is explicitly enabled"
type HarborEndpoint struct {
	// +kubebuilder:validation:Format=uri
	// +kubebuilder:validation:MinLength=1
	URL string `json:"url"`
	// CARef is an optional same-namespace CA bundle reference.
	// +optional
	CARef *esmeta.SecretKeySelector `json:"caRef,omitempty"`
	// VerifyTLS must be explicitly true for a normal connection.
	// +kubebuilder:validation:Required
	VerifyTLS *bool `json:"verifyTLS,omitempty"`
	// UnsafeSkipTLSVerify requires VerifyTLS=false and is never implicit.
	UnsafeSkipTLSVerify bool `json:"unsafeSkipTLSVerify,omitempty"`
}

// HarborAdministratorCredential references the administrator Secret.
type HarborAdministratorCredential struct {
	SecretRef esmeta.SecretKeySelector `json:"secretRef"`
}

// HarborRobot describes a project- or system-level robot account.
// +kubebuilder:validation:XValidation:rule="!has(self.name) || !has(self.generatedNamePrefix) || size(self.name) == 0 || size(self.generatedNamePrefix) == 0",message="robot.name and robot.generatedNamePrefix are mutually exclusive"
// +kubebuilder:validation:XValidation:rule="(self.level == 'project' && has(self.project) && size(self.project) > 0) || (self.level == 'system' && (!has(self.project) || size(self.project) == 0))",message="robot.project must be set for project robots and empty for system robots"
// +kubebuilder:validation:XValidation:rule="!(has(self.secret) && has(self.secretWO))",message="robot.secret and robot.secretWO are mutually exclusive"
// +kubebuilder:validation:XValidation:rule="(!has(self.secretWO) && (!has(self.secretWOVersion) || size(self.secretWOVersion) == 0)) || (has(self.secretWO) && has(self.secretWOVersion) && size(self.secretWOVersion) > 0)",message="robot.secretWOVersion must be supplied exactly with robot.secretWO"
// +kubebuilder:validation:XValidation:rule="self.duration == -1 || self.duration > 0",message="robot.duration must be -1 or a positive number of days"
type HarborRobot struct {
	Level HarborRobotLevel `json:"level"`
	// Name and GeneratedNamePrefix are mutually exclusive.
	// +optional
	// +kubebuilder:validation:MaxLength=255
	Name string `json:"name,omitempty"`
	// +optional
	// +kubebuilder:validation:MaxLength=255
	GeneratedNamePrefix string `json:"generatedNamePrefix,omitempty"`
	// +optional
	Description string `json:"description,omitempty"`
	Disable     bool   `json:"disable,omitempty"`
	// Duration is measured in Harbor days. -1 means no expiry only when the
	// selected Harbor contract permits it.
	Duration int32 `json:"duration"`
	// Optional custom secret material. It is read only from the referenced
	// Secret and is never persisted in generator state.
	// +optional
	Secret *esmeta.SecretKeySelector `json:"secret,omitempty"`
	// +optional
	SecretWO *esmeta.SecretKeySelector `json:"secretWO,omitempty"`
	// SecretWOVersion is a non-secret trigger for write-only rotation.
	// +optional
	SecretWOVersion string `json:"secretWOVersion,omitempty"`
	// Project is required for project-level robots.
	// +optional
	Project string `json:"project,omitempty"`
	// +kubebuilder:validation:MinItems=1
	Permissions []HarborPermission `json:"permissions"`
}

// HarborPermission is one Harbor RBAC permission entry.
type HarborPermission struct {
	Kind      HarborPermissionKind `json:"kind"`
	Namespace string               `json:"namespace"`
	// +kubebuilder:validation:MinItems=1
	Access []HarborAccess `json:"access"`
}

// HarborAccess is one resource/action/effect tuple.
type HarborAccess struct {
	Resource string                 `json:"resource"`
	Action   string                 `json:"action"`
	Effect   HarborPermissionEffect `json:"effect,omitempty"`
}

// HarborOutput controls registry-compatible output.
// +kubebuilder:validation:XValidation:rule="!has(self.dockerConfig) || !has(self.dockerConfig.key) || (self.dockerConfig.key != 'username' && self.dockerConfig.key != 'password')",message="output.dockerConfig.key cannot overwrite username or password"
type HarborOutput struct {
	RegistryHost string             `json:"registryHost"`
	DockerConfig HarborDockerConfig `json:"dockerConfig,omitempty"`
}

// HarborDockerConfig controls optional Docker config JSON output.
type HarborDockerConfig struct {
	Enabled bool   `json:"enabled,omitempty"`
	Key     string `json:"key,omitempty"`
}

// HarborLifecycle controls cleanup and renewal.
type HarborLifecycle struct {
	Cleanup       HarborCleanupMode `json:"cleanup"`
	RenewalWindow string            `json:"renewalWindow,omitempty"`
}

// Harbor is a namespaced Harbor robot-account generator.
// +kubebuilder:object:root=true
// +kubebuilder:storageversion
// +kubebuilder:subresource:status
// +kubebuilder:metadata:labels="external-secrets.io/component=controller"
// +kubebuilder:resource:scope=Namespaced,categories={external-secrets, external-secrets-generators}
type Harbor struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec HarborSpec `json:"spec,omitempty"`
}

// +kubebuilder:object:root=true

// HarborList contains Harbor generators.
type HarborList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Harbor `json:"items"`
}
