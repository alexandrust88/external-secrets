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
	"fmt"
	"slices"
	"sort"
	"strings"

	genapi "github.com/external-secrets/external-secrets/apis/generators/v1alpha1"
)

var candidateActions = []string{"*", "pull", "push", "create", "read", "update", "delete", "list", "operate", "scanner-pull", "stop"}
var candidateResources = []string{"*", "configuration", "label", "log", "ldap-user", "member", "metadata", "quota", "repository", "tag-retention", "immutable-tag", "robot", "notification-policy", "scan", "sbom", "scanner", "artifact", "tag", "accessory", "artifact-addition", "artifact-label", "preheat-policy", "preheat-instance", "self", "audit-log", "catalog", "project", "user", "user-group", "registry", "replication", "distribution", "garbage-collection", "replication-adapter", "replication-policy", "scan-all", "system-volumes", "purge-audit", "export-cve", "jobservice-monitor", "security-hub"}

// CatalogClassification distinguishes source vocabulary from proven robot API
// support. Only CatalogRobotAPISupported is accepted by ValidatePermissions.
type CatalogClassification string

const (
	CatalogRobotAPISupported     CatalogClassification = "robot-api-supported"
	CatalogVocabularyOnly        CatalogClassification = "vocabulary-only"
	CatalogBuiltinPolicyOnly     CatalogClassification = "builtin-policy-reference-only"
	CatalogExplicitlyUnsupported CatalogClassification = "explicitly-unsupported"
	CatalogNeedsConfirmation     CatalogClassification = "needs-confirmation"
)

// CatalogRow is the finite, inspectable decision for one permission tuple.
type CatalogRow struct {
	Version        ContractVersion
	Kind           genapi.HarborPermissionKind
	Namespace      string
	Resource       string
	Action         string
	Effect         genapi.HarborPermissionEffect
	Classification CatalogClassification
	Reason         string
}

// Catalog returns the complete finite candidate matrix. The intentionally
// small supported set is the only set with patch-level request/response proof;
// every other row remains fail-closed.
func Catalog(version ContractVersion) []CatalogRow {
	rows := make([]CatalogRow, 0, 2*3*len(candidateResources)*len(candidateActions)*2)
	kinds := []genapi.HarborPermissionKind{genapi.HarborPermissionKindProject, genapi.HarborPermissionKindSystem}
	namespaces := []string{"/", "*", "exact-project"}
	effects := []genapi.HarborPermissionEffect{genapi.HarborPermissionEffectAllow, genapi.HarborPermissionEffectDeny}
	for _, kind := range kinds {
		for _, namespace := range namespaces {
			for _, resource := range candidateResources {
				for _, action := range candidateActions {
					for _, effect := range effects {
						classification := CatalogNeedsConfirmation
						reason := "not proven for Harbor robot accounts"
						if effect == genapi.HarborPermissionEffectDeny || resource == "*" || action == "*" || namespace == "*" || namespace == "/" && kind == genapi.HarborPermissionKindProject {
							classification = CatalogExplicitlyUnsupported
							reason = "outside the approved least-privilege project scope"
						} else if kind == genapi.HarborPermissionKindProject && namespace == "exact-project" && resource == "repository" && (action == "pull" || action == "push") && effect == genapi.HarborPermissionEffectAllow {
							classification = CatalogRobotAPISupported
							reason = "covered by the approved project repository fixture"
						}
						rows = append(rows, CatalogRow{Version: version, Kind: kind, Namespace: namespace, Resource: resource, Action: action, Effect: effect, Classification: classification, Reason: reason})
					}
				}
			}
		}
	}
	return rows
}

// CanonicalAccess is the API-independent normalized representation.
type CanonicalAccess struct {
	Resource string                        `json:"resource"`
	Action   string                        `json:"action"`
	Effect   genapi.HarborPermissionEffect `json:"effect"`
}

type CanonicalPermission struct {
	Kind      genapi.HarborPermissionKind `json:"kind"`
	Namespace string                      `json:"namespace"`
	Access    []CanonicalAccess           `json:"access"`
}

func (p CanonicalPermission) key() string {
	parts := make([]string, 0, len(p.Access))
	for _, access := range p.Access {
		parts = append(parts, string(access.Effect)+"/"+access.Resource+"/"+access.Action)
	}
	slices.Sort(parts)
	return string(p.Kind) + "/" + p.Namespace + "/" + strings.Join(parts, ",")
}

func canonicalPermissionSet(input []CanonicalPermission) []CanonicalPermission {
	result := make([]CanonicalPermission, len(input))
	for i, permission := range input {
		result[i] = CanonicalPermission{Kind: permission.Kind, Namespace: permission.Namespace, Access: append([]CanonicalAccess(nil), permission.Access...)}
		sort.Slice(result[i].Access, func(a, b int) bool {
			left := string(result[i].Access[a].Effect) + "/" + result[i].Access[a].Resource + "/" + result[i].Access[a].Action
			right := string(result[i].Access[b].Effect) + "/" + result[i].Access[b].Resource + "/" + result[i].Access[b].Action
			return left < right
		})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].key() < result[j].key() })
	return result
}

func permissionSetFingerprint(input []CanonicalPermission) string {
	return fingerprint(canonicalPermissionSet(input))
}

// ValidatePermissions validates and canonicalizes the complete desired set.
// It rejects duplicates and never drops unsupported fields.
func ValidatePermissions(level genapi.HarborRobotLevel, project string, input []genapi.HarborPermission, version ContractVersion) ([]CanonicalPermission, error) {
	if len(input) == 0 {
		return nil, newError(ErrValidation, "robot.permissions must contain at least one entry")
	}
	knownActions := make(map[string]bool, len(candidateActions))
	for _, v := range candidateActions {
		knownActions[v] = true
	}
	knownResources := make(map[string]bool, len(candidateResources))
	for _, v := range candidateResources {
		knownResources[v] = true
	}
	seen := map[string]struct{}{}
	result := make([]CanonicalPermission, 0, len(input))
	for i, entry := range input {
		if entry.Kind != genapi.HarborPermissionKindProject && entry.Kind != genapi.HarborPermissionKindSystem {
			return nil, newError(ErrValidation, fmt.Sprintf("permissions[%d].kind is unknown", i))
		}
		if level == genapi.HarborRobotLevelProject && (entry.Kind != genapi.HarborPermissionKindProject || entry.Namespace != project) {
			return nil, newError(ErrValidation, fmt.Sprintf("permissions[%d] must use the configured project namespace", i))
		}
		if level == genapi.HarborRobotLevelSystem && entry.Kind != genapi.HarborPermissionKindSystem {
			return nil, newError(ErrValidation, fmt.Sprintf("permissions[%d] mixes project and system scope", i))
		}
		if entry.Namespace == "" || (entry.Kind == genapi.HarborPermissionKindProject && (entry.Namespace == "*" || entry.Namespace == "/")) {
			return nil, newError(ErrValidation, fmt.Sprintf("permissions[%d].namespace is outside the configured scope", i))
		}
		if len(entry.Access) == 0 {
			return nil, newError(ErrValidation, fmt.Sprintf("permissions[%d].access must not be empty", i))
		}
		access := make([]CanonicalAccess, 0, len(entry.Access))
		for j, item := range entry.Access {
			if !knownResources[item.Resource] {
				return nil, newError(ErrValidation, fmt.Sprintf("permissions[%d].access[%d].resource is unknown", i, j))
			}
			if !knownActions[item.Action] {
				return nil, newError(ErrValidation, fmt.Sprintf("permissions[%d].access[%d].action is unknown", i, j))
			}
			if item.Effect != genapi.HarborPermissionEffectAllow && item.Effect != genapi.HarborPermissionEffectDeny {
				return nil, newError(ErrValidation, fmt.Sprintf("permissions[%d].access[%d].effect is unknown", i, j))
			}
			rowSupported := item.Effect == genapi.HarborPermissionEffectAllow && entry.Kind == genapi.HarborPermissionKindProject && entry.Namespace == project && item.Resource == "repository" && (item.Action == "pull" || item.Action == "push")
			if !rowSupported {
				return nil, newError(ErrValidation, fmt.Sprintf("permissions[%d].access[%d] is unsupported by Harbor contract %s", i, j, version))
			}
			access = append(access, CanonicalAccess{Resource: item.Resource, Action: item.Action, Effect: item.Effect})
		}
		canonical := CanonicalPermission{Kind: entry.Kind, Namespace: entry.Namespace, Access: access}
		key := canonical.key()
		if _, ok := seen[key]; ok {
			return nil, newError(ErrValidation, fmt.Sprintf("permissions[%d] duplicates an earlier entry", i))
		}
		seen[key] = struct{}{}
		result = append(result, canonical)
	}
	return canonicalPermissionSet(result), nil
}
