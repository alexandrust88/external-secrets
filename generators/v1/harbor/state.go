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
	"encoding/json"
	"time"

	apiextensions "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
)

// GeneratorState contains only non-secret ownership and lifecycle data.
// Credentials and credential-derived values must never be added here.
type GeneratorState struct {
	Version               int        `json:"version"`
	Phase                 string     `json:"phase"`
	OwnerKind             string     `json:"ownerKind"`
	OwnerNamespace        string     `json:"ownerNamespace"`
	OwnerName             string     `json:"ownerName"`
	RobotID               int64      `json:"robotID"`
	RobotName             string     `json:"robotName"`
	Level                 string     `json:"level"`
	Project               string     `json:"project,omitempty"`
	EndpointHost          string     `json:"endpointHost"`
	PermissionFingerprint string     `json:"permissionFingerprint"`
	DesiredFingerprint    string     `json:"desiredFingerprint"`
	CreatedAt             time.Time  `json:"createdAt"`
	ExpiresAt             *time.Time `json:"expiresAt,omitempty"`
	Cleanup               string     `json:"cleanup"`
}

func encodeState(state GeneratorState) (*apiextensions.JSON, error) {
	raw, err := json.Marshal(state)
	if err != nil {
		return nil, err
	}
	return &apiextensions.JSON{Raw: raw}, nil
}

func decodeState(raw *apiextensions.JSON) (GeneratorState, error) {
	if raw == nil || len(raw.Raw) == 0 {
		return GeneratorState{}, newError(ErrStateConflict, "generator state is missing")
	}
	var state GeneratorState
	if err := json.Unmarshal(raw.Raw, &state); err != nil {
		return GeneratorState{}, newError(ErrStateConflict, "generator state is malformed")
	}
	if state.Version != 1 || state.OwnerKind == "" || state.OwnerNamespace == "" || state.OwnerName == "" || state.RobotID <= 0 || state.RobotName == "" || state.Phase != "active" || (state.Level != "project" && state.Level != "system") || state.PermissionFingerprint == "" || state.DesiredFingerprint == "" || (state.Cleanup != "enabled" && state.Cleanup != "disabled") {
		return GeneratorState{}, newError(ErrStateConflict, "generator state is incomplete")
	}
	return state, nil
}
