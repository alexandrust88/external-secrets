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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	genapi "github.com/external-secrets/external-secrets/apis/generators/v1alpha1"
)

var harborNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$`)

type resourceIdentity struct {
	Kind      string
	Namespace string
	Name      string
}

func identityFromResource(raw []byte) (resourceIdentity, error) {
	var envelope struct {
		Kind     string `json:"kind"`
		Metadata struct {
			Namespace string `json:"namespace"`
			Name      string `json:"name"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return resourceIdentity{}, newError(ErrValidation, "generator resource is not valid JSON")
	}
	if envelope.Kind == "" || envelope.Metadata.Name == "" || envelope.Metadata.Namespace == "" {
		return resourceIdentity{}, newError(ErrValidation, "generator metadata kind, namespace, and name are required")
	}
	return resourceIdentity{Kind: envelope.Kind, Namespace: envelope.Metadata.Namespace, Name: envelope.Metadata.Name}, nil
}

func validateRobotName(name string) error {
	if !harborNamePattern.MatchString(name) {
		return newError(ErrValidation, "robot name must contain only letters, digits, '.', '_' or '-' and be at most 255 characters")
	}
	return nil
}

func robotName(spec genapi.HarborRobot, identity resourceIdentity, permissionFingerprint string) (string, error) {
	if spec.Name != "" && spec.GeneratedNamePrefix != "" {
		return "", newError(ErrValidation, "robot.name and robot.generatedNamePrefix are mutually exclusive")
	}
	if spec.Name != "" {
		if err := validateRobotName(spec.Name); err != nil {
			return "", err
		}
		return spec.Name, nil
	}
	prefix := spec.GeneratedNamePrefix
	if prefix == "" {
		prefix = "eso-harbor"
	}
	prefix = strings.TrimRight(prefix, "-._")
	if prefix == "" {
		return "", newError(ErrValidation, "robot.generatedNamePrefix must contain a valid name prefix")
	}
	digest := sha256.Sum256([]byte(identity.Kind + "/" + identity.Namespace + "/" + identity.Name + "/" + permissionFingerprint))
	name := fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(digest[:])[:16])
	if len(name) > 255 {
		name = name[:255]
	}
	if err := validateRobotName(name); err != nil {
		return "", err
	}
	return name, nil
}
