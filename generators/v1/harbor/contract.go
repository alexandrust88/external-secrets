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
	"strings"
)

// ContractVersion is an exact Harbor patch version. Minor-line matching is
// intentionally not supported: endpoint and response behavior is selected by
// the patch record only.
type ContractVersion string

const (
	Harbor2120 ContractVersion = "2.12.0"
	Harbor2130 ContractVersion = "2.13.0"
	Harbor2140 ContractVersion = "2.14.0"
	Harbor2152 ContractVersion = "2.15.2"
)

// Operation identifies a Harbor operation which must be present in the
// selected contract before the client may invoke it.
type Operation string

const (
	OperationCreate Operation = "create"
	OperationRead   Operation = "read"
	OperationLookup Operation = "lookup"
	OperationDelete Operation = "delete"
)

// HarborContract is the immutable, reviewed subset of a Harbor patch API.
type HarborContract struct {
	Version       ContractVersion
	SwaggerSHA256 string
	BasePath      string
	Operations    map[Operation]bool
}

var contracts = map[ContractVersion]HarborContract{
	Harbor2120: {Version: Harbor2120, SwaggerSHA256: "19560cc3847e198e11f959003e1cb8201b1d536a0ace6950e8ffe2aea39a5555", BasePath: "/api/v2.0", Operations: supportedOperations()},
	Harbor2130: {Version: Harbor2130, SwaggerSHA256: "bc7d53579ff211c8a965811d8f55d208c7d3cf1620665f1eca9380e10ed3d6a1", BasePath: "/api/v2.0", Operations: supportedOperations()},
	Harbor2140: {Version: Harbor2140, SwaggerSHA256: "cd0a8facbc42efb1f93a396cfcd33800d7925830781004e1e4b7373c33133d9a", BasePath: "/api/v2.0", Operations: supportedOperations()},
	Harbor2152: {Version: Harbor2152, SwaggerSHA256: "9be2b505d4c6baba40e6d646eac2b0aa4ff11f938727ae1eaa491ca01ebf71c7", BasePath: "/api/v2.0", Operations: supportedOperations()},
}

func supportedOperations() map[Operation]bool {
	return map[Operation]bool{
		OperationCreate: true,
		OperationRead:   true,
		OperationLookup: true,
		OperationDelete: true,
	}
}

// ContractFor selects an exact patch contract. Harbor's systeminfo endpoint
// appends a build/revision suffix to the patch version in released images
// (for example, v2.12.0-9da38ae0); that suffix does not select a different
// API contract. Unknown, abbreviated, or empty versions are rejected before
// any mutating request.
func ContractFor(version string) (HarborContract, error) {
	version = strings.TrimPrefix(version, "v")
	for candidate, contract := range contracts {
		base := string(candidate)
		if version == base || (strings.HasPrefix(version, base+"-") && len(version) > len(base)+1) {
			return contract, nil
		}
	}
	return HarborContract{}, newError(ErrUnsupportedVersion, "unsupported Harbor version")
}

func (c HarborContract) supports(op Operation) error {
	if !c.Operations[op] {
		return newError(ErrUnsupportedOperation, fmt.Sprintf("operation %q is not supported by the selected Harbor contract", op))
	}
	return nil
}
