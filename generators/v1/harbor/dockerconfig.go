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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

type dockerConfig struct {
	Auths map[string]dockerAuth `json:"auths"`
}

type dockerAuth struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Auth     string `json:"auth"`
}

func normalizeRegistryHost(raw string) (string, error) {
	host := strings.TrimSpace(raw)
	if host == "" {
		return "", newError(ErrValidation, "output.registryHost must not be empty")
	}
	if strings.ContainsAny(host, " \t\r\n") {
		return "", newError(ErrValidation, "output.registryHost must not contain whitespace")
	}
	if !strings.Contains(host, "://") {
		host = "https://" + host
	}
	parsed, err := url.Parse(host)
	if err != nil || parsed.Host == "" || parsed.Path != "" && parsed.Path != "/" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", newError(ErrValidation, "output.registryHost must be a host, not a URL path")
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return "", newError(ErrValidation, "output.registryHost has an unsupported scheme")
	}
	return strings.ToLower(strings.TrimSuffix(parsed.Host, "/")), nil
}

func dockerConfigJSON(registry, username, password string) ([]byte, error) {
	host, err := normalizeRegistryHost(registry)
	if err != nil {
		return nil, err
	}
	if username == "" || password == "" {
		return nil, newError(ErrContract, "Harbor did not return a complete registry credential")
	}
	auth := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
	doc := dockerConfig{Auths: map[string]dockerAuth{host: {Username: username, Password: password, Auth: auth}}}
	return json.Marshal(doc)
}

func parseDockerConfig(raw []byte) (dockerConfig, error) {
	var doc dockerConfig
	if err := json.Unmarshal(raw, &doc); err != nil {
		return dockerConfig{}, newError(ErrValidation, "docker config is not valid JSON")
	}
	if len(doc.Auths) != 1 {
		return dockerConfig{}, newError(ErrValidation, "docker config must contain exactly one auth entry")
	}
	normalized := make(map[string]dockerAuth, 1)
	for host, auth := range doc.Auths {
		canonicalHost, err := normalizeRegistryHost(host)
		if err != nil {
			return dockerConfig{}, fmt.Errorf("invalid docker auth host: %w", err)
		}
		if _, exists := normalized[canonicalHost]; exists {
			return dockerConfig{}, newError(ErrValidation, "docker config contains duplicate canonical auth hosts")
		}
		if auth.Username == "" || auth.Password == "" || auth.Auth == "" {
			return dockerConfig{}, newError(ErrValidation, "docker auth entries must contain username, password, and auth")
		}
		decoded, err := base64.StdEncoding.DecodeString(auth.Auth)
		if err != nil || string(decoded) != auth.Username+":"+auth.Password {
			return dockerConfig{}, newError(ErrValidation, "docker auth encoding does not match username and password")
		}
		normalized[canonicalHost] = auth
	}
	doc.Auths = normalized
	return doc, nil
}
