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
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	genapi "github.com/external-secrets/external-secrets/apis/generators/v1alpha1"
	"github.com/external-secrets/external-secrets/runtime/esutils/resolvers"
)

const maxResponseBytes = 2 << 20

// HarborClient is the smallest API surface required by the generator.
type HarborClient interface {
	SystemInfo(context.Context) (SystemInfo, error)
	SelectContract(ContractVersion) error
	CreateRobot(context.Context, RobotCreateRequest) (RobotCreatedResponse, error)
	GetRobot(context.Context, int64) (RobotResponse, error)
	FindRobotByExactName(context.Context, string) (RobotResponse, error)
	DeleteRobot(context.Context, int64) error
}

type SystemInfo struct {
	HarborVersion string `json:"harbor_version"`
}

type RobotCreateRequest struct {
	Name        string                  `json:"name"`
	Description string                  `json:"description,omitempty"`
	Secret      string                  `json:"secret,omitempty"`
	Level       genapi.HarborRobotLevel `json:"level"`
	Disable     bool                    `json:"disable"`
	Duration    int32                   `json:"duration"`
	Permissions []CanonicalPermission   `json:"permissions"`
}

type RobotCreatedResponse struct {
	ID           int64            `json:"id"`
	Name         string           `json:"name"`
	Secret       string           `json:"secret"`
	CreationTime *time.Time       `json:"creation_time,omitempty"`
	ExpiresAt    *harborTimestamp `json:"expires_at,omitempty"`
}

// Harbor's RobotCreated contract represents expires_at as Unix seconds even
// though creation_time is RFC3339. Accepting the documented integer and the
// string form used by a few compatible Harbor test doubles keeps the wire
// boundary explicit without leaking that inconsistency into GeneratorState.
type harborTimestamp struct {
	time.Time
}

func (t *harborTimestamp) UnmarshalJSON(data []byte) error {
	raw := strings.TrimSpace(string(data))
	if raw == "null" || raw == "" {
		return nil
	}
	if strings.HasPrefix(raw, "\"") {
		var value string
		if err := json.Unmarshal(data, &value); err != nil {
			return err
		}
		parsed, err := time.Parse(time.RFC3339, value)
		if err != nil {
			return err
		}
		t.Time = parsed
		return nil
	}
	seconds, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return fmt.Errorf("Harbor expires_at must be Unix seconds: %w", err)
	}
	t.Time = time.Unix(seconds, 0).UTC()
	return nil
}

type RobotResponse struct {
	ID          int64                   `json:"id"`
	Name        string                  `json:"name"`
	Description string                  `json:"description,omitempty"`
	Level       genapi.HarborRobotLevel `json:"level"`
	Duration    *int32                  `json:"duration,omitempty"`
	Disable     bool                    `json:"disable"`
	Permissions []CanonicalPermission   `json:"permissions,omitempty"`
}

// UnmarshalJSON rejects credential-bearing fields on read responses. Harbor
// exposes the generated secret only on the approved create/refresh response;
// silently accepting it from GET/list would make accidental credential
// retention or diagnostics much harder to detect.
func (r *RobotResponse) UnmarshalJSON(data []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	for _, field := range []string{"secret", "password", "token"} {
		if _, ok := fields[field]; ok {
			return fmt.Errorf("credential-bearing Harbor robot response")
		}
	}
	type robotResponse RobotResponse
	var decoded robotResponse
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*r = RobotResponse(decoded)
	return nil
}

type httpClient struct {
	baseURL  *url.URL
	http     *http.Client
	username string
	password string
	contract HarborContract
}

func newHTTPClient(ctx context.Context, spec genapi.HarborSpec, kube client.Client, namespace string) (*httpClient, error) {
	endpoint, err := url.Parse(spec.Endpoint.URL)
	if err != nil || endpoint.Scheme == "" || endpoint.Host == "" || endpoint.User != nil || endpoint.Path != "" && endpoint.Path != "/" || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return nil, newError(ErrValidation, "endpoint.url must be an absolute URL without credentials, path, or query parameters")
	}
	if endpoint.Scheme != "https" && !(spec.Endpoint.UnsafeSkipTLSVerify && spec.Endpoint.VerifyTLS != nil && !*spec.Endpoint.VerifyTLS) {
		return nil, newError(ErrTLS, "Harbor endpoint must use HTTPS unless both unsafe TLS flags are explicitly set")
	}
	if spec.Endpoint.VerifyTLS == nil {
		return nil, newError(ErrValidation, "endpoint.verifyTLS must be explicit")
	}
	if !*spec.Endpoint.VerifyTLS && !spec.Endpoint.UnsafeSkipTLSVerify {
		return nil, newError(ErrTLS, "disabling TLS verification requires unsafeSkipTLSVerify=true")
	}
	if spec.Endpoint.UnsafeSkipTLSVerify && *spec.Endpoint.VerifyTLS {
		return nil, newError(ErrTLS, "unsafeSkipTLSVerify requires verifyTLS=false")
	}
	admin, err := resolvers.SecretKeyRef(ctx, kube, resolvers.EmptyStoreKind, namespace, &spec.AdministratorCredential.SecretRef)
	if err != nil {
		return nil, newError(ErrAuthentication, "administrator credential could not be resolved")
	}
	username, password, err := parseAdministratorCredential([]byte(admin))
	if err != nil {
		return nil, err
	}

	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if spec.Endpoint.CARef != nil {
		ca, resolveErr := resolvers.SecretKeyRef(ctx, kube, resolvers.EmptyStoreKind, namespace, spec.Endpoint.CARef)
		if resolveErr != nil || !roots.AppendCertsFromPEM([]byte(ca)) {
			return nil, newError(ErrTLS, "endpoint.caRef is not a valid PEM CA bundle")
		}
	}
	baseTransport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, newError(ErrTLS, "default HTTP transport is not TLS configurable")
	}
	transport := baseTransport.Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, InsecureSkipVerify: !*spec.Endpoint.VerifyTLS} //nolint:gosec // explicit two-flag opt-in is validated above
	return &httpClient{baseURL: endpoint, http: &http.Client{Transport: transport, Timeout: 30 * time.Second}, username: username, password: password}, nil
}

func parseAdministratorCredential(raw []byte) (string, string, error) {
	var credential struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.Unmarshal(raw, &credential); err != nil || credential.Username == "" || credential.Password == "" {
		return "", "", newError(ErrAuthentication, "administrator credential must be JSON containing username and password")
	}
	return credential.Username, credential.Password, nil
}

func (c *httpClient) SelectContract(version ContractVersion) error {
	contract, err := ContractFor(string(version))
	if err != nil {
		return err
	}
	c.contract = contract
	return nil
}

func (c *httpClient) SystemInfo(ctx context.Context) (SystemInfo, error) {
	var info SystemInfo
	if err := c.doJSON(ctx, http.MethodGet, "/systeminfo", nil, &info); err != nil {
		return SystemInfo{}, err
	}
	if info.HarborVersion == "" {
		return SystemInfo{}, newError(ErrContract, "Harbor systeminfo did not contain harbor_version")
	}
	return info, nil
}

func (c *httpClient) CreateRobot(ctx context.Context, request RobotCreateRequest) (RobotCreatedResponse, error) {
	if err := c.contract.supports(OperationCreate); err != nil {
		return RobotCreatedResponse{}, err
	}
	var response RobotCreatedResponse
	if err := c.doJSON(ctx, http.MethodPost, "/robots", request, &response); err != nil {
		return RobotCreatedResponse{}, err
	}
	if response.ID <= 0 || response.Name == "" || response.Secret == "" || !matchesRequestedRobotName(response.Name, request) {
		// If Harbor returned a trustworthy account identity, revoke it before
		// returning the contract error. Never delete by an unverified ID/name.
		if response.ID > 0 && matchesRequestedRobotName(response.Name, request) {
			if deleteErr := c.DeleteRobot(ctx, response.ID); deleteErr != nil {
				return RobotCreatedResponse{}, newError(ErrCleanup, "Harbor returned an invalid create response and immediate revocation failed")
			}
		}
		return RobotCreatedResponse{}, newError(ErrContract, "Harbor create response omitted the one-time robot credential")
	}
	return response, nil
}

func matchesRequestedRobotName(responseName string, request RobotCreateRequest) bool {
	suffix := request.Name
	if request.Level == genapi.HarborRobotLevelProject {
		if len(request.Permissions) == 0 || request.Permissions[0].Namespace == "" {
			return false
		}
		suffix = request.Permissions[0].Namespace + "+" + request.Name
	}
	if !strings.HasSuffix(responseName, suffix) {
		return false
	}
	return strings.TrimSuffix(responseName, suffix) != ""
}

func (c *httpClient) GetRobot(ctx context.Context, id int64) (RobotResponse, error) {
	if err := c.contract.supports(OperationRead); err != nil {
		return RobotResponse{}, err
	}
	var response RobotResponse
	if err := c.doJSON(ctx, http.MethodGet, "/robots/"+strconv.FormatInt(id, 10), nil, &response); err != nil {
		return RobotResponse{}, err
	}
	if response.ID <= 0 || response.ID != id || response.Name == "" {
		return RobotResponse{}, newError(ErrContract, "Harbor robot response omitted identity")
	}
	return response, nil
}

func (c *httpClient) FindRobotByExactName(ctx context.Context, name string) (RobotResponse, error) {
	if err := c.contract.supports(OperationLookup); err != nil {
		return RobotResponse{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint("/robots"), nil)
	if err != nil {
		return RobotResponse{}, newError(ErrRetryableTransport, "could not create Harbor lookup request")
	}
	query := request.URL.Query()
	query.Set("page", "1")
	query.Set("page_size", "100")
	request.URL.RawQuery = query.Encode()
	response, err := c.do(ctx, request)
	if err != nil {
		return RobotResponse{}, err
	}
	var robots []RobotResponse
	if err := json.Unmarshal(response, &robots); err != nil {
		return RobotResponse{}, newError(ErrContract, "Harbor robot lookup response was malformed")
	}
	if len(robots) >= 100 {
		return RobotResponse{}, newError(ErrAmbiguousOutcome, "Harbor robot lookup exceeded the bounded page")
	}
	var found *RobotResponse
	for i := range robots {
		if robots[i].Name == name {
			if found != nil {
				return RobotResponse{}, newError(ErrAmbiguousOutcome, "Harbor returned multiple exact robot names")
			}
			found = &robots[i]
		}
	}
	if found == nil {
		return RobotResponse{}, newError(ErrNotFound, "Harbor robot was not found")
	}
	return *found, nil
}

func (c *httpClient) DeleteRobot(ctx context.Context, id int64) error {
	if err := c.contract.supports(OperationDelete); err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.endpoint("/robots/"+strconv.FormatInt(id, 10)), nil)
	if err != nil {
		return newError(ErrRetryableTransport, "could not create Harbor delete request")
	}
	_, err = c.do(ctx, request)
	if e, ok := err.(*Error); ok && e.Kind == ErrNotFound {
		return nil
	}
	return err
}

func (c *httpClient) endpoint(path string) string {
	basePath := c.contract.BasePath
	if basePath == "" {
		basePath = "/api/v2.0"
	}
	return strings.TrimRight(c.baseURL.String(), "/") + strings.TrimRight(basePath, "/") + "/" + strings.TrimLeft(path, "/")
}

func (c *httpClient) doJSON(ctx context.Context, method, path string, body any, target any) error {
	var payload io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return newError(ErrContract, "Harbor request could not be encoded")
		}
		payload = bytes.NewReader(raw)
	}
	request, err := http.NewRequestWithContext(ctx, method, c.endpoint(path), payload)
	if err != nil {
		return newError(ErrRetryableTransport, "could not create Harbor request")
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.do(ctx, request)
	if err != nil {
		return err
	}
	if target == nil || len(response) == 0 {
		return nil
	}
	if err := json.Unmarshal(response, target); err != nil {
		return newError(ErrContract, "Harbor response was malformed")
	}
	return nil
}

func (c *httpClient) do(ctx context.Context, request *http.Request) ([]byte, error) {
	request = request.WithContext(ctx)
	request.SetBasicAuth(c.username, c.password)
	response, err := c.http.Do(request)
	if err != nil {
		return nil, newError(ErrRetryableTransport, "Harbor request failed")
	}
	defer response.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if readErr != nil || len(body) > maxResponseBytes {
		return nil, newError(ErrContract, "Harbor response exceeded the size limit")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, &Error{Kind: classifyHTTP(response.StatusCode), Message: fmt.Sprintf("Harbor request returned HTTP %d", response.StatusCode)}
	}
	return body, nil
}

var _ HarborClient = (*httpClient)(nil)
