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

import "fmt"

// ErrorKind is finite and safe for status/metric classification.
type ErrorKind string

const (
	ErrValidation           ErrorKind = "ValidationFailed"
	ErrUnsupportedVersion   ErrorKind = "UnsupportedVersion"
	ErrUnsupportedOperation ErrorKind = "UnsupportedOperation"
	ErrAuthentication       ErrorKind = "AuthenticationFailed"
	ErrAuthorization        ErrorKind = "AuthorizationFailed"
	ErrConflict             ErrorKind = "Conflict"
	ErrNotFound             ErrorKind = "NotFound"
	ErrContract             ErrorKind = "ContractFailed"
	ErrRetryableTransport   ErrorKind = "RetryableTransport"
	ErrAmbiguousOutcome     ErrorKind = "AmbiguousOutcome"
	ErrStateConflict        ErrorKind = "StateConflict"
	ErrCleanup              ErrorKind = "CleanupFailed"
	ErrTLS                  ErrorKind = "TLSFailure"
)

// Error never includes URLs, names, credentials, response bodies, or secret
// values. Callers can safely expose Kind and Message in finite diagnostics.
type Error struct {
	Kind    ErrorKind
	Message string
}

func (e *Error) Error() string { return fmt.Sprintf("%s: %s", e.Kind, e.Message) }

func newError(kind ErrorKind, message string) error { return &Error{Kind: kind, Message: message} }

func classifyHTTP(status int) ErrorKind {
	switch status {
	case 408, 425, 429:
		return ErrRetryableTransport
	case 401:
		return ErrAuthentication
	case 403:
		return ErrAuthorization
	case 404:
		return ErrNotFound
	case 409:
		return ErrConflict
	default:
		if status >= 500 {
			return ErrRetryableTransport
		}
		return ErrContract
	}
}
