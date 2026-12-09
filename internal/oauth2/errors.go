package oauth2

import (
	"errors"
	"fmt"
	"net/http"
)

// ErrorCode is an OAuth 2.0 error code string (RFC 6749 sections 4.1.2.1, 5.2).
type ErrorCode string

const (
	ErrInvalidRequest          ErrorCode = "invalid_request"
	ErrInvalidClient           ErrorCode = "invalid_client"
	ErrInvalidGrant            ErrorCode = "invalid_grant"
	ErrUnauthorizedClient      ErrorCode = "unauthorized_client"
	ErrUnsupportedGrantType    ErrorCode = "unsupported_grant_type"
	ErrUnsupportedResponseType ErrorCode = "unsupported_response_type"
	ErrInvalidScope            ErrorCode = "invalid_scope"
	ErrAccessDenied            ErrorCode = "access_denied"
	ErrServerError             ErrorCode = "server_error"
	ErrTemporarilyUnavailable  ErrorCode = "temporarily_unavailable"
	// ErrInvalidToken / ErrInsufficientScope are used by protected resource endpoints (RFC 6750 / OIDC UserInfo).
	ErrInvalidToken      ErrorCode = "invalid_token"
	ErrInsufficientScope ErrorCode = "insufficient_scope"
)

// Error is an RFC 6749 protocol error with optional description and URI.
type Error struct {
	Code        ErrorCode
	Description string
	URI         string
	Err         error
}

func (e *Error) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Description)
	}
	return string(e.Code)
}

func (e *Error) Unwrap() error {
	return e.Err
}

// HTTPStatus returns the appropriate HTTP status for token/authorize error responses.
func (e *Error) HTTPStatus() int {
	switch e.Code {
	case ErrInvalidClient, ErrInvalidToken:
		return http.StatusUnauthorized
	case ErrInsufficientScope:
		return http.StatusForbidden
	case ErrInvalidGrant, ErrUnauthorizedClient, ErrUnsupportedGrantType, ErrInvalidScope, ErrInvalidTarget, ErrInvalidDPoPProof, ErrUseDPoPNonce, ErrInvalidAuthorizationDetails:
		return http.StatusBadRequest
	case ErrInvalidRequest, ErrUnsupportedResponseType:
		return http.StatusBadRequest
	case ErrInvalidRedirectURI, ErrInvalidClientMetadata, ErrInvalidSoftwareStatement, ErrUnapprovedSoftwareStatement:
		return http.StatusBadRequest
	case ErrAccessDenied, ErrAuthorizationPending, ErrSlowDown, ErrExpiredToken, ErrUnmetAuthenticationRequirements:
		return http.StatusBadRequest
	case ErrTemporarilyUnavailable:
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
}

// IsRedirectableAuthorizeError reports whether the authorization endpoint should redirect with error.
func (e *Error) IsRedirectableAuthorizeError() bool {
	switch e.Code {
	case ErrInvalidClient, ErrInvalidRequest:
		if e.Description == "invalid redirect_uri" || e.Description == "unknown client" {
			return false
		}
	}
	switch e.Code {
	case ErrInvalidClient:
		return false
	case ErrInvalidRequest:
		// missing redirect_uri or invalid redirect cannot redirect safely in some cases
		return e.Description != "redirect_uri is required" && e.Description != "invalid redirect_uri"
	case ErrAccessDenied, ErrUnsupportedResponseType, ErrInvalidScope, ErrInvalidTarget, ErrServerError, ErrTemporarilyUnavailable, ErrUnmetAuthenticationRequirements:
		return true
	default:
		return false
	}
}

// NewError builds a protocol error.
func NewError(code ErrorCode, description string) *Error {
	return &Error{Code: code, Description: description}
}

// AsOAuthError extracts an *Error from err, or wraps as server_error.
func AsOAuthError(err error) *Error {
	var oe *Error
	if errors.As(err, &oe) {
		return oe
	}
	return &Error{Code: ErrServerError, Description: "internal server error", Err: err}
}
