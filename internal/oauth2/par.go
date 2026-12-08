package oauth2

import (
	"context"
	"time"
)

// RequestURIPrefix is the URN prefix for PAR request_uri values (RFC 9126 §2.2).
const RequestURIPrefix = "urn:ietf:params:oauth:request_uri:"

// PushedAuthorizationRequest is stored authorization request data from PAR.
type PushedAuthorizationRequest struct {
	ClientID             string
	ResponseType         ResponseType
	RedirectURI          string
	Scope                Scope
	State                string
	CodeChallenge        string
	CodeChallengeMethod  string
	Resources            []string
	AuthorizationDetails []AuthorizationDetail
	Nonce                string
	ACRValues            []string
	MaxAge               int
	MaxAgeSet            bool
	ExpiresAt            time.Time
}

// PARResponse is a successful PAR endpoint response (RFC 9126 §2.2).
type PARResponse struct {
	RequestURI string
	ExpiresIn  int64
}

// PARStore persists pushed authorization requests for single-use consumption.
type PARStore interface {
	SavePAR(ctx context.Context, requestURI string, rec *PushedAuthorizationRequest) error
	ConsumePAR(ctx context.Context, requestURI string) (*PushedAuthorizationRequest, error)
}
