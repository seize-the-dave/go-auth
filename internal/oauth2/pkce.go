package oauth2

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"regexp"
)

// PKCE challenge methods (RFC 7636 section 4.3).
const (
	CodeChallengePlain = "plain"
	CodeChallengeS256  = "S256"
)

// PKCE holds a validated authorization-request code challenge.
type PKCE struct {
	Challenge string
	Method    string
}

var codeVerifierPattern = regexp.MustCompile(`^[A-Za-z0-9\-._~]{43,128}$`)

// ParsePKCERequest validates code_challenge and code_challenge_method from /authorize.
func ParsePKCERequest(challenge, method string) (*PKCE, error) {
	if challenge == "" {
		if method != "" {
			return nil, NewError(ErrInvalidRequest, "code_challenge_method requires code_challenge")
		}
		return nil, nil
	}
	m := method
	if m == "" {
		m = CodeChallengePlain
	}
	if m != CodeChallengePlain && m != CodeChallengeS256 {
		return nil, NewError(ErrInvalidRequest, "unsupported code_challenge_method")
	}
	if !unreservedChallengeFormat(challenge) {
		return nil, NewError(ErrInvalidRequest, "invalid code_challenge")
	}
	if m == CodeChallengePlain && len(challenge) < 43 {
		return nil, NewError(ErrInvalidRequest, "invalid code_challenge")
	}
	return &PKCE{Challenge: challenge, Method: m}, nil
}

// VerifyPKCE checks code_verifier against the stored challenge (RFC 7636 section 4.6).
func VerifyPKCE(verifier string, pkce *PKCE) error {
	if pkce == nil {
		return nil
	}
	if verifier == "" {
		return NewError(ErrInvalidGrant, "code_verifier is required")
	}
	if !codeVerifierPattern.MatchString(verifier) {
		return NewError(ErrInvalidGrant, "invalid code_verifier")
	}
	var computed string
	switch pkce.Method {
	case CodeChallengeS256:
		computed = ChallengeS256(verifier)
	case CodeChallengePlain:
		computed = verifier
	default:
		return NewError(ErrInvalidGrant, "invalid code_challenge_method")
	}
	if subtle.ConstantTimeCompare([]byte(computed), []byte(pkce.Challenge)) != 1 {
		return NewError(ErrInvalidGrant, "code_verifier mismatch")
	}
	return nil
}

// ChallengeS256 returns the S256 code_challenge for a verifier (RFC 7636 appendix A).
func ChallengeS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func unreservedChallengeFormat(s string) bool {
	if len(s) < 43 || len(s) > 128 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case r == '-', r == '.', r == '_', r == '~':
		default:
			return false
		}
	}
	return true
}

// PKCERequired reports whether authorization code flow must include PKCE for this client.
// Public clients require PKCE (RFC 7636 / RFC 8252). Browser-based clients
// (`application_type=web`) require PKCE even when confidential/BFF (RFC 10017).
func PKCERequired(client *Client) bool {
	if client == nil {
		return false
	}
	if client.Type == ClientPublic {
		return true
	}
	return client.ApplicationType == ApplicationTypeWeb
}

// RequirePKCES256 reports whether plain PKCE must be rejected for this client.
// Native and web application types prefer S256 (RFC 8252 / RFC 10017 / RFC 9700).
func RequirePKCES256(client *Client) bool {
	if client == nil {
		return false
	}
	switch client.ApplicationType {
	case ApplicationTypeNative, ApplicationTypeWeb:
		return true
	default:
		return false
	}
}
