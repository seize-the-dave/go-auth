// Package bearer implements RFC 6750 Bearer token usage helpers for resource servers.
package bearer

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"go-auth/internal/jws"
	"go-auth/internal/oauth2"
)

// RFC 6750 section 3 error codes, plus RFC 9470 step-up.
const (
	ErrInvalidRequest                 = "invalid_request"
	ErrInvalidToken                   = "invalid_token"
	ErrInsufficientScope              = "insufficient_scope"
	ErrInsufficientUserAuthentication = "insufficient_user_authentication" // RFC 9470
)

// Error is a Bearer authentication failure suitable for WWW-Authenticate.
type Error struct {
	Code        string
	Description string
	Realm       string
	Scope       string
	// ACRValues is a space-separated preference list (RFC 9470).
	ACRValues string
	// MaxAge is allowable seconds since authentication when set (RFC 9470).
	MaxAge *int
	// ResourceMetadata is the protected resource metadata URL (RFC 9728).
	ResourceMetadata string
}

func (e *Error) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Description)
	}
	return e.Code
}

// WWWAuthenticate returns the RFC 6750 / RFC 9470 WWW-Authenticate header value.
func (e *Error) WWWAuthenticate() string {
	var b strings.Builder
	b.WriteString(`Bearer`)
	first := true
	write := func(k, v string) {
		if v == "" {
			return
		}
		if first {
			b.WriteByte(' ')
			first = false
		} else {
			b.WriteString(", ")
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteByte('"')
		b.WriteString(escapeParam(v))
		b.WriteByte('"')
	}
	write("realm", e.Realm)
	write("error", e.Code)
	write("error_description", e.Description)
	write("scope", e.Scope)
	write("acr_values", e.ACRValues)
	if e.MaxAge != nil {
		write("max_age", fmt.Sprintf("%d", *e.MaxAge))
	}
	write("resource_metadata", e.ResourceMetadata)
	return b.String()
}

// StepUpChallenge builds an RFC 9470 insufficient_user_authentication challenge.
func StepUpChallenge(realm, description, acrValues string, maxAge *int) *Error {
	return &Error{
		Code:        ErrInsufficientUserAuthentication,
		Description: description,
		Realm:       realm,
		ACRValues:   acrValues,
		MaxAge:      maxAge,
	}
}

func escapeParam(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`)
}

// TokenFromRequest extracts the access token from Authorization: Bearer.
func TokenFromRequest(r *http.Request) (string, error) {
	if r == nil {
		return "", &Error{Code: ErrInvalidRequest, Description: "missing request"}
	}
	h := r.Header.Get("Authorization")
	if h == "" {
		return "", &Error{Code: ErrInvalidRequest, Description: "missing Authorization header"}
	}
	const prefix = "Bearer "
	if len(h) < len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return "", &Error{Code: ErrInvalidRequest, Description: "Authorization scheme must be Bearer"}
	}
	token := strings.TrimSpace(h[len(prefix):])
	if token == "" {
		return "", &Error{Code: ErrInvalidRequest, Description: "bearer token is empty"}
	}
	if strings.ContainsAny(token, " \t") {
		return "", &Error{Code: ErrInvalidRequest, Description: "bearer token must be a single token"}
	}
	return token, nil
}

// WriteUnauthorized writes a 401 response with a WWW-Authenticate challenge.
func WriteUnauthorized(w http.ResponseWriter, err error) {
	be, ok := err.(*Error)
	if !ok || be == nil {
		be = &Error{Code: ErrInvalidToken, Description: "authentication failed"}
	}
	w.Header().Set("WWW-Authenticate", be.WWWAuthenticate())
	http.Error(w, be.Error(), http.StatusUnauthorized)
}

// Validator validates presented access tokens for a resource server.
type Validator struct {
	Tokens oauth2.TokenStore
	Clock  oauth2.Clock
	// JWT optionally verifies JWT access tokens when opaque lookup misses.
	JWT oauth2.JWTVerifier
	// Realm is included in WWW-Authenticate challenges.
	Realm string
	// ResourceMetadata is included as resource_metadata on challenges (RFC 9728).
	ResourceMetadata string
}

// ValidateAccessToken checks an access token and returns introspection-style metadata.
func (v *Validator) ValidateAccessToken(ctx context.Context, token string) (oauth2.IntrospectionResult, error) {
	if token == "" {
		return oauth2.IntrospectionResult{}, v.withChallenge(&Error{Code: ErrInvalidRequest, Description: "token is required"})
	}
	now := v.Clock.Now()
	if v.Tokens != nil {
		res, err := v.Tokens.IntrospectToken(ctx, token, oauth2.TokenTypeHintAccessToken, now)
		if err != nil {
			return oauth2.IntrospectionResult{}, v.withChallenge(&Error{Code: ErrInvalidToken, Description: "token validation failed"})
		}
		if res.Active {
			return res, nil
		}
	}
	if v.JWT != nil && jws.LooksLikeCompact(token) {
		tok, err := v.JWT.Verify(token)
		if err != nil {
			return oauth2.IntrospectionResult{}, v.withChallenge(&Error{Code: ErrInvalidToken, Description: "token is invalid or expired"})
		}
		res := oauth2.IntrospectionResult{
			Active:    true,
			Sub:       tok.Claims.Subject,
			Username:  tok.Claims.Subject,
			TokenType: "Bearer",
			Aud:       append([]string(nil), tok.Claims.Audience...),
		}
		if tok.Claims.ExpiresAt != nil {
			res.Exp = tok.Claims.ExpiresAt.Unix()
		}
		if tok.Claims.IssuedAt != nil {
			res.Iat = tok.Claims.IssuedAt.Unix()
		}
		if scope, ok := tok.Claims.Private["scope"].(string); ok {
			res.Scope = scope
		}
		if cid, ok := tok.Claims.Private["client_id"].(string); ok {
			res.ClientID = cid
		}
		if acr, ok := tok.Claims.Private["acr"].(string); ok {
			res.ACR = acr
		}
		switch at := tok.Claims.Private["auth_time"].(type) {
		case float64:
			res.AuthTime = int64(at)
		case int64:
			res.AuthTime = at
		}
		return res, nil
	}
	return oauth2.IntrospectionResult{}, v.withChallenge(&Error{Code: ErrInvalidToken, Description: "token is invalid or expired"})
}

// AuthenticateRequest extracts and validates the Bearer token from an HTTP request.
func (v *Validator) AuthenticateRequest(ctx context.Context, r *http.Request) (oauth2.IntrospectionResult, error) {
	token, err := TokenFromRequest(r)
	if err != nil {
		return oauth2.IntrospectionResult{}, v.withChallenge(err)
	}
	return v.ValidateAccessToken(ctx, token)
}

// Middleware returns middleware that requires a valid Bearer access token.
func (v *Validator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res, err := v.AuthenticateRequest(r.Context(), r)
		if err != nil {
			WriteUnauthorized(w, err)
			return
		}
		ctx := context.WithValue(r.Context(), resultKey{}, res)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type resultKey struct{}

// ResultFromContext returns the IntrospectionResult stored by Middleware.
func ResultFromContext(ctx context.Context) (oauth2.IntrospectionResult, bool) {
	res, ok := ctx.Value(resultKey{}).(oauth2.IntrospectionResult)
	return res, ok
}

func (v *Validator) realm() string {
	if v == nil || v.Realm == "" {
		return "resource"
	}
	return v.Realm
}

func (v *Validator) withChallenge(err error) error {
	be, ok := err.(*Error)
	if !ok || be == nil {
		return err
	}
	if be.Realm == "" {
		be.Realm = v.realm()
	}
	if be.ResourceMetadata == "" && v != nil {
		be.ResourceMetadata = v.ResourceMetadata
	}
	return be
}
