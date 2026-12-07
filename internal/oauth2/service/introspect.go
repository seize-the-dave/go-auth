package service

import (
	"context"

	"go-auth/internal/oauth2"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

// Introspect validates the token introspection request (RFC 7662).
func (s *TokenService) Introspect(ctx context.Context, req oauth2.IntrospectRequest, basicClientID, basicClientSecret string) (oauth2.IntrospectionResult, error) {
	tr := s.tracer()
	ctx, span := tr.Start(ctx, "TokenService.Introspect")
	defer span.End()

	if req.Token == "" {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "token is required")
		recordSpanError(span, err)
		return oauth2.IntrospectionResult{Active: false}, err
	}
	hint := req.TokenTypeHint
	if hint != "" && hint != oauth2.TokenTypeHintAccessToken && hint != oauth2.TokenTypeHintRefreshToken {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "unsupported token_type_hint")
		recordSpanError(span, err)
		return oauth2.IntrospectionResult{Active: false}, err
	}

	authReq := oauth2.TokenRequest{ClientID: req.ClientID, ClientSecret: req.ClientSecret}
	client, err := s.authenticateClient(ctx, authReq, basicClientID, basicClientSecret)
	if err != nil {
		recordSpanError(span, err)
		return oauth2.IntrospectionResult{Active: false}, err
	}
	span.SetAttributes(attribute.String("client_id", client.ID))

	now := s.Clock.Now()
	result, err := s.Tokens.IntrospectToken(ctx, req.Token, hint, now)
	if err != nil {
		recordSpanError(span, err)
		return oauth2.IntrospectionResult{Active: false}, oauth2.NewError(oauth2.ErrServerError, "introspection failed")
	}
	span.SetAttributes(attribute.Bool("active", result.Active))
	span.SetStatus(codes.Ok, "")
	return result, nil
}