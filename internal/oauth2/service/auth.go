package service

import (
	"context"
	"fmt"

	"go-auth/internal/oauth2"
	"go-auth/internal/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

// AuthorizeService handles the authorization endpoint (RFC 6749 section 4.1).
type AuthorizeService struct {
	Clients    oauth2.ClientStore
	Codes      oauth2.CodeStore
	Tokens     oauth2.TokenGenerator
	Auth       oauth2.ResourceOwnerAuthenticator
	Clock      oauth2.Clock
	Config     oauth2.ServerConfig
	Instrument *telemetry.Instrumentation
}

// Authorize validates the request, authenticates the resource owner, and issues an authorization code.
func (s *AuthorizeService) Authorize(ctx context.Context, req oauth2.AuthorizeRequest) (*oauth2.AuthorizeResult, error) {
	tr := s.tracer()
	ctx, span := tr.Start(ctx, "AuthorizeService.Authorize")
	defer span.End()
	span.SetAttributes(attribute.String("client_id", req.ClientID))

	if req.ResponseType != oauth2.ResponseTypeCode {
		err := oauth2.NewError(oauth2.ErrUnsupportedResponseType, "only response_type=code is supported")
		recordSpanError(span, err)
		return nil, err
	}
	if req.ClientID == "" {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "client_id is required")
		recordSpanError(span, err)
		return nil, err
	}
	if req.RedirectURI == "" {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "redirect_uri is required")
		recordSpanError(span, err)
		return nil, err
	}

	client, err := s.Clients.GetClient(ctx, req.ClientID)
	if err != nil {
		recordSpanError(span, err)
		return nil, oauth2.NewError(oauth2.ErrInvalidClient, "unknown client")
	}
	if !client.AllowsRedirectURI(req.RedirectURI) {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "invalid redirect_uri")
		recordSpanError(span, err)
		return nil, err
	}
	if !client.AllowsGrant(oauth2.GrantAuthorizationCode) {
		err := oauth2.NewError(oauth2.ErrUnauthorizedClient, "client not authorized for authorization code grant")
		recordSpanError(span, err)
		return nil, err
	}
	if len(req.Scope) > 0 && !client.AllowsScope(req.Scope) {
		err := oauth2.NewError(oauth2.ErrInvalidScope, "requested scope exceeds client allowance")
		recordSpanError(span, err)
		return nil, err
	}
	resources, err := oauth2.ParseResourceIndicators(req.Resources)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	if !client.AllowsResources(resources) {
		err := oauth2.NewError(oauth2.ErrInvalidTarget, "resource not allowed for client")
		recordSpanError(span, err)
		return nil, err
	}

	pkce, err := oauth2.ParsePKCERequest(req.CodeChallenge, req.CodeChallengeMethod)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	if oauth2.PKCERequired(client) && pkce == nil {
		err := oauth2.NewError(oauth2.ErrInvalidRequest, "code_challenge is required for public clients")
		recordSpanError(span, err)
		return nil, err
	}

	scope := req.Scope
	if len(scope) == 0 {
		scope = client.Scopes
	}

	owner, denied, err := s.Auth.Authenticate(ctx, req.ClientID, scope, req.State)
	if err != nil {
		recordSpanError(span, err)
		return nil, fmt.Errorf("authenticate: %w", err)
	}
	if denied {
		err := oauth2.NewError(oauth2.ErrAccessDenied, "resource owner denied access")
		recordSpanError(span, err)
		return nil, err
	}

	code, err := s.Tokens.AuthorizationCode()
	if err != nil {
		recordSpanError(span, err)
		return nil, oauth2.NewError(oauth2.ErrServerError, "failed to issue code")
	}

	now := s.Clock.Now()
	rec := &oauth2.AuthorizationCode{
		Code:          code,
		ClientID:      client.ID,
		RedirectURI:   req.RedirectURI,
		Scope:         scope,
		ResourceOwner: owner,
		Resources:     resources,
		ExpiresAt:     now.Add(s.Config.AuthorizationCodeTTL),
		PKCE:          pkce,
	}
	if err := s.Codes.SaveCode(ctx, code, rec); err != nil {
		recordSpanError(span, err)
		return nil, oauth2.NewError(oauth2.ErrServerError, "failed to persist code")
	}

	span.SetStatus(codes.Ok, "")
	return &oauth2.AuthorizeResult{Code: code, State: req.State}, nil
}

func (s *AuthorizeService) tracer() telemetry.Tracer {
	if s.Instrument != nil {
		return s.Instrument.Tracer
	}
	return telemetry.NopTracer{}
}
