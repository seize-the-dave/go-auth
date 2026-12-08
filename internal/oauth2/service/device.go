package service

import (
	"context"
	"fmt"
	"strings"

	"go-auth/internal/oauth2"
	"go-auth/internal/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

// DeviceService handles RFC 8628 device authorization.
type DeviceService struct {
	Clients    oauth2.ClientStore
	Devices    oauth2.DeviceStore
	Generator  oauth2.TokenGenerator
	Auth       oauth2.ResourceOwnerAuthenticator
	Clock      oauth2.Clock
	Config     oauth2.ServerConfig
	Issuer     string
	Instrument *telemetry.Instrumentation
}

// RequestDeviceAuthorization starts the device flow (RFC 8628 section 3.1).
func (s *DeviceService) RequestDeviceAuthorization(ctx context.Context, clientID, clientSecret, basicID, basicSecret string, scope oauth2.Scope, resources []string) (*oauth2.DeviceAuthorizationResponse, error) {
	tr := s.tracer()
	ctx, span := tr.Start(ctx, "DeviceService.RequestDeviceAuthorization")
	defer span.End()

	authReq := oauth2.TokenRequest{ClientID: clientID, ClientSecret: clientSecret}
	if clientID == "" {
		authReq.ClientID = basicID
		authReq.ClientSecret = basicSecret
	}
	client, err := authenticateClientStatic(ctx, s.Clients, authReq, basicID, basicSecret)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	if !client.AllowsGrant(oauth2.GrantDeviceCode) {
		err := oauth2.NewError(oauth2.ErrUnauthorizedClient, "client not authorized for device code grant")
		recordSpanError(span, err)
		return nil, err
	}
	if len(scope) > 0 && !client.AllowsScope(scope) {
		err := oauth2.NewError(oauth2.ErrInvalidScope, "invalid scope")
		recordSpanError(span, err)
		return nil, err
	}
	if len(scope) == 0 {
		scope = client.Scopes
	}
	parsedResources, err := oauth2.ParseResourceIndicators(resources)
	if err != nil {
		recordSpanError(span, err)
		return nil, err
	}
	if !client.AllowsResources(parsedResources) {
		err := oauth2.NewError(oauth2.ErrInvalidTarget, "resource not allowed for client")
		recordSpanError(span, err)
		return nil, err
	}

	deviceCode, err := s.Generator.DeviceCode()
	if err != nil {
		recordSpanError(span, err)
		return nil, oauth2.NewError(oauth2.ErrServerError, "failed to issue device code")
	}
	userCode, err := oauth2.GenerateUserCode()
	if err != nil {
		recordSpanError(span, err)
		return nil, oauth2.NewError(oauth2.ErrServerError, "failed to issue user code")
	}

	now := s.Clock.Now()
	rec := &oauth2.DeviceAuthorization{
		ClientID:     client.ID,
		Scope:        scope,
		Resources:    parsedResources,
		UserCode:     userCode,
		ExpiresAt:    now.Add(s.Config.DeviceCodeTTL),
		PollInterval: s.Config.DevicePollInterval,
	}
	if err := s.Devices.SaveDevice(ctx, deviceCode, rec); err != nil {
		recordSpanError(span, err)
		return nil, oauth2.NewError(oauth2.ErrServerError, "failed to persist device authorization")
	}

	base := strings.TrimRight(s.Issuer, "/")
	span.SetAttributes(attribute.String("client_id", client.ID))
	span.SetStatus(codes.Ok, "")
	return &oauth2.DeviceAuthorizationResponse{
		DeviceCode:              deviceCode,
		UserCode:                userCode,
		VerificationURI:         base + "/device",
		VerificationURIComplete: base + "/device?user_code=" + oauth2.FormatUserCode(oauth2.NormalizeUserCode(userCode)),
		ExpiresIn:               int64(s.Config.DeviceCodeTTL.Seconds()),
		Interval:                int64(s.Config.DevicePollInterval.Seconds()),
	}, nil
}

// VerifyUserCode completes end-user authorization in the browser (RFC 8628 section 3.3).
func (s *DeviceService) VerifyUserCode(ctx context.Context, userCode string) error {
	tr := s.tracer()
	ctx, span := tr.Start(ctx, "DeviceService.VerifyUserCode")
	defer span.End()

	rec, _, err := s.Devices.GetByUserCode(ctx, userCode)
	if err != nil {
		recordSpanError(span, err)
		return err
	}
	authResult, err := s.Auth.Authenticate(ctx, oauth2.AuthenticationRequest{
		ClientID: rec.ClientID,
		Scope:    rec.Scope,
	})
	if err != nil {
		recordSpanError(span, err)
		return fmt.Errorf("authenticate: %w", err)
	}
	if authResult.Denied {
		_ = s.Devices.DenyByUserCode(ctx, userCode)
		return oauth2.NewError(oauth2.ErrAccessDenied, "resource owner denied access")
	}
	if client, cerr := s.Clients.GetClient(ctx, rec.ClientID); cerr == nil && !oauth2.AMRSatisfies(authResult.AMR, client.RequiredAMR) {
		_ = s.Devices.DenyByUserCode(ctx, userCode)
		err := oauth2.NewError(oauth2.ErrAccessDenied, "authentication methods do not satisfy required_amr")
		recordSpanError(span, err)
		return err
	}
	if err := s.Devices.ApproveByUserCode(ctx, userCode, authResult.Subject); err != nil {
		recordSpanError(span, err)
		return err
	}
	span.SetStatus(codes.Ok, "")
	return nil
}

func (s *DeviceService) tracer() telemetry.Tracer {
	if s.Instrument != nil {
		return s.Instrument.Tracer
	}
	return telemetry.NopTracer{}
}
