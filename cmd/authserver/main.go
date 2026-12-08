// Command authserver runs an RFC 6749 OAuth 2.0 authorization server demo.
package main

import (
	"context"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
	oauthhttp "go-auth/internal/oauth2/transport/http"
	"go-auth/internal/store/memory"
	"go-auth/internal/telemetry"
)

func main() {
	addr := flag.String("addr", ":8080", "HTTP listen address")
	issuer := flag.String("issuer", "http://localhost:8080", "authorization server issuer URL (RFC 8414)")
	flag.Parse()

	ctx := context.Background()
	inst, shutdown, err := telemetry.Setup(ctx, "go-auth")
	if err != nil {
		slog.Error("telemetry setup failed", "error", err)
		os.Exit(1)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = shutdown(ctx)
	}()

	logger := slog.New(telemetry.TraceHandler(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))
	slog.SetDefault(logger)

	clientStore := memory.NewClientStore()
	codeStore := memory.NewCodeStore()
	tokenStore := memory.NewTokenStore()

	seedDemoClient(clientStore)

	cfg := oauth2.DefaultConfig()
	gen := oauth2.DefaultTokenGenerator{}
	clock := oauth2.RealClock{}

	authorizeSvc := &service.AuthorizeService{
		Clients:    clientStore,
		Codes:      codeStore,
		Tokens:     gen,
		Auth:       memory.FixedAuthenticator{Owner: "demo-user"},
		Clock:      clock,
		Config:     cfg,
		Instrument: inst,
	}
	tokenSvc := &service.TokenService{
		Clients:    clientStore,
		Codes:      codeStore,
		Tokens:     tokenStore,
		Generator:  gen,
		Clock:      clock,
		Config:     cfg,
		Instrument: inst,
	}

	srv := &oauthhttp.Server{
		Authorize: authorizeSvc,
		Token:     tokenSvc,
		Issuer:    *issuer,
		Logger:    logger,
		Inst:      inst,
	}

	oauthhttp.LogHTTPSWarning(ctx, logger, false)
	httpServer := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}

	go func() {
		logger.Info("authorization server listening", "addr", *addr)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("server failed", "error", err)
			os.Exit(1)
		}
	}()

	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
	<-ch
	logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
}

func seedDemoClient(store *memory.ClientStore) {
	secret := "demo-secret"
	store.Register(&oauth2.Client{
		ID:           "demo-client",
		SecretHash:   oauth2.HashToken(secret),
		Type:         oauth2.ClientConfidential,
		RedirectURIs: []string{"http://localhost:9000/callback"},
		GrantTypes: []oauth2.GrantType{
			oauth2.GrantAuthorizationCode,
			oauth2.GrantClientCredentials,
			oauth2.GrantRefreshToken,
		},
		Scopes: oauth2.ParseScope("openid profile"),
	})
	slog.Info("seeded demo client", "client_id", "demo-client", "client_secret", secret, "redirect_uri", "http://localhost:9000/callback")
}