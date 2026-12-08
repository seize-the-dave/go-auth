package service_test

import (
	"context"
	"testing"
	"time"

	"go-auth/internal/jws"
	"go-auth/internal/jwt"
	"go-auth/internal/oauth2"
	"go-auth/internal/oauth2/service"
	"go-auth/internal/store/memory"
)

func TestIntrospectActiveAccessToken(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clientStore := memory.NewClientStore()
	tokenStore := memory.NewTokenStore()
	secret := "sec"
	clientStore.Register(&oauth2.Client{
		ID:         "c1",
		SecretHash: oauth2.HashToken(secret),
		Type:       oauth2.ClientConfidential,
	})
	tokSvc := &service.TokenService{
		Clients: clientStore,
		Tokens:  tokenStore,
		Clock:   oauth2.RealClock{},
	}
	plain, _ := oauth2.DefaultTokenGenerator{}.AccessToken()
	now := time.Now()
	_ = tokenStore.SaveAccessToken(ctx, plain, &oauth2.AccessToken{
		TokenHash:     oauth2.HashToken(plain),
		ClientID:      "c1",
		Scope:         oauth2.ParseScope("openid"),
		ResourceOwner: "user-1",
		IssuedAt:      now,
		ExpiresAt:     now.Add(time.Hour),
	})

	res, err := tokSvc.Introspect(ctx, oauth2.IntrospectRequest{
		Token: plain,
	}, "c1", secret)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Active || res.ClientID != "c1" || res.Sub != "user-1" || res.TokenType != "Bearer" {
		t.Fatalf("result %+v", res)
	}
}

func TestIntrospectUnknownTokenInactive(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clientStore := memory.NewClientStore()
	tokenStore := memory.NewTokenStore()
	secret := "sec"
	clientStore.Register(&oauth2.Client{
		ID:         "c1",
		SecretHash: oauth2.HashToken(secret),
		Type:       oauth2.ClientConfidential,
	})
	tokSvc := &service.TokenService{Clients: clientStore, Tokens: tokenStore, Clock: oauth2.RealClock{}}
	res, err := tokSvc.Introspect(ctx, oauth2.IntrospectRequest{Token: "not-a-real-token"}, "c1", secret)
	if err != nil {
		t.Fatal(err)
	}
	if res.Active {
		t.Fatal("expected inactive")
	}
}

func TestIntrospectJWTAccessToken(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clientStore := memory.NewClientStore()
	tokenStore := memory.NewTokenStore()
	secret := "sec"
	clientStore.Register(&oauth2.Client{
		ID:         "c1",
		SecretHash: oauth2.HashToken(secret),
		Type:       oauth2.ClientConfidential,
	})
	key := []byte("introspect-jwt-hmac-key-32bytes!!")
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	compact, err := jwt.Sign(jwt.Claims{
		Subject:   "user-jwt",
		ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
		IssuedAt:  jwt.NewNumericDate(now),
		Private:   map[string]any{"client_id": "demo-client", "scope": "openid profile"},
	}, jws.HS256, key)
	if err != nil {
		t.Fatal(err)
	}
	tokSvc := &service.TokenService{
		Clients: clientStore,
		Tokens:  tokenStore,
		Clock:   clockFunc(func() time.Time { return now }),
		JWTAccess: &jwt.Verifier{
			Key:               key,
			AllowedAlgorithms: []string{"HS256"},
			Validate: jwt.ValidateOptions{
				Now:               func() time.Time { return now },
				RequireExpiration: true,
			},
		},
	}
	res, err := tokSvc.Introspect(ctx, oauth2.IntrospectRequest{Token: compact}, "c1", secret)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Active || res.Sub != "user-jwt" || res.ClientID != "demo-client" || res.Scope != "openid profile" {
		t.Fatalf("result %+v", res)
	}
}

func TestIntrospectJWTBadSignatureInactive(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clientStore := memory.NewClientStore()
	tokenStore := memory.NewTokenStore()
	secret := "sec"
	clientStore.Register(&oauth2.Client{
		ID:         "c1",
		SecretHash: oauth2.HashToken(secret),
		Type:       oauth2.ClientConfidential,
	})
	key := []byte("introspect-jwt-hmac-key-32bytes!!")
	compact, err := jwt.Sign(jwt.Claims{Subject: "x", ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour))}, jws.HS256, key)
	if err != nil {
		t.Fatal(err)
	}
	tokSvc := &service.TokenService{
		Clients:   clientStore,
		Tokens:    tokenStore,
		Clock:     oauth2.RealClock{},
		JWTAccess: &jwt.Verifier{Key: []byte("different-key-different-key-diff"), AllowedAlgorithms: []string{"HS256"}},
	}
	res, err := tokSvc.Introspect(ctx, oauth2.IntrospectRequest{Token: compact}, "c1", secret)
	if err != nil {
		t.Fatal(err)
	}
	if res.Active {
		t.Fatal("expected inactive for bad signature")
	}
}

type clockFunc func() time.Time

func (c clockFunc) Now() time.Time { return c() }
