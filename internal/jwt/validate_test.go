package jwt_test

import (
	"errors"
	"testing"
	"time"

	"go-auth/internal/jwt"
)

func TestClaimsValidate(t *testing.T) {
	t.Parallel()
	fixed := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	now := func() time.Time { return fixed }

	cases := []struct {
		name    string
		claims  jwt.Claims
		opts    jwt.ValidateOptions
		wantErr error
	}{
		{
			name: "ok",
			claims: jwt.Claims{
				Issuer:    "iss",
				Subject:   "sub",
				Audience:  jwt.Audience{"aud"},
				ExpiresAt: jwt.NewNumericDate(fixed.Add(time.Hour)),
				NotBefore: jwt.NewNumericDate(fixed.Add(-time.Minute)),
				IssuedAt:  jwt.NewNumericDate(fixed.Add(-time.Minute)),
			},
			opts: jwt.ValidateOptions{
				ExpectedIssuer:   "iss",
				ExpectedSubject:  "sub",
				ExpectedAudience: "aud",
				Now:              now,
			},
		},
		{
			name: "expired",
			claims: jwt.Claims{
				ExpiresAt: jwt.NewNumericDate(fixed.Add(-time.Second)),
			},
			opts:    jwt.ValidateOptions{Now: now},
			wantErr: jwt.ErrTokenExpired,
		},
		{
			name: "expired_within_leeway",
			claims: jwt.Claims{
				ExpiresAt: jwt.NewNumericDate(fixed.Add(-30 * time.Second)),
			},
			opts: jwt.ValidateOptions{Now: now, Leeway: time.Minute},
		},
		{
			name: "not_before",
			claims: jwt.Claims{
				NotBefore: jwt.NewNumericDate(fixed.Add(time.Minute)),
			},
			opts:    jwt.ValidateOptions{Now: now},
			wantErr: jwt.ErrTokenNotYetValid,
		},
		{
			name: "nbf_within_leeway",
			claims: jwt.Claims{
				NotBefore: jwt.NewNumericDate(fixed.Add(30 * time.Second)),
			},
			opts: jwt.ValidateOptions{Now: now, Leeway: time.Minute},
		},
		{
			name:    "bad_issuer",
			claims:  jwt.Claims{Issuer: "other"},
			opts:    jwt.ValidateOptions{ExpectedIssuer: "iss", Now: now},
			wantErr: jwt.ErrInvalidIssuer,
		},
		{
			name:    "bad_subject",
			claims:  jwt.Claims{Subject: "other"},
			opts:    jwt.ValidateOptions{ExpectedSubject: "sub", Now: now},
			wantErr: jwt.ErrInvalidSubject,
		},
		{
			name:    "bad_audience",
			claims:  jwt.Claims{Audience: jwt.Audience{"x"}},
			opts:    jwt.ValidateOptions{ExpectedAudience: "aud", Now: now},
			wantErr: jwt.ErrInvalidAudience,
		},
		{
			name:    "missing_exp_required",
			claims:  jwt.Claims{},
			opts:    jwt.ValidateOptions{RequireExpiration: true, Now: now},
			wantErr: jwt.ErrMissingExpiration,
		},
		{
			name: "future_iat",
			claims: jwt.Claims{
				IssuedAt: jwt.NewNumericDate(fixed.Add(2 * time.Minute)),
			},
			opts:    jwt.ValidateOptions{Now: now},
			wantErr: jwt.ErrTokenNotYetValid,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := tc.claims.Validate(tc.opts)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("unexpected err: %v", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err=%v want %v", err, tc.wantErr)
			}
		})
	}
}

func TestTokenValidateRejectUnsecured(t *testing.T) {
	t.Parallel()
	tok, err := jwt.EncodeUnsecured(jwt.Claims{Subject: "a"})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := jwt.Parse(tok)
	if err != nil {
		t.Fatal(err)
	}
	err = parsed.Validate(jwt.ValidateOptions{RejectUnsecured: true})
	if !errors.Is(err, jwt.ErrUnsecuredRejected) {
		t.Fatalf("err=%v", err)
	}
}
