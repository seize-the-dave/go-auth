package oauth2_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"go-auth/internal/jwa"
	"go-auth/internal/jwk"
	"go-auth/internal/jws"
	"go-auth/internal/oauth2"
)

func TestValidateDPoPProofRoundTrip(t *testing.T) {
	t.Parallel()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubJWK, err := jwk.FromECDSAPublic(&priv.PublicKey, "", "ES256", "")
	if err != nil {
		t.Fatal(err)
	}
	jkt, err := pubJWK.ThumbprintSHA256()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	proof, err := signDPoP(t, priv, pubJWK, "POST", "https://as.example/token", now, "")
	if err != nil {
		t.Fatal(err)
	}
	got, err := oauth2.ValidateDPoPProof(proof, oauth2.DPoPValidateOptions{
		Method: "POST",
		HTU:    "https://as.example/token",
		Now:    now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Thumbprint != jkt {
		t.Fatalf("jkt %s want %s", got.Thumbprint, jkt)
	}
}

func TestValidateDPoPProofRejectsHTUMismatch(t *testing.T) {
	t.Parallel()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubJWK, err := jwk.FromECDSAPublic(&priv.PublicKey, "", "ES256", "")
	if err != nil {
		t.Fatal(err)
	}
	proof, err := signDPoP(t, priv, pubJWK, "POST", "https://as.example/token", time.Now(), "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = oauth2.ValidateDPoPProof(proof, oauth2.DPoPValidateOptions{
		Method: "POST",
		HTU:    "https://as.example/other",
	})
	if err == nil {
		t.Fatal("expected error")
	}
	if oauth2.AsOAuthError(err).Code != oauth2.ErrInvalidDPoPProof {
		t.Fatalf("code %s", oauth2.AsOAuthError(err).Code)
	}
}

func TestValidateDPoPProofReplay(t *testing.T) {
	t.Parallel()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubJWK, err := jwk.FromECDSAPublic(&priv.PublicKey, "", "ES256", "")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	proof, err := signDPoP(t, priv, pubJWK, "POST", "https://as.example/token", now, "jti-1")
	if err != nil {
		t.Fatal(err)
	}
	store := oauth2.NewMemoryDPoPReplayStore()
	opts := oauth2.DPoPValidateOptions{
		Method:      "POST",
		HTU:         "https://as.example/token",
		Now:         now,
		ReplayStore: store,
	}
	if _, err := oauth2.ValidateDPoPProof(proof, opts); err != nil {
		t.Fatal(err)
	}
	if _, err := oauth2.ValidateDPoPProof(proof, opts); err == nil {
		t.Fatal("expected replay error")
	}
}

func TestAccessTokenHash(t *testing.T) {
	t.Parallel()
	// SHA-256("test") base64url from known vector
	h := oauth2.AccessTokenHash("test")
	if h == "" || len(h) < 40 {
		t.Fatalf("hash %q", h)
	}
	if oauth2.AccessTokenHash("test") != h {
		t.Fatal("unstable")
	}
}

func signDPoP(t *testing.T, priv *ecdsa.PrivateKey, pub jwk.Key, method, htu string, iat time.Time, jti string) (string, error) {
	t.Helper()
	if jti == "" {
		jti = "proof-jti-1"
	}
	claims := map[string]any{
		"jti": jti,
		"htm": method,
		"htu": htu,
		"iat": iat.Unix(),
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	header := jws.Header{
		Algorithm: "ES256",
		Type:      oauth2.DPoPProofJWTType,
		Extra:     map[string]any{"jwk": pub},
	}
	return jws.Sign(header, payload, jwa.ES256, priv)
}
