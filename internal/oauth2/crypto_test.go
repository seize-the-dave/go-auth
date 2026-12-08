package oauth2_test

import (
	"testing"

	"go-auth/internal/oauth2"
)

func TestSecretEqual(t *testing.T) {
	t.Parallel()
	hash := oauth2.HashToken("secret")
	if !oauth2.SecretEqual("secret", hash) {
		t.Fatal("expected match")
	}
	if oauth2.SecretEqual("wrong", hash) {
		t.Fatal("expected mismatch")
	}
}

func TestSecureRandomStringLength(t *testing.T) {
	t.Parallel()
	s, err := oauth2.SecureRandomString(128)
	if err != nil {
		t.Fatal(err)
	}
	if len(s) < 16 {
		t.Fatalf("token too short: %d", len(s))
	}
}
