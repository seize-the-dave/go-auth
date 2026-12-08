package jwt_test

import (
	"encoding/json"
	"testing"

	"go-auth/internal/jwt"
)

func TestConfirmationClaimRoundTrip(t *testing.T) {
	t.Parallel()
	in := jwt.Claims{
		Subject:      "user-1",
		Confirmation: jwt.ConfirmationJKT("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"),
	}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	cnf, ok := raw["cnf"].(map[string]any)
	if !ok || cnf["jkt"] != "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs" {
		t.Fatalf("cnf %#v", raw["cnf"])
	}
	var out jwt.Claims
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.Confirmation == nil || out.Confirmation.JKT != in.Confirmation.JKT {
		t.Fatalf("out %+v", out.Confirmation)
	}
	if err := out.Confirmation.ValidatePresence(); err != nil {
		t.Fatal(err)
	}
}

func TestConfirmationEmptyRejected(t *testing.T) {
	t.Parallel()
	if err := (&jwt.Confirmation{}).ValidatePresence(); err == nil {
		t.Fatal("expected error")
	}
}
