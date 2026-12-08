package oauth2_test

import (
	"testing"
	"time"

	"go-auth/internal/oauth2"
)

func TestParseACRValues(t *testing.T) {
	t.Parallel()
	got := oauth2.ParseACRValues("  silver gold silver ")
	if len(got) != 2 || got[0] != "silver" || got[1] != "gold" {
		t.Fatalf("%v", got)
	}
}

func TestACRSatisfies(t *testing.T) {
	t.Parallel()
	if !oauth2.ACRSatisfies(oauth2.ACRSilver, []string{oauth2.ACRBronze, oauth2.ACRSilver}) {
		t.Fatal("expected match")
	}
	if oauth2.ACRSatisfies(oauth2.ACRBronze, []string{oauth2.ACRSilver}) {
		t.Fatal("expected mismatch")
	}
	if !oauth2.ACRSatisfies("", nil) {
		t.Fatal("empty request should pass")
	}
}

func TestAuthAgeOK(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	auth := now.Add(-10 * time.Second)
	if !oauth2.AuthAgeOK(auth, now, 30, true) {
		t.Fatal("10s age within 30s max")
	}
	if oauth2.AuthAgeOK(auth, now, 5, true) {
		t.Fatal("10s age exceeds 5s max")
	}
	if !oauth2.AuthAgeOK(time.Time{}, now, 5, false) {
		t.Fatal("unset max_age should pass")
	}
}

func TestParseMaxAge(t *testing.T) {
	t.Parallel()
	n, set, err := oauth2.ParseMaxAge("5")
	if err != nil || !set || n != 5 {
		t.Fatalf("n=%d set=%v err=%v", n, set, err)
	}
	if _, _, err := oauth2.ParseMaxAge("-1"); err == nil {
		t.Fatal("expected error")
	}
}
