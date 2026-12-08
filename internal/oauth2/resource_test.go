package oauth2_test

import (
	"testing"

	"go-auth/internal/oauth2"
)

func TestParseResourceIndicators(t *testing.T) {
	t.Parallel()
	got, err := oauth2.ParseResourceIndicators([]string{
		"https://api.example.com/",
		"https://api.example.com/",
		"https://rs.example/path",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %v", got)
	}
	if _, err := oauth2.ParseResourceIndicators([]string{"https://api.example.com/#frag"}); err == nil {
		t.Fatal("expected fragment rejection")
	}
	if _, err := oauth2.ParseResourceIndicators([]string{"not-a-uri"}); err == nil {
		t.Fatal("expected absolute URI rejection")
	}
}

func TestNarrowResources(t *testing.T) {
	t.Parallel()
	granted := []string{"https://a.example", "https://b.example"}
	out, err := oauth2.NarrowResources(granted, []string{"https://b.example"})
	if err != nil || len(out) != 1 || out[0] != "https://b.example" {
		t.Fatalf("out=%v err=%v", out, err)
	}
	if _, err := oauth2.NarrowResources(granted, []string{"https://c.example"}); err == nil {
		t.Fatal("expected invalid_target")
	}
}
