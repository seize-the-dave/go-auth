package oauth2_test

import (
	"encoding/json"
	"testing"

	"go-auth/internal/oauth2"
)

func TestParseAuthorizationDetails(t *testing.T) {
	t.Parallel()
	raw := `[{"type":"payment_initiation","actions":["initiate"],"locations":["https://example.com/payments"],"identifier":"123-456"}]`
	details, err := oauth2.ParseAuthorizationDetails(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(details) != 1 || details[0].Type != "payment_initiation" || details[0].Identifier != "123-456" {
		t.Fatalf("%#v", details)
	}
	b, err := json.Marshal(details)
	if err != nil {
		t.Fatal(err)
	}
	var again []oauth2.AuthorizationDetail
	if err := json.Unmarshal(b, &again); err != nil {
		t.Fatal(err)
	}
	if again[0].Type != "payment_initiation" {
		t.Fatalf("%#v", again)
	}
}

func TestAllowsAuthorizationDetails(t *testing.T) {
	t.Parallel()
	c := &oauth2.Client{AuthorizationDetailTypes: []string{"payment_initiation"}}
	if !c.AllowsAuthorizationDetails([]oauth2.AuthorizationDetail{{Type: "payment_initiation"}}) {
		t.Fatal("expected allow")
	}
	if c.AllowsAuthorizationDetails([]oauth2.AuthorizationDetail{{Type: "other"}}) {
		t.Fatal("expected deny")
	}
}
