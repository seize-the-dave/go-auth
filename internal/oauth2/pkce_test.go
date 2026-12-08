package oauth2_test

import (
	"strings"
	"testing"

	"go-auth/internal/oauth2"
)

const testVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

func TestChallengeS256AndVerify(t *testing.T) {
	t.Parallel()
	pkce, err := oauth2.ParsePKCERequest(oauth2.ChallengeS256(testVerifier), oauth2.CodeChallengeS256)
	if err != nil {
		t.Fatal(err)
	}
	if err := oauth2.VerifyPKCE(testVerifier, pkce); err != nil {
		t.Fatal(err)
	}
	if err := oauth2.VerifyPKCE(testVerifier+"x", pkce); err == nil {
		t.Fatal("expected mismatch")
	}
}

func TestPKCEPlainDefaultMethod(t *testing.T) {
	t.Parallel()
	pkce, err := oauth2.ParsePKCERequest(testVerifier, "")
	if err != nil {
		t.Fatal(err)
	}
	if pkce.Method != oauth2.CodeChallengePlain {
		t.Fatalf("method %q", pkce.Method)
	}
	if err := oauth2.VerifyPKCE(testVerifier, pkce); err != nil {
		t.Fatal(err)
	}
}

func TestPKCEPublicClientRequiresChallenge(t *testing.T) {
	t.Parallel()
	pub := &oauth2.Client{Type: oauth2.ClientPublic}
	conf := &oauth2.Client{Type: oauth2.ClientConfidential}
	webBFF := &oauth2.Client{Type: oauth2.ClientConfidential, ApplicationType: oauth2.ApplicationTypeWeb}
	if !oauth2.PKCERequired(pub) || oauth2.PKCERequired(conf) {
		t.Fatal("PKCERequired mismatch")
	}
	if !oauth2.PKCERequired(webBFF) {
		t.Fatal("browser-based confidential clients require PKCE (RFC 10017)")
	}
}

func TestParsePKCERequestValidation(t *testing.T) {
	t.Parallel()
	if _, err := oauth2.ParsePKCERequest("", oauth2.CodeChallengeS256); err == nil {
		t.Fatal("expected error for method without challenge")
	}
	short := strings.Repeat("a", 42)
	if _, err := oauth2.ParsePKCERequest(short, oauth2.CodeChallengePlain); err == nil {
		t.Fatal("expected error for short plain challenge")
	}
}
