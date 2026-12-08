package jwk_test

import (
	"strings"
	"testing"

	"go-auth/internal/jwk"
)

func TestThumbprintURIRoundTripRFC9278Example(t *testing.T) {
	t.Parallel()
	n := strings.ReplaceAll(`0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAt
VT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn6
4tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FD
W2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n9
1CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINH
aQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw`, "\n", "")
	key := jwk.Key{KeyType: "RSA", N: n, E: "AQAB"}
	uri, err := key.ThumbprintURI()
	if err != nil {
		t.Fatal(err)
	}
	const want = "urn:ietf:params:oauth:jwk-thumbprint:sha-256:NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
	if uri != want {
		t.Fatalf("uri %q", uri)
	}
	parsed, err := jwk.ParseThumbprintURI(uri)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.HashAlg != jwk.HashSHA256 || parsed.Thumbprint != "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs" {
		t.Fatalf("parsed %+v", parsed)
	}
	if parsed.String() != want {
		t.Fatalf("round-trip %q", parsed.String())
	}
}

func TestParseThumbprintURIInvalid(t *testing.T) {
	t.Parallel()
	if _, err := jwk.ParseThumbprintURI("urn:ietf:params:oauth:other"); err == nil {
		t.Fatal("expected error")
	}
	if _, err := jwk.ParseThumbprintURI("urn:ietf:params:oauth:jwk-thumbprint:sha-256"); err == nil {
		t.Fatal("expected missing thumbprint error")
	}
}
