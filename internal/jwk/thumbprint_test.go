package jwk_test

import (
	"strings"
	"testing"

	"go-auth/internal/jwk"
)

func TestThumbprintSHA256RFC7638Example(t *testing.T) {
	t.Parallel()
	// RFC 7638 section 3.1 example RSA JWK.
	n := strings.ReplaceAll(`0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAt
VT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn6
4tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FD
W2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n9
1CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINH
aQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw`, "\n", "")
	key := jwk.Key{
		KeyType:   "RSA",
		N:         n,
		E:         "AQAB",
		Algorithm: "RS256",
		KeyID:     "2011-04-29",
	}
	input, err := key.ThumbprintInput()
	if err != nil {
		t.Fatal(err)
	}
	wantInputPrefix := `{"e":"AQAB","kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2`
	if !strings.HasPrefix(input, wantInputPrefix) {
		t.Fatalf("input prefix %q", input[:min(80, len(input))])
	}
	got, err := key.ThumbprintSHA256()
	if err != nil {
		t.Fatal(err)
	}
	const want = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
	if got != want {
		t.Fatalf("thumbprint %q want %q", got, want)
	}
}

func TestThumbprintIgnoresOptionalMembers(t *testing.T) {
	t.Parallel()
	base := jwk.Key{KeyType: "EC", Curve: "P-256", X: "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4", Y: "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}
	withKid := base
	withKid.KeyID = "1"
	withKid.Algorithm = "ES256"
	a, err := base.ThumbprintSHA256()
	if err != nil {
		t.Fatal(err)
	}
	b, err := withKid.ThumbprintSHA256()
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatalf("optional members changed thumbprint: %q vs %q", a, b)
	}
}
