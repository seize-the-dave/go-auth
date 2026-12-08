package jwt

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Token is a parsed JWT in compact serialization (RFC 7519 section 3 / 7.2).
// Signature bytes are retained for later JWS verification; this package does not verify them.
type Token struct {
	Header    Header
	Claims    Claims
	Signature []byte

	RawHeader    string
	RawPayload   string
	RawSignature string
}

// Encode builds a compact JWT from header, claims, and an optional signature.
// For unsecured JWTs use AlgorithmNone and a nil/empty signature (RFC 7519 section 6).
func Encode(header Header, claims Claims, signature []byte) (string, error) {
	if header.Algorithm == "" {
		return "", fmt.Errorf("%w: missing alg", ErrInvalidToken)
	}
	hb, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("jwt: encode header: %w", err)
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("jwt: encode claims: %w", err)
	}
	parts := []string{
		EncodeBase64URL(hb),
		EncodeBase64URL(cb),
		EncodeBase64URL(signature),
	}
	return strings.Join(parts, "."), nil
}

// EncodeUnsecured builds an unsecured JWT with alg=none (RFC 7519 Appendix A.5).
func EncodeUnsecured(claims Claims) (string, error) {
	return Encode(Header{Algorithm: AlgorithmNone, Type: HeaderTypeJWT}, claims, nil)
}

// Parse decodes a compact JWT without validating claims or verifying the signature.
func Parse(tokenString string) (*Token, error) {
	if tokenString == "" {
		return nil, fmt.Errorf("%w: empty string", ErrMalformedToken)
	}
	parts := strings.Split(tokenString, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: expected 3 segments", ErrMalformedToken)
	}
	headerJSON, err := DecodeBase64URL(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: header: %v", ErrMalformedToken, err)
	}
	payloadJSON, err := DecodeBase64URL(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: payload: %v", ErrMalformedToken, err)
	}
	sig, err := DecodeBase64URL(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: signature: %v", ErrMalformedToken, err)
	}

	var header Header
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, fmt.Errorf("%w: header json: %v", ErrMalformedToken, err)
	}
	if header.Algorithm == "" {
		return nil, fmt.Errorf("%w: missing alg", ErrInvalidToken)
	}
	var claims Claims
	if err := json.Unmarshal(payloadJSON, &claims); err != nil {
		return nil, fmt.Errorf("%w: claims json: %v", ErrMalformedToken, err)
	}

	if header.Algorithm == AlgorithmNone && len(sig) != 0 {
		return nil, fmt.Errorf("%w: alg none must have empty signature", ErrInvalidToken)
	}

	return &Token{
		Header:       header,
		Claims:       claims,
		Signature:    sig,
		RawHeader:    parts[0],
		RawPayload:   parts[1],
		RawSignature: parts[2],
	}, nil
}

// SigningInput returns the JWS Signing Input (header.payload) for RFC 7515 verification.
func (t *Token) SigningInput() string {
	if t == nil {
		return ""
	}
	return t.RawHeader + "." + t.RawPayload
}
