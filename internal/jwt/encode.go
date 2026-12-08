package jwt

import (
	"encoding/base64"
	"fmt"
)

// EncodeBase64URL encodes data using base64url without padding (RFC 7515 Appendix C / RFC 7519).
func EncodeBase64URL(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

// DecodeBase64URL decodes a base64url string, accepting both padded and unpadded input.
func DecodeBase64URL(s string) ([]byte, error) {
	if s == "" {
		return []byte{}, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err == nil {
		return b, nil
	}
	// Some producers emit standard base64url with padding.
	b, err2 := base64.URLEncoding.DecodeString(s)
	if err2 != nil {
		return nil, fmt.Errorf("jwt: base64url decode: %w", err)
	}
	return b, nil
}
