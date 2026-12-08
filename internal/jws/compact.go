package jws

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
)

// Compact is a parsed JWS in compact serialization (RFC 7515 section 3.1 / 7.2).
type Compact struct {
	Header    Header
	Payload   []byte
	Signature []byte

	RawHeader    string
	RawPayload   string
	RawSignature string
}

// SigningInput returns ASCII(BASE64URL(header) || '.' || BASE64URL(payload)).
func (c *Compact) SigningInput() []byte {
	if c == nil {
		return nil
	}
	return []byte(c.RawHeader + "." + c.RawPayload)
}

// LooksLikeCompact reports whether s has three dot-separated segments (JWT/JWS shape).
func LooksLikeCompact(s string) bool {
	if s == "" {
		return false
	}
	parts := strings.Split(s, ".")
	return len(parts) == 3
}

// ParseCompact decodes a compact JWS without verifying the signature.
func ParseCompact(token string) (*Compact, error) {
	if token == "" {
		return nil, fmt.Errorf("%w: empty string", ErrMalformed)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: expected 3 segments", ErrMalformed)
	}
	headerJSON, err := decodeBase64URL(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: header: %v", ErrMalformed, err)
	}
	payload, err := decodeBase64URL(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: payload: %v", ErrMalformed, err)
	}
	sig, err := decodeBase64URL(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: signature: %v", ErrMalformed, err)
	}
	var header Header
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, err
	}
	if header.Algorithm == AlgorithmNone && len(sig) != 0 {
		return nil, fmt.Errorf("%w: alg none must have empty signature", ErrInvalidHeader)
	}
	return &Compact{
		Header:       header,
		Payload:      payload,
		Signature:    sig,
		RawHeader:    parts[0],
		RawPayload:   parts[1],
		RawSignature: parts[2],
	}, nil
}

func encodeBase64URL(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

func decodeBase64URL(s string) ([]byte, error) {
	if s == "" {
		return []byte{}, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err == nil {
		return b, nil
	}
	b, err2 := base64.URLEncoding.DecodeString(s)
	if err2 != nil {
		return nil, err
	}
	return b, nil
}
