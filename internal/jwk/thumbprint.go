package jwk

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash"
	"sort"
	"strings"
)

// ThumbprintSHA256 returns the base64url-encoded SHA-256 JWK thumbprint (RFC 7638).
func (k Key) ThumbprintSHA256() (string, error) {
	return k.Thumbprint(sha256.New)
}

// Thumbprint returns the base64url-encoded JWK thumbprint using hash constructor h
// (typically sha256.New). Only required members for the key type are hashed, in
// lexicographic order (RFC 7638 sections 3.1–3.3).
func (k Key) Thumbprint(newHash func() hash.Hash) (string, error) {
	input, err := k.thumbprintInput()
	if err != nil {
		return "", err
	}
	h := newHash()
	if _, err := h.Write(input); err != nil {
		return "", fmt.Errorf("jwk: thumbprint hash: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil)), nil
}

// ThumbprintInput returns the UTF-8 JSON object used as the thumbprint hash input.
func (k Key) ThumbprintInput() (string, error) {
	b, err := k.thumbprintInput()
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (k Key) thumbprintInput() ([]byte, error) {
	members, err := k.requiredMembers()
	if err != nil {
		return nil, err
	}
	// Lexicographic order by member name; emit compact JSON without HTML escaping.
	names := make([]string, 0, len(members))
	for name := range members {
		names = append(names, name)
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteByte('{')
	for i, name := range names {
		if i > 0 {
			b.WriteByte(',')
		}
		nb, err := json.Marshal(name)
		if err != nil {
			return nil, fmt.Errorf("jwk: thumbprint member name: %w", err)
		}
		vb, err := json.Marshal(members[name])
		if err != nil {
			return nil, fmt.Errorf("jwk: thumbprint member %q: %w", name, err)
		}
		b.Write(nb)
		b.WriteByte(':')
		b.Write(vb)
	}
	b.WriteByte('}')
	return []byte(b.String()), nil
}

func (k Key) requiredMembers() (map[string]string, error) {
	switch k.KeyType {
	case "RSA":
		if k.N == "" || k.E == "" {
			return nil, fmt.Errorf("jwk: RSA thumbprint requires n and e")
		}
		return map[string]string{"e": k.E, "kty": "RSA", "n": k.N}, nil
	case "EC":
		if k.Curve == "" || k.X == "" || k.Y == "" {
			return nil, fmt.Errorf("jwk: EC thumbprint requires crv, x, and y")
		}
		return map[string]string{"crv": k.Curve, "kty": "EC", "x": k.X, "y": k.Y}, nil
	case "oct":
		if k.OctKey == "" {
			return nil, fmt.Errorf("jwk: oct thumbprint requires k")
		}
		return map[string]string{"k": k.OctKey, "kty": "oct"}, nil
	default:
		return nil, fmt.Errorf("jwk: unsupported kty %q for thumbprint", k.KeyType)
	}
}
