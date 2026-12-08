package jwt

import (
	"encoding/json"
	"fmt"
)

// AlgorithmNone is the unsecured JWT algorithm (RFC 7519 section 6 / Appendix A.5).
const AlgorithmNone = "none"

// HeaderTypeJWT is the recommended "typ" value for JWTs (RFC 7519 section 5.1).
const HeaderTypeJWT = "JWT"

// HeaderTypeAccessToken is the JWT access token type (RFC 9068 section 2.1).
const HeaderTypeAccessToken = "at+jwt"

// HeaderTypeTokenIntrospection is the JWT introspection response type (RFC 9701).
const HeaderTypeTokenIntrospection = "token-introspection+jwt"

// Header is a JOSE Header for JWT compact serialization (RFC 7519 section 5).
// Cryptographic verification is out of scope for this package (see RFC 7515 / 7518).
type Header struct {
	Algorithm string         `json:"alg"`
	Type      string         `json:"typ,omitempty"`
	Extra     map[string]any `json:"-"`
}

// MarshalJSON encodes the JOSE header including Extra parameters.
func (h Header) MarshalJSON() ([]byte, error) {
	m := make(map[string]any, 2+len(h.Extra))
	m["alg"] = h.Algorithm
	if h.Type != "" {
		m["typ"] = h.Type
	}
	for k, v := range h.Extra {
		if k == "alg" || k == "typ" {
			continue
		}
		m[k] = v
	}
	return json.Marshal(m)
}

// UnmarshalJSON decodes a JOSE header into known fields and Extra.
func (h *Header) UnmarshalJSON(data []byte) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		return fmt.Errorf("jwt: header: %w", err)
	}
	out := Header{Extra: make(map[string]any)}
	for k, raw := range m {
		switch k {
		case "alg":
			if err := json.Unmarshal(raw, &out.Algorithm); err != nil {
				return fmt.Errorf("jwt: alg: %w", err)
			}
		case "typ":
			if err := json.Unmarshal(raw, &out.Type); err != nil {
				return fmt.Errorf("jwt: typ: %w", err)
			}
		default:
			var v any
			if err := json.Unmarshal(raw, &v); err != nil {
				return fmt.Errorf("jwt: header %q: %w", k, err)
			}
			out.Extra[k] = v
		}
	}
	if len(out.Extra) == 0 {
		out.Extra = nil
	}
	*h = out
	return nil
}
