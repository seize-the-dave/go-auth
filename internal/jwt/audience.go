package jwt

import (
	"encoding/json"
	"fmt"
)

// Audience is a JWT "aud" claim: a single string or an array of strings (RFC 7519 section 4.1.3).
type Audience []string

// Contains reports whether aud includes value.
func (a Audience) Contains(value string) bool {
	for _, v := range a {
		if v == value {
			return true
		}
	}
	return false
}

// MarshalJSON encodes a single audience as a string and multiple as a JSON array.
func (a Audience) MarshalJSON() ([]byte, error) {
	switch len(a) {
	case 0:
		return []byte("null"), nil
	case 1:
		return json.Marshal(a[0])
	default:
		return json.Marshal([]string(a))
	}
}

// UnmarshalJSON accepts a JSON string or array of strings.
func (a *Audience) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*a = nil
		return nil
	}
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = Audience{single}
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return fmt.Errorf("jwt: audience: %w", err)
	}
	*a = Audience(many)
	return nil
}
