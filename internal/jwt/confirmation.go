package jwt

import (
	"encoding/json"
	"fmt"
)

// ClaimConfirmation is the RFC 7800 "cnf" (confirmation) claim name.
const ClaimConfirmation = "cnf"

// Confirmation holds proof-of-possession key confirmation members (RFC 7800).
// Applications typically set one member (e.g. jkt for DPoP, or jwk).
type Confirmation struct {
	// JWK is an embedded public key (RFC 7800 section 3.1).
	JWK json.RawMessage `json:"jwk,omitempty"`
	// JKT is a base64url-encoded JWK SHA-256 thumbprint (RFC 7638 / RFC 9449).
	JKT string `json:"jkt,omitempty"`
	// Kid identifies a key via key ID.
	Kid string `json:"kid,omitempty"`
	// JKU is a JWK Set URL.
	JKU string `json:"jku,omitempty"`
	// X5TSHA256 is an X.509 certificate SHA-256 thumbprint (RFC 7800 section 3.5).
	X5TSHA256 string `json:"x5t#S256,omitempty"`
}

// ConfirmationJKT builds a confirmation claim binding to a JWK thumbprint.
func ConfirmationJKT(thumbprint string) *Confirmation {
	return &Confirmation{JKT: thumbprint}
}

// Empty reports whether no confirmation members are set.
func (c *Confirmation) Empty() bool {
	return c == nil || (len(c.JWK) == 0 && c.JKT == "" && c.Kid == "" && c.JKU == "" && c.X5TSHA256 == "")
}

// ValidatePresence requires at least one confirmation member (RFC 7800 section 3).
func (c *Confirmation) ValidatePresence() error {
	if c.Empty() {
		return fmt.Errorf("%w: cnf must contain a confirmation member", ErrInvalidToken)
	}
	return nil
}
