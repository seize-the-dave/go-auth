package jws

import (
	"fmt"
)

// KeyFunc resolves the verification key for a parsed protected header.
type KeyFunc func(header Header) (key any, err error)

// VerifyOptions configures compact JWS verification (RFC 7515 section 5.2).
type VerifyOptions struct {
	// KeyFunc is required unless AllowNone is true and the token uses alg=none.
	KeyFunc KeyFunc
	// Algorithms lists allowed algorithms; if empty, DefaultRegistry is used.
	Algorithms Registry
	// Allowed lists "alg" values that may be accepted. Empty means any registered algorithm.
	// "none" is never allowed unless AllowNone is true, even if listed here.
	Allowed []string
	// AllowNone accepts alg=none with an empty signature. Default false (production-safe).
	AllowNone bool
}

// Verify parses and verifies a compact JWS, returning the compact form on success.
func Verify(token string, opts VerifyOptions) (*Compact, error) {
	c, err := ParseCompact(token)
	if err != nil {
		return nil, err
	}
	if err := verifyCompact(c, opts); err != nil {
		return nil, err
	}
	return c, nil
}

func verifyCompact(c *Compact, opts VerifyOptions) error {
	algName := c.Header.Algorithm
	if algName == AlgorithmNone {
		if !opts.AllowNone {
			return ErrUnsecured
		}
		if len(c.Signature) != 0 {
			return fmt.Errorf("%w: alg none must have empty signature", ErrInvalidSignature)
		}
		return nil
	}
	if !algorithmAllowed(algName, opts.Allowed) {
		return fmt.Errorf("%w: %q not allowed", ErrAlgorithm, algName)
	}
	reg := opts.Algorithms
	if reg == nil {
		reg = DefaultRegistry()
	}
	alg, ok := reg.Lookup(algName)
	if !ok {
		return fmt.Errorf("%w: %q", ErrAlgorithm, algName)
	}
	if opts.KeyFunc == nil {
		return fmt.Errorf("%w: KeyFunc is required", ErrInvalidKey)
	}
	key, err := opts.KeyFunc(c.Header)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	if err := alg.Verify(key, c.SigningInput(), c.Signature); err != nil {
		return err
	}
	return nil
}

func algorithmAllowed(name string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, a := range allowed {
		if a == name {
			return true
		}
	}
	return false
}

// StaticKey returns a KeyFunc that always yields key.
func StaticKey(key any) KeyFunc {
	return func(Header) (any, error) { return key, nil }
}
