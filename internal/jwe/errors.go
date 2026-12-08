package jwe

import "errors"

// Sentinel errors for compact JWE parse, encrypt, and decrypt failures.
var (
	ErrMalformed     = errors.New("jwe: malformed compact serialization")
	ErrInvalidHeader = errors.New("jwe: invalid header")
	ErrAlgorithm     = errors.New("jwe: unsupported or disallowed algorithm")
	ErrInvalidKey    = errors.New("jwe: invalid key")
	ErrDecrypt       = errors.New("jwe: decryption failed")
)
