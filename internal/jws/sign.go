package jws

import (
	"encoding/json"
	"fmt"
)

// Sign builds a compact JWS over payload using alg and key (RFC 7515 sections 3.1, 5.1).
// The protected header's "alg" is set from alg.Name(); other header fields are preserved.
func Sign(header Header, payload []byte, alg Algorithm, key any) (string, error) {
	if alg == nil {
		return "", fmt.Errorf("%w: nil algorithm", ErrAlgorithm)
	}
	if header.Algorithm != "" && header.Algorithm != alg.Name() {
		return "", fmt.Errorf("%w: header alg %q != %q", ErrAlgorithm, header.Algorithm, alg.Name())
	}
	if alg.Name() == AlgorithmNone {
		return "", fmt.Errorf("%w: use SignUnsecured for alg none", ErrUnsecured)
	}
	header.Algorithm = alg.Name()
	hb, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("jws: encode header: %w", err)
	}
	rawHeader := encodeBase64URL(hb)
	rawPayload := encodeBase64URL(payload)
	signingInput := []byte(rawHeader + "." + rawPayload)
	sig, err := alg.Sign(key, signingInput)
	if err != nil {
		return "", err
	}
	return rawHeader + "." + rawPayload + "." + encodeBase64URL(sig), nil
}

// SignUnsecured builds an unsecured compact JWS with alg=none (RFC 7515 section 3.6).
// Prefer Verify with AllowNone disabled in production paths.
func SignUnsecured(header Header, payload []byte) (string, error) {
	header.Algorithm = AlgorithmNone
	hb, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("jws: encode header: %w", err)
	}
	return encodeBase64URL(hb) + "." + encodeBase64URL(payload) + ".", nil
}
