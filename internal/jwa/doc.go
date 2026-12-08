// Package jwa implements JSON Web Algorithms (RFC 7518) used by JWS/JWT in go-auth.
//
// # Recommended algorithms
//
// Prefer asymmetric algorithms for access and ID tokens so resource servers can
// verify signatures with public keys (and later JWKS) without sharing the
// authorization server secret:
//
//   - RS256 / RS384 / RS512 (RSA PKCS#1 v1.5)
//   - ES256 / ES384 / ES512 (ECDSA P-256 / P-384 / P-521)
//
// # Discouraged / restricted algorithms
//
//   - "none" is rejected by default in package jws (unsecured JWS).
//   - HS256 / HS384 / HS512 require a shared secret. Use them only when
//     explicitly configured for tightly controlled, confidential deployments.
//     Do not use HMAC when untrusted parties must validate tokens.
//
// Key generation helpers and [KeySet] support signing-key rotation hooks that
// pair with future RFC 7517 JWKS publication.
package jwa
