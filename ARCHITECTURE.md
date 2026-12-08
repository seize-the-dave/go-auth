# Architecture

OAuth 2.0 authorization server implementing [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749.html) (authorization server role only).

## Layers

| Layer | Path | Responsibility |
|-------|------|----------------|
| Transport | `internal/oauth2/transport/http` | `/authorize`, `/token`, form parsing, RFC error responses |
| Use cases | `internal/oauth2/service` | Authorize and token grants |
| Domain | `internal/oauth2` | Types, scopes, errors, interfaces |
| JWT | `internal/jwt` | RFC 7519 claims, compact serialization, claim validation |
| JWS | `internal/jws` | RFC 7515 compact sign/verify; HS256/384/512 |
| JWA | `internal/jwa` | RFC 7518 RS*/ES*, key generation, rotatable `KeySet` (kid/alg → key) |
| JWK | `internal/jwk` | RFC 7517 public JWK/JWKS representation |
| Storage | `internal/store/memory` | In-memory clients, codes, tokens |
| Observability | `internal/telemetry` | OpenTelemetry traces, metrics, log correlation |

## RFC mapping

| RFC 6749 section | Implementation |
|------------------|----------------|
| 3.1 Authorization endpoint | `GET/POST /authorize`, `AuthorizeService` |
| 3.2 Token endpoint | `POST /token`, `TokenService` |
| 4.1 Authorization code grant | `AuthorizeService` + `TokenService.authorizationCode` |
| 4.4 Client credentials grant | `TokenService.clientCredentials` |
| 6 Refreshing an access token | `TokenService.refreshToken` (rotation) |
| 5.1 Successful response | JSON token response, `Cache-Control: no-store` |
| 5.2 Error response | `writeTokenError`, authorize redirects per 4.1.2.1 |
| 2.3 Client authentication | HTTP Basic + body params, constant-time secret compare |
| RFC 7636 PKCE | `code_challenge` / `code_verifier` on auth code flow; required for public clients |
| RFC 7009 Token revocation | `POST /revoke`, client auth, `token` + optional `token_type_hint` |
| RFC 7662 Token introspection | `POST /introspect`, client auth, `active` + token metadata |
| RFC 8414 Authorization server metadata | `GET /.well-known/oauth-authorization-server` |
| RFC 8628 Device authorization grant | `POST /device_authorization`, `GET/POST /device`, device_code grant on `/token` |
| RFC 7519 JSON Web Token (JWT) | `internal/jwt` claims set, base64url compact form, `exp`/`nbf` validation |
| RFC 7515 JSON Web Signature (JWS) | `internal/jws` compact sign/verify; `alg=none` rejected by default; JWT introspection path |
| RFC 7518 JSON Web Algorithms (JWA) | `internal/jwa` RS256/ES256 (and RS*/ES* family), keygen, `KeySet` rotation hooks |
| RFC 7517 JSON Web Key (JWK) | `internal/jwk` + `GET /.well-known/jwks.json`; `jwks_uri` in RFC 8414 metadata |

## Security

- Opaque tokens from `crypto/rand` (≥128 bits), stored hashed (SHA-256).
- Authorization codes are single-use with a 10-minute TTL.
- Refresh tokens rotate on each use.
- Authorization code replay revokes previously issued tokens for that code.
- Redirect URIs require an exact match.
- JWS verification rejects `alg=none` unless explicitly allowed; introspection can verify JWT access tokens when `JWTAccess` is configured.
- Prefer asymmetric JWA algorithms (RS*/ES*) for multi-party JWT validation; treat HS* as explicitly configured shared-secret only.

## Extension points

Replace `memory` stores with persistent implementations of `oauth2.CodeStore` and `oauth2.TokenStore`. Clients load from JSON via `internal/config` (`-clients-file` / `GO_AUTH_CLIENTS_FILE`) into `memory.ClientStore`. Signing keys load from JSON+PEM via `-keys-file` / `GO_AUTH_KEYS_FILE` into `jwa.KeySet` for JWKS. Swap `memory.FixedAuthenticator` for a real login and consent UI.