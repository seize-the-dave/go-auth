
# Turnstile

![Turnstile](docs/logo.png)

RFC 6749 OAuth 2.0 authorization server in Go.

## Features

- Authorization code, client credentials, refresh token, and device authorization grants
- Pluggable storage behind small interfaces (in-memory demo included)
- RFC 7519 JWT claims (`internal/jwt`), RFC 7515 JWS (`internal/jws`), RFC 7518 JWA RS*/ES* (`internal/jwa`), RFC 7517 JWKS (`/.well-known/jwks.json`)
- OpenTelemetry tracing and metrics
- Table-driven tests and HTTP integration tests

## Quick start

```bash
# From the repo root, mise reads .mise.toml (Go 1.23.12). Then:
go run ./cmd/authserver -addr :8080
```

OAuth clients are loaded from a JSON file (default [`configs/clients.example.json`](configs/clients.example.json)). Override with `-clients-file` or `GO_AUTH_CLIENTS_FILE`.

Signing keys for JWKS are loaded from JSON+PEM (default [`configs/keys.example.json`](configs/keys.example.json)). Override with `-keys-file` or `GO_AUTH_KEYS_FILE`.

Example demo client in that file:

- `client_id`: `demo-client`
- `client_secret`: `demo-secret`
- `redirect_uri`: `http://localhost:9000/callback`
- Scopes: `openid profile`

### Client configuration

Each entry in `clients` supports:

| Field | Description |
|-------|-------------|
| `client_id` | Required |
| `client_secret` | Required for `confidential` clients (hashed at load time; never logged) |
| `type` | `confidential` or `public` |
| `application_type` | Optional: `native` ([RFC 8252](https://www.rfc-editor.org/rfc/rfc8252.html)) or `web` ([RFC 10017](https://www.rfc-editor.org/rfc/rfc10017.html)); native must be `public` and enforces redirect/PKCE policy |
| `redirect_uris` | Required when `authorization_code` is in `grant_types`; native/web types validate scheme (private-use, loopback, or https) |
| `grant_types` | e.g. `authorization_code`, `client_credentials`, `refresh_token` |
| `scopes` | JSON array of scope strings (or `scopes_string` space-delimited) |
| `access_token_format` | `opaque` (default) or `jwt` ([RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html)) |
| `access_token_audiences` | JWT `aud` values when format is `jwt` (defaults to the AS issuer) |
| `resources` | Optional allow-list of resource indicators ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html)); empty allows any absolute URI |
| `required_amr` | Optional list of [RFC 8176](https://www.rfc-editor.org/rfc/rfc8176.html) `amr` values that authentication must include (all must match) |

### Authorization code flow

1. Browser: `GET /authorize?response_type=code&client_id=demo-client&redirect_uri=http://localhost:9000/callback&scope=openid&state=1`
2. Exchange code: `POST /token` with `grant_type=authorization_code`, `code`, `redirect_uri`, and HTTP Basic auth.

### Client credentials

`POST /token` with `grant_type=client_credentials` and Basic auth.

### Device authorization (RFC 8628)

1. Device: `POST /device_authorization` with `client_id` (`tv-device` in the example config).
2. User opens `verification_uri` or `verification_uri_complete` and approves the `user_code` at `/device`.
3. Device polls `POST /token` with `grant_type=urn:ietf:params:oauth:grant-type:device_code` and `device_code`.

### Discovery

`GET /.well-known/oauth-authorization-server` returns RFC 8414 metadata (includes `jwks_uri` and RFC 9728 `protected_resources` when configured). Set issuer with `-issuer` (default `http://localhost:8080`).

`GET /.well-known/openid-configuration` returns [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html) OP metadata for the same issuer (required fields plus overlapping AS endpoints such as revoke/introspect/PAR). Both documents use the configured `-issuer` (trimmed; no query or fragment). CORS `Access-Control-Allow-Origin: *` is set on these JSON endpoints.

`GET /.well-known/oauth-protected-resource` (and path suffixes for multi-resource hosts) returns [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728.html) protected resource metadata. The demo advertises the issuer as a resource and lists `authorization_servers`, `scopes_supported`, and `bearer_methods_supported`. Resource servers can also emit `resource_metadata` on `WWW-Authenticate` via [`pkg/oauth2/bearer`](pkg/oauth2/bearer).

Authorization redirects include `iss` matching that issuer (RFC 9207). Clients that talk to multiple authorization servers should reject responses whose `iss` does not match the expected metadata `issuer`. Production issuers should use the `https` scheme with no query or fragment.

`GET /.well-known/jwks.json` returns the public JWK Set (RFC 7517) for offline JWT verification.

### OpenID Connect (ID Token + UserInfo)

Authorize with `scope` including `openid` (optional `nonce`). The authorization-code token response includes a signed `id_token`. Call `GET /userinfo` with `Authorization: Bearer <access_token>` for `{"sub": ...}`.

ID Tokens include `amr` when the authenticator reports authentication methods ([RFC 8176](https://www.rfc-editor.org/rfc/rfc8176.html)). The in-memory demo authenticator maps to `pwd` (password). Custom authenticators should return registry values such as `otp`, `mfa`, `hwk`, or `sms`. Clients may set `required_amr` to refuse weaker methods at `/authorize`.

### Step-up authentication (RFC 9470)

Authorize with `acr_values` (space-delimited preference list) and/or `max_age` (seconds). Successful responses put `acr` and `auth_time` on the ID Token, JWT access tokens, and introspection. If the authenticator cannot meet the request, `/authorize` redirects with `error=unmet_authentication_requirements`.

Resource servers can emit challenges via [`pkg/oauth2/bearer.StepUpChallenge`](pkg/oauth2/bearer) (`error=insufficient_user_authentication` plus `acr_values` / `max_age`). Metadata advertises `acr_values_supported`.

### Token exchange (RFC 8693)

`POST /token` with `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, `subject_token`, and `subject_token_type`. Optional `actor_token` / `actor_token_type` for delegation (`act` on issued JWT / introspection). Supports exchanging this AS's access or refresh tokens (and JWTs when a verifier is configured). Successful responses include `issued_token_type`.

### Assertion grants and client auth (RFC 7521 / 7522 / 7523)

`POST /token` accepts JWT bearer (`urn:ietf:params:oauth:grant-type:jwt-bearer`) and SAML 2.0 bearer (`urn:ietf:params:oauth:grant-type:saml2-bearer`) grants when trusted issuers are registered on the assertion registry. Clients may authenticate with `client_assertion` / `client_assertion_type` using JWT (`jwt-bearer`) or SAML (`saml2-bearer`). SAML assertions are base64url-encoded Assertion XML with bearer `SubjectConfirmation`.

### JWT introspection responses (RFC 9701)

Send `Accept: application/token-introspection+jwt` to `/introspect` to receive a signed JWT (`typ=token-introspection+jwt`) instead of plain JSON. Metadata advertises `introspection_signing_alg_values_supported` when signing keys are configured.

### Resource server Bearer validation (RFC 6750 / RFC 9728)

Resource servers can validate access tokens with [`pkg/oauth2/bearer`](pkg/oauth2/bearer): parse `Authorization: Bearer`, look up opaque tokens in a `TokenStore` (and optionally verify JWT access tokens), and emit RFC 6750 `WWW-Authenticate` challenges on 401. Set `Validator.ResourceMetadata` (or `Error.ResourceMetadata`) to advertise the RFC 9728 metadata URL on challenges.

## Security (RFC 9700)

Defaults follow the OAuth 2.0 Security BCP where implemented: authorization code + PKCE for public clients, no implicit or password grants, exact redirect URI matching (loopback any-port for native apps), and refresh-token rotation. Native clients use `application_type=native` with private-use / loopback / claimed-HTTPS redirects and S256 PKCE. See the security section in [ARCHITECTURE.md](ARCHITECTURE.md) for the threat model and deployment notes.

## Documentation

See [ARCHITECTURE.md](ARCHITECTURE.md) for layout and RFC section mapping.

## Tests

```bash
go test -cover ./...
```

CI runs on pull requests and `main` via [`.github/workflows/ci.yml`](.github/workflows/ci.yml) (`go vet`, `go test -race`, `go build`). You can also run it manually under **Actions → CI → Run workflow**.

**Private repo:** GitHub Actions needs to be enabled under **Settings → Actions → General**, and the account must have Actions minutes (or billing) configured, or workflows will not start.

## Toolchain mismatch (`go1.22.12` does not match `go1.23.12`)

This happens when `GOROOT` points at one Go install but `go` on `PATH` is another (often after switching mise versions). Fix:

```bash
cd go-auth
mise trust    # once, so .mise.toml is used
unset GOROOT
go clean -cache -testcache
go build ./...
```

The project pins **Go 1.23.12** via [`.mise.toml`](.mise.toml) and `toolchain` in `go.mod`.
