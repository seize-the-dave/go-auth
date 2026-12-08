package oauth2

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"go-auth/internal/jwa"
	"go-auth/internal/jwk"
	"go-auth/internal/jws"
	"go-auth/internal/jwt"
)

// DPoP header / token type constants (RFC 9449).
const (
	HeaderDPoP                    = "DPoP"
	HeaderDPoPNonce               = "DPoP-Nonce"
	TokenTypeDPoP                 = "DPoP"
	DPoPProofJWTType              = "dpop+jwt"
	ErrInvalidDPoPProof ErrorCode = "invalid_dpop_proof"
	ErrUseDPoPNonce     ErrorCode = "use_dpop_nonce"
)

// DPoPProofClaims are the JWT claims in a DPoP proof (RFC 9449 section 4.2).
type DPoPProofClaims struct {
	JTI   string           `json:"jti"`
	HTM   string           `json:"htm"`
	HTU   string           `json:"htu"`
	IAT   *jwt.NumericDate `json:"iat"`
	ATH   string           `json:"ath,omitempty"`
	Nonce string           `json:"nonce,omitempty"`
}

// DPoPProof is a verified DPoP proof.
type DPoPProof struct {
	Header     jws.Header
	Claims     DPoPProofClaims
	JWK        jwk.Key
	Thumbprint string // SHA-256 JWK thumbprint (jkt)
}

// DPoPValidateOptions configures DPoP proof validation at the authorization server.
type DPoPValidateOptions struct {
	Method string
	// HTU is the expected HTTP URI without query/fragment (RFC 9449).
	HTU string
	// AccessToken when set requires matching ath (protected resource use).
	AccessToken string
	// ExpectedNonce when non-empty requires matching nonce claim.
	ExpectedNonce string
	// RequireNonce rejects proofs without a nonce (server nonce mode).
	RequireNonce bool
	// Now defaults to time.Now.
	Now time.Time
	// MaxAge is the maximum age of iat (default 5m).
	MaxAge time.Duration
	// ClockSkew allows iat slightly in the future (default 30s).
	ClockSkew time.Duration
	// ReplayStore when set rejects reused jti values.
	ReplayStore DPoPReplayStore
	// Algorithms defaults to asymmetric JWA registry.
	Algorithms jws.Registry
}

// DPoPReplayStore tracks proof jti values to prevent replay (RFC 9449 section 11.1).
type DPoPReplayStore interface {
	Seen(jti string, expiresAt time.Time) (alreadySeen bool)
}

// MemoryDPoPReplayStore is an in-memory jti replay detector.
type MemoryDPoPReplayStore struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

// NewMemoryDPoPReplayStore constructs an empty replay store.
func NewMemoryDPoPReplayStore() *MemoryDPoPReplayStore {
	return &MemoryDPoPReplayStore{seen: make(map[string]time.Time)}
}

// Seen records jti or reports a replay.
func (s *MemoryDPoPReplayStore) Seen(jti string, expiresAt time.Time) bool {
	if s == nil || jti == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, exp := range s.seen {
		if now.After(exp) {
			delete(s.seen, k)
		}
	}
	if _, ok := s.seen[jti]; ok {
		return true
	}
	s.seen[jti] = expiresAt
	return false
}

// ValidateDPoPProof verifies a compact DPoP proof JWT (RFC 9449 section 4).
func ValidateDPoPProof(proofJWT string, opts DPoPValidateOptions) (*DPoPProof, error) {
	if proofJWT == "" {
		return nil, NewError(ErrInvalidDPoPProof, "DPoP proof is required")
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	maxAge := opts.MaxAge
	if maxAge == 0 {
		maxAge = 5 * time.Minute
	}
	skew := opts.ClockSkew
	if skew == 0 {
		skew = 30 * time.Second
	}
	algs := opts.Algorithms
	if algs == nil {
		algs = jwa.AsymmetricRegistry()
	}

	c, err := jws.Verify(proofJWT, jws.VerifyOptions{
		Algorithms: algs,
		Allowed:    asymmetricAlgNames(algs),
		KeyFunc: func(h jws.Header) (any, error) {
			key, err := jwkFromHeader(h)
			if err != nil {
				return nil, err
			}
			return key.PublicKey()
		},
	})
	if err != nil {
		return nil, NewError(ErrInvalidDPoPProof, "invalid DPoP proof signature")
	}
	if c.Header.Type != DPoPProofJWTType {
		return nil, NewError(ErrInvalidDPoPProof, "DPoP proof typ must be dpop+jwt")
	}
	pubJWK, err := jwkFromHeader(c.Header)
	if err != nil {
		return nil, NewError(ErrInvalidDPoPProof, err.Error())
	}
	jkt, err := pubJWK.ThumbprintSHA256()
	if err != nil {
		return nil, NewError(ErrInvalidDPoPProof, "invalid DPoP jwk")
	}

	var claims DPoPProofClaims
	if err := json.Unmarshal(c.Payload, &claims); err != nil {
		return nil, NewError(ErrInvalidDPoPProof, "invalid DPoP proof claims")
	}
	if claims.JTI == "" || claims.HTM == "" || claims.HTU == "" || claims.IAT == nil {
		return nil, NewError(ErrInvalidDPoPProof, "DPoP proof missing required claims")
	}
	if !strings.EqualFold(claims.HTM, opts.Method) {
		return nil, NewError(ErrInvalidDPoPProof, "DPoP htm mismatch")
	}
	if normalizeHTU(claims.HTU) != normalizeHTU(opts.HTU) {
		return nil, NewError(ErrInvalidDPoPProof, "DPoP htu mismatch")
	}
	iat := claims.IAT.Time
	if iat.After(now.Add(skew)) {
		return nil, NewError(ErrInvalidDPoPProof, "DPoP iat in the future")
	}
	if now.Sub(iat) > maxAge {
		return nil, NewError(ErrInvalidDPoPProof, "DPoP proof expired")
	}
	if opts.RequireNonce || opts.ExpectedNonce != "" {
		if claims.Nonce == "" {
			return nil, NewError(ErrUseDPoPNonce, "DPoP nonce required")
		}
		if opts.ExpectedNonce != "" && claims.Nonce != opts.ExpectedNonce {
			return nil, NewError(ErrInvalidDPoPProof, "DPoP nonce mismatch")
		}
	}
	if opts.AccessToken != "" {
		want := AccessTokenHash(opts.AccessToken)
		if claims.ATH != want {
			return nil, NewError(ErrInvalidDPoPProof, "DPoP ath mismatch")
		}
	}
	if opts.ReplayStore != nil && opts.ReplayStore.Seen(claims.JTI, iat.Add(maxAge)) {
		return nil, NewError(ErrInvalidDPoPProof, "DPoP proof replayed")
	}

	return &DPoPProof{
		Header:     c.Header,
		Claims:     claims,
		JWK:        pubJWK,
		Thumbprint: jkt,
	}, nil
}

// AccessTokenHash returns the base64url SHA-256 of the access token (RFC 9449 ath).
func AccessTokenHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// HTUFromRequest builds the DPoP htu value from scheme/host/path (no query/fragment).
func HTUFromRequest(scheme, host, path string) string {
	if scheme == "" {
		scheme = "https"
	}
	if path == "" {
		path = "/"
	}
	return strings.TrimRight(scheme, ":") + "://" + host + path
}

func normalizeHTU(u string) string {
	return strings.TrimRight(u, "/")
}

func jwkFromHeader(h jws.Header) (jwk.Key, error) {
	if h.Extra == nil {
		return jwk.Key{}, fmt.Errorf("missing jwk")
	}
	raw, ok := h.Extra["jwk"]
	if !ok {
		return jwk.Key{}, fmt.Errorf("missing jwk")
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return jwk.Key{}, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return jwk.Key{}, err
	}
	for _, priv := range []string{"d", "p", "q", "dp", "dq", "qi", "oth"} {
		if _, ok := m[priv]; ok {
			return jwk.Key{}, fmt.Errorf("DPoP jwk must not contain private parameters")
		}
	}
	var key jwk.Key
	if err := json.Unmarshal(b, &key); err != nil {
		return jwk.Key{}, err
	}
	if key.KeyType == "" {
		return jwk.Key{}, fmt.Errorf("jwk missing kty")
	}
	return key, nil
}

func asymmetricAlgNames(reg jws.Registry) []string {
	out := make([]string, 0, len(reg))
	for name := range reg {
		out = append(out, name)
	}
	return out
}
