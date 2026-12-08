package oauth2

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// GrantDeviceCode is the RFC 8628 device authorization grant URN.
const GrantDeviceCode GrantType = "urn:ietf:params:oauth:grant-type:device_code"

// RFC 8628 device authorization token endpoint error codes (section 3.5).
const (
	ErrAuthorizationPending ErrorCode = "authorization_pending"
	ErrSlowDown             ErrorCode = "slow_down"
	ErrExpiredToken         ErrorCode = "expired_token"
)

const userCodeAlphabet = "BCDFGHJKLMNPQRSTVWXYZ23456789"

// DeviceAuthorization is a pending device code request (RFC 8628).
type DeviceAuthorization struct {
	ClientID      string
	Scope         Scope
	Resources     []string
	UserCode      string
	ResourceOwner string
	Approved      bool
	Denied        bool
	ExpiresAt     time.Time
	PollInterval  time.Duration
	Consumed      bool
}

// DeviceAuthorizationResponse is returned from the device authorization endpoint.
type DeviceAuthorizationResponse struct {
	DeviceCode              string
	UserCode                string
	VerificationURI         string
	VerificationURIComplete string
	ExpiresIn               int64
	Interval                int64
}

// NormalizeUserCode uppercases and strips separators for lookup.
func NormalizeUserCode(code string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	code = strings.ReplaceAll(code, "-", "")
	return code
}

// FormatUserCode displays an 8-character code as XXXX-XXXX.
func FormatUserCode(normalized string) string {
	n := NormalizeUserCode(normalized)
	if len(n) != 8 {
		return normalized
	}
	return n[:4] + "-" + n[4:]
}

// GenerateUserCode returns an 8-character user code from the RFC-recommended charset.
func GenerateUserCode() (string, error) {
	var b strings.Builder
	max := big.NewInt(int64(len(userCodeAlphabet)))
	for i := 0; i < 8; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", fmt.Errorf("user code: %w", err)
		}
		b.WriteByte(userCodeAlphabet[n.Int64()])
	}
	return FormatUserCode(b.String()), nil
}
