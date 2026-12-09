package oauth2

import "time"

// GrantCIBA is the OpenID CIBA grant type.
const GrantCIBA GrantType = "urn:openid:params:grant-type:ciba"

// CIBA token delivery modes (OpenID CIBA Core §5).
const (
	CIBADeliveryPoll = "poll"
	CIBADeliveryPing = "ping"
	CIBADeliveryPush = "push"
)

// CIBAAuthenticationRequest is a pending backchannel authentication (OpenID CIBA Core).
type CIBAAuthenticationRequest struct {
	ClientID      string
	Scope         Scope
	Resources     []string
	LoginHint     string
	BindingMessage string
	UserCode      string
	ResourceOwner string
	Approved      bool
	Denied        bool
	ExpiresAt     time.Time
	PollInterval  time.Duration
	Consumed      bool
	Nonce         string
	AMR           []string
	ACR           string
	AuthTime      time.Time
}

// CIBAAuthenticationResponse is returned from the backchannel authentication endpoint.
type CIBAAuthenticationResponse struct {
	AuthReqID string
	ExpiresIn int64
	Interval  int64
}

// AllowsCIBADelivery reports whether the client is registered for the delivery mode.
func (c *Client) AllowsCIBADelivery(mode string) bool {
	if c == nil {
		return false
	}
	configured := c.BackchannelTokenDeliveryMode
	if configured == "" {
		configured = CIBADeliveryPoll
	}
	return configured == mode
}
