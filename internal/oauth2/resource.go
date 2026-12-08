package oauth2

import (
	"fmt"
	"net/url"
	"strings"
)

// ErrInvalidTarget is the RFC 8707 error when a resource indicator is invalid or unauthorized.
const ErrInvalidTarget ErrorCode = "invalid_target"

// ParseResourceIndicators validates RFC 8707 resource parameter values.
// Each value must be an absolute URI with no fragment component.
func ParseResourceIndicators(values []string) ([]string, error) {
	if len(values) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, raw := range values {
		v := strings.TrimSpace(raw)
		if v == "" {
			return nil, NewError(ErrInvalidTarget, "resource must not be empty")
		}
		u, err := url.Parse(v)
		if err != nil || u.Scheme == "" || u.Host == "" || !u.IsAbs() {
			return nil, NewError(ErrInvalidTarget, "resource must be an absolute URI")
		}
		if u.Fragment != "" || strings.Contains(v, "#") {
			return nil, NewError(ErrInvalidTarget, "resource must not include a fragment")
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out, nil
}

// AllowsResources reports whether every requested resource is permitted for the client.
// When the client has no registered resources, any syntactically valid resource is allowed.
func (c *Client) AllowsResources(requested []string) bool {
	if c == nil || len(requested) == 0 {
		return true
	}
	if len(c.Resources) == 0 {
		return true
	}
	allowed := make(map[string]struct{}, len(c.Resources))
	for _, r := range c.Resources {
		allowed[r] = struct{}{}
	}
	for _, r := range requested {
		if _, ok := allowed[r]; !ok {
			return false
		}
	}
	return true
}

// NarrowResources returns the intersection of previously granted resources and a token-request subset.
// If requested is empty, granted is returned unchanged.
// If granted is empty, requested is returned (caller must have already authorized requested).
func NarrowResources(granted, requested []string) ([]string, error) {
	if len(requested) == 0 {
		return append([]string(nil), granted...), nil
	}
	if len(granted) == 0 {
		return append([]string(nil), requested...), nil
	}
	allowed := make(map[string]struct{}, len(granted))
	for _, r := range granted {
		allowed[r] = struct{}{}
	}
	out := make([]string, 0, len(requested))
	for _, r := range requested {
		if _, ok := allowed[r]; !ok {
			return nil, NewError(ErrInvalidTarget, fmt.Sprintf("resource %q was not authorized", r))
		}
		out = append(out, r)
	}
	return out, nil
}
