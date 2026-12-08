package oauth2

import (
	"fmt"
	"net/url"
	"strings"
)

// DefaultProtectedResourceWellKnown is the RFC 9728 well-known path suffix.
const DefaultProtectedResourceWellKnown = "oauth-protected-resource"

// ProtectedResourceMetadata is RFC 9728 OAuth 2.0 Protected Resource Metadata.
type ProtectedResourceMetadata struct {
	Resource                             string   `json:"resource"`
	AuthorizationServers                 []string `json:"authorization_servers,omitempty"`
	JWKSURI                              string   `json:"jwks_uri,omitempty"`
	ScopesSupported                      []string `json:"scopes_supported,omitempty"`
	BearerMethodsSupported               []string `json:"bearer_methods_supported,omitempty"`
	ResourceSigningAlgValuesSupported    []string `json:"resource_signing_alg_values_supported,omitempty"`
	ResourceName                         string   `json:"resource_name,omitempty"`
	ResourceDocumentation                string   `json:"resource_documentation,omitempty"`
	ResourcePolicyURI                    string   `json:"resource_policy_uri,omitempty"`
	ResourceTosURI                       string   `json:"resource_tos_uri,omitempty"`
	TLSClientCertificateBoundAccessTokens bool     `json:"tls_client_certificate_bound_access_tokens,omitempty"`
	AuthorizationDetailsTypesSupported   []string `json:"authorization_details_types_supported,omitempty"`
	DPoPSigningAlgValuesSupported        []string `json:"dpop_signing_alg_values_supported,omitempty"`
	DPoPBoundAccessTokensRequired        bool     `json:"dpop_bound_access_tokens_required,omitempty"`
}

// ProtectedResourceMetadataOptions configures BuildProtectedResourceMetadata.
type ProtectedResourceMetadataOptions struct {
	Resource              string
	AuthorizationServers  []string
	ScopesSupported       []string
	BearerMethodsSupported []string
	ResourceName          string
	ResourceDocumentation string
	// Include defaults: header bearer method, tls_client_certificate_bound_access_tokens,
	// and common DPoP algs when the corresponding slices/bools are left empty/false.
	WithDefaults bool
}

// NormalizeResourceIdentifier validates and normalizes an RFC 9728 resource identifier.
// Trailing slash on the path root is trimmed; fragment is rejected; query is allowed but discouraged.
func NormalizeResourceIdentifier(resource string) (string, error) {
	resource = strings.TrimSpace(resource)
	if resource == "" {
		return "", fmt.Errorf("oauth2: resource identifier is required")
	}
	u, err := url.Parse(resource)
	if err != nil {
		return "", fmt.Errorf("oauth2: resource identifier: %w", err)
	}
	if u.Scheme == "" || u.Host == "" || !u.IsAbs() {
		return "", fmt.Errorf("oauth2: resource identifier must be an absolute URL")
	}
	if u.Fragment != "" || strings.Contains(resource, "#") {
		return "", fmt.Errorf("oauth2: resource identifier must not include a fragment")
	}
	if u.Path == "/" {
		u.Path = ""
	}
	return u.String(), nil
}

// ProtectedResourceMetadataURL builds the well-known metadata URL for a resource identifier (RFC 9728 §3).
// wellKnownSuffix defaults to oauth-protected-resource.
func ProtectedResourceMetadataURL(resourceIdentifier, wellKnownSuffix string) (string, error) {
	resourceIdentifier, err := NormalizeResourceIdentifier(resourceIdentifier)
	if err != nil {
		return "", err
	}
	if wellKnownSuffix == "" {
		wellKnownSuffix = DefaultProtectedResourceWellKnown
	}
	wellKnownSuffix = strings.Trim(wellKnownSuffix, "/")

	u, err := url.Parse(resourceIdentifier)
	if err != nil {
		return "", fmt.Errorf("oauth2: resource identifier: %w", err)
	}
	path := strings.TrimPrefix(u.EscapedPath(), "/")
	u.Path = "/.well-known/" + wellKnownSuffix
	u.RawPath = ""
	if path != "" {
		u.Path += "/" + path
	}
	// Keep query from the resource identifier when present (RFC 9728 §3.1).
	return u.String(), nil
}

// ResourceIdentifierFromMetadataRequest reconstructs the resource identifier that maps to a metadata request URL.
// requestURL is the full URL used to fetch metadata (e.g. https://rs.example/.well-known/oauth-protected-resource/api).
func ResourceIdentifierFromMetadataRequest(requestURL, wellKnownSuffix string) (string, error) {
	if wellKnownSuffix == "" {
		wellKnownSuffix = DefaultProtectedResourceWellKnown
	}
	wellKnownSuffix = strings.Trim(wellKnownSuffix, "/")
	prefix := "/.well-known/" + wellKnownSuffix

	u, err := url.Parse(requestURL)
	if err != nil {
		return "", fmt.Errorf("oauth2: metadata URL: %w", err)
	}
	if u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("oauth2: metadata URL must be absolute")
	}
	path := u.EscapedPath()
	if path != prefix && !strings.HasPrefix(path, prefix+"/") {
		return "", fmt.Errorf("oauth2: metadata URL path must start with %s", prefix)
	}
	rest := strings.TrimPrefix(path, prefix)
	rest = strings.TrimPrefix(rest, "/")

	out := &url.URL{Scheme: u.Scheme, Host: u.Host, RawQuery: u.RawQuery}
	if rest != "" {
		out.Path = "/" + rest
	}
	return NormalizeResourceIdentifier(out.String())
}

// BuildProtectedResourceMetadata constructs RFC 9728 metadata for a resource.
func BuildProtectedResourceMetadata(opts ProtectedResourceMetadataOptions) (ProtectedResourceMetadata, error) {
	resource, err := NormalizeResourceIdentifier(opts.Resource)
	if err != nil {
		return ProtectedResourceMetadata{}, err
	}
	meta := ProtectedResourceMetadata{
		Resource:               resource,
		AuthorizationServers:   append([]string(nil), opts.AuthorizationServers...),
		ScopesSupported:        append([]string(nil), opts.ScopesSupported...),
		BearerMethodsSupported: append([]string(nil), opts.BearerMethodsSupported...),
		ResourceName:           opts.ResourceName,
		ResourceDocumentation:  opts.ResourceDocumentation,
	}
	if opts.WithDefaults {
		if len(meta.BearerMethodsSupported) == 0 {
			meta.BearerMethodsSupported = []string{"header"}
		}
		meta.TLSClientCertificateBoundAccessTokens = true
		if len(meta.DPoPSigningAlgValuesSupported) == 0 {
			meta.DPoPSigningAlgValuesSupported = []string{
				"RS256", "RS384", "RS512",
				"ES256", "ES384", "ES512",
			}
		}
		if len(meta.AuthorizationDetailsTypesSupported) == 0 {
			meta.AuthorizationDetailsTypesSupported = []string{
				"payment_initiation",
				"account_information",
				"openid_credential",
			}
		}
	}
	return meta, nil
}

// ValidateProtectedResourceMetadata checks RFC 9728 §3.3: resource must equal the expected identifier.
func ValidateProtectedResourceMetadata(meta ProtectedResourceMetadata, expectedResource string) error {
	expected, err := NormalizeResourceIdentifier(expectedResource)
	if err != nil {
		return err
	}
	got, err := NormalizeResourceIdentifier(meta.Resource)
	if err != nil {
		return fmt.Errorf("oauth2: metadata resource: %w", err)
	}
	if got != expected {
		return fmt.Errorf("oauth2: metadata resource %q does not match expected %q", got, expected)
	}
	return nil
}
