package http

import (
	"net/http"
	"strings"

	"go-auth/internal/oauth2"
)

// issuerFromRequest returns configured issuer or derives it from the HTTP request.
func (s *Server) issuerFromRequest(r *http.Request) string {
	if s.Issuer != "" {
		if normalized, err := oauth2.NormalizeIssuer(s.Issuer); err == nil {
			return normalized
		}
		return strings.TrimRight(s.Issuer, "/")
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func writeDiscoveryJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	// Discovery endpoints are read by browser-based clients (OIDC Discovery §3).
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET")
	_ = writeJSON(w, v)
}

func (s *Server) handleAuthorizationServerMetadata(w http.ResponseWriter, r *http.Request) {
	meta := oauth2.BuildAuthorizationServerMetadata(s.issuerFromRequest(r))
	if s.Keys != nil {
		if algs := s.Keys.Algorithms(); len(algs) > 0 {
			meta.IntrospectionSigningAlgValuesSupported = algs
		}
	}
	if resources := s.protectedResourceIDs(); len(resources) > 0 {
		meta.ProtectedResources = resources
	}
	writeDiscoveryJSON(w, meta)
}

func (s *Server) protectedResourceIDs() []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(raw string) {
		id, err := oauth2.NormalizeResourceIdentifier(raw)
		if err != nil {
			return
		}
		if _, ok := seen[id]; ok {
			return
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	for _, id := range s.ProtectedResources {
		add(id)
	}
	for _, doc := range s.ProtectedResourceMetadata {
		add(doc.Resource)
	}
	return out
}

func (s *Server) handleProtectedResourceMetadata(w http.ResponseWriter, r *http.Request) {
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	requestURL := scheme + "://" + r.Host + r.URL.RequestURI()
	expected, err := oauth2.ResourceIdentifierFromMetadataRequest(requestURL, "")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	for _, doc := range s.ProtectedResourceMetadata {
		if err := oauth2.ValidateProtectedResourceMetadata(doc, expected); err == nil {
			writeDiscoveryJSON(w, doc)
			return
		}
	}
	http.NotFound(w, r)
}

func (s *Server) handleOpenIDConfiguration(w http.ResponseWriter, r *http.Request) {
	var algs []string
	if s.Keys != nil {
		algs = s.Keys.Algorithms()
	}
	meta := oauth2.BuildOpenIDProviderMetadata(s.issuerFromRequest(r), algs)
	writeDiscoveryJSON(w, meta)
}
