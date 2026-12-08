package http

import (
	"net/http"
	"strings"

	"go-auth/internal/oauth2"
)

// issuerFromRequest returns configured issuer or derives it from the HTTP request.
func (s *Server) issuerFromRequest(r *http.Request) string {
	if s.Issuer != "" {
		return strings.TrimRight(s.Issuer, "/")
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (s *Server) handleAuthorizationServerMetadata(w http.ResponseWriter, r *http.Request) {
	meta := oauth2.BuildAuthorizationServerMetadata(s.issuerFromRequest(r))
	if s.Keys != nil {
		if algs := s.Keys.Algorithms(); len(algs) > 0 {
			meta.IntrospectionSigningAlgValuesSupported = algs
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = writeJSON(w, meta)
}

func (s *Server) handleOpenIDConfiguration(w http.ResponseWriter, r *http.Request) {
	var algs []string
	if s.Keys != nil {
		algs = s.Keys.Algorithms()
	}
	meta := oauth2.BuildOpenIDProviderMetadata(s.issuerFromRequest(r), algs)
	w.Header().Set("Content-Type", "application/json")
	_ = writeJSON(w, meta)
}
