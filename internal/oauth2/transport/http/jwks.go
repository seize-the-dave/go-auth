package http

import (
	"net/http"

	"go-auth/internal/jwk"
)

func (s *Server) handleJWKS(w http.ResponseWriter, r *http.Request) {
	if s.Keys == nil {
		w.Header().Set("Content-Type", "application/json")
		_ = writeJSON(w, jwk.Set{Keys: []jwk.Key{}})
		return
	}
	set, err := s.Keys.PublicJWKS()
	if err != nil {
		if s.Logger != nil {
			s.Logger.ErrorContext(r.Context(), "jwks encode failed", "error", err)
		}
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=60")
	_ = writeJSON(w, set)
}
