package http

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"go-auth/internal/oauth2"
)

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if s.Registration == nil {
		writeTokenError(w, oauth2.NewError(oauth2.ErrServerError, "registration endpoint unavailable"), false)
		return
	}
	ct := r.Header.Get("Content-Type")
	if ct != "" && !strings.HasPrefix(ct, "application/json") {
		writeTokenError(w, oauth2.NewError(oauth2.ErrInvalidRequest, "content-type must be application/json"), false)
		return
	}

	var req oauth2.RegistrationRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBodyBytes))
	if err := dec.Decode(&req); err != nil {
		writeTokenError(w, oauth2.NewError(oauth2.ErrInvalidClientMetadata, "invalid JSON client metadata"), false)
		return
	}

	resp, err := s.Registration.Register(r.Context(), req, bearerAccessToken(r.Header.Get("Authorization")))
	if err != nil {
		oe := oauth2.AsOAuthError(err)
		wwwAuth := oe.Code == oauth2.ErrInvalidToken
		if wwwAuth {
			w.Header().Set("WWW-Authenticate", `Bearer realm="oauth", error="invalid_token"`)
		}
		writeTokenError(w, err, false)
		return
	}

	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusCreated)
	_ = writeJSON(w, resp)
}

func bearerAccessToken(authorization string) string {
	const prefix = "Bearer "
	if len(authorization) < len(prefix) || !strings.EqualFold(authorization[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(authorization[len(prefix):])
}
