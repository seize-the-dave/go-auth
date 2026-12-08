package memory

import (
	"context"
	"sync"
	"time"

	"go-auth/internal/oauth2"
)

// PARStore is an in-memory RFC 9126 pushed authorization request store.
type PARStore struct {
	mu   sync.Mutex
	recs map[string]*oauth2.PushedAuthorizationRequest
}

// NewPARStore returns an empty PAR store.
func NewPARStore() *PARStore {
	return &PARStore{recs: make(map[string]*oauth2.PushedAuthorizationRequest)}
}

// SavePAR implements oauth2.PARStore.
func (s *PARStore) SavePAR(_ context.Context, requestURI string, rec *oauth2.PushedAuthorizationRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *rec
	cp.Resources = append([]string(nil), rec.Resources...)
	cp.AuthorizationDetails = oauth2.CloneAuthorizationDetails(rec.AuthorizationDetails)
	s.recs[requestURI] = &cp
	return nil
}

// ConsumePAR implements oauth2.PARStore (single-use).
func (s *PARStore) ConsumePAR(_ context.Context, requestURI string) (*oauth2.PushedAuthorizationRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.recs[requestURI]
	if !ok {
		return nil, oauth2.NewError(oauth2.ErrInvalidRequest, "invalid request_uri")
	}
	delete(s.recs, requestURI)
	if time.Now().After(rec.ExpiresAt) {
		return nil, oauth2.NewError(oauth2.ErrInvalidRequest, "request_uri expired")
	}
	cp := *rec
	cp.Resources = append([]string(nil), rec.Resources...)
	cp.AuthorizationDetails = oauth2.CloneAuthorizationDetails(rec.AuthorizationDetails)
	return &cp, nil
}
