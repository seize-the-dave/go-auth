package memory

import (
	"context"
	"sync"
	"time"

	"go-auth/internal/oauth2"
)

type cibaEntry struct {
	rec      *oauth2.CIBAAuthenticationRequest
	lastPoll time.Time
}

// CIBAStore stores CIBA authentication requests in memory.
type CIBAStore struct {
	mu    sync.Mutex
	byID  map[string]*cibaEntry
}

// NewCIBAStore returns an empty CIBA store.
func NewCIBAStore() *CIBAStore {
	return &CIBAStore{byID: make(map[string]*cibaEntry)}
}

// SaveAuthReq implements oauth2.CIBAStore.
func (s *CIBAStore) SaveAuthReq(_ context.Context, authReqIDPlain string, rec *oauth2.CIBAAuthenticationRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byID[cibaKey(authReqIDPlain)] = &cibaEntry{rec: cloneCIBA(rec)}
	return nil
}

// GetByAuthReqID implements oauth2.CIBAStore.
func (s *CIBAStore) GetByAuthReqID(_ context.Context, authReqIDPlain string) (*oauth2.CIBAAuthenticationRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ent, ok := s.byID[cibaKey(authReqIDPlain)]
	if !ok {
		return nil, oauth2.NewError(oauth2.ErrInvalidGrant, "invalid auth_req_id")
	}
	return cloneCIBA(ent.rec), nil
}

// ApproveAuthReq implements oauth2.CIBAStore.
func (s *CIBAStore) ApproveAuthReq(_ context.Context, authReqIDPlain, resourceOwner string, amr []string, acr string, authTime time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ent, ok := s.byID[cibaKey(authReqIDPlain)]
	if !ok || ent.rec.Consumed {
		return oauth2.NewError(oauth2.ErrInvalidGrant, "invalid auth_req_id")
	}
	if time.Now().After(ent.rec.ExpiresAt) {
		return oauth2.NewError(oauth2.ErrExpiredToken, "auth_req_id expired")
	}
	ent.rec.Approved = true
	ent.rec.Denied = false
	ent.rec.ResourceOwner = resourceOwner
	ent.rec.AMR = append([]string(nil), amr...)
	ent.rec.ACR = acr
	ent.rec.AuthTime = authTime
	return nil
}

// DenyAuthReq implements oauth2.CIBAStore.
func (s *CIBAStore) DenyAuthReq(_ context.Context, authReqIDPlain string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ent, ok := s.byID[cibaKey(authReqIDPlain)]
	if !ok {
		return oauth2.NewError(oauth2.ErrInvalidGrant, "invalid auth_req_id")
	}
	ent.rec.Denied = true
	ent.rec.Approved = false
	return nil
}

// RecordPoll implements oauth2.CIBAStore.
func (s *CIBAStore) RecordPoll(_ context.Context, authReqIDPlain string, now time.Time) (time.Duration, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ent, ok := s.byID[cibaKey(authReqIDPlain)]
	if !ok {
		return 0, false, oauth2.NewError(oauth2.ErrInvalidGrant, "invalid auth_req_id")
	}
	interval := ent.rec.PollInterval
	if !ent.lastPoll.IsZero() && now.Before(ent.lastPoll.Add(interval)) {
		ent.rec.PollInterval += 5 * time.Second
		return ent.rec.PollInterval, true, nil
	}
	ent.lastPoll = now
	return ent.rec.PollInterval, false, nil
}

// ConsumeAuthReq implements oauth2.CIBAStore.
func (s *CIBAStore) ConsumeAuthReq(_ context.Context, authReqIDPlain string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ent, ok := s.byID[cibaKey(authReqIDPlain)]
	if !ok {
		return oauth2.NewError(oauth2.ErrInvalidGrant, "invalid auth_req_id")
	}
	ent.rec.Consumed = true
	return nil
}

func cibaKey(plain string) string { return string(oauth2.HashToken(plain)) }

func cloneCIBA(rec *oauth2.CIBAAuthenticationRequest) *oauth2.CIBAAuthenticationRequest {
	if rec == nil {
		return nil
	}
	cp := *rec
	cp.Scope = append(oauth2.Scope(nil), rec.Scope...)
	cp.Resources = append([]string(nil), rec.Resources...)
	cp.AMR = append([]string(nil), rec.AMR...)
	return &cp
}
