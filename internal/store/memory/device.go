package memory

import (
	"context"
	"sync"
	"time"

	"go-auth/internal/oauth2"
)

type deviceEntry struct {
	rec      *oauth2.DeviceAuthorization
	lastPoll time.Time
}

// DeviceStore stores device authorizations in memory.
type DeviceStore struct {
	mu       sync.Mutex
	byDevice map[string]*deviceEntry
	byUser   map[string]string
}

// NewDeviceStore returns an empty device store.
func NewDeviceStore() *DeviceStore {
	return &DeviceStore{
		byDevice: make(map[string]*deviceEntry),
		byUser:   make(map[string]string),
	}
}

// SaveDevice implements oauth2.DeviceStore.
func (s *DeviceStore) SaveDevice(_ context.Context, deviceCodePlain string, rec *oauth2.DeviceAuthorization) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := deviceKey(deviceCodePlain)
	s.byDevice[key] = &deviceEntry{rec: rec}
	s.byUser[oauth2.NormalizeUserCode(rec.UserCode)] = key
	return nil
}

// GetByDeviceCode implements oauth2.DeviceStore.
func (s *DeviceStore) GetByDeviceCode(_ context.Context, deviceCodePlain string) (*oauth2.DeviceAuthorization, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ent, ok := s.byDevice[deviceKey(deviceCodePlain)]
	if !ok {
		return nil, oauth2.NewError(oauth2.ErrInvalidGrant, "invalid device code")
	}
	return cloneDevice(ent.rec), nil
}

// GetByUserCode implements oauth2.DeviceStore.
func (s *DeviceStore) GetByUserCode(_ context.Context, userCode string) (*oauth2.DeviceAuthorization, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key, ok := s.byUser[oauth2.NormalizeUserCode(userCode)]
	if !ok {
		return nil, "", oauth2.NewError(oauth2.ErrInvalidRequest, "invalid user code")
	}
	ent := s.byDevice[key]
	if ent == nil {
		return nil, "", oauth2.NewError(oauth2.ErrInvalidRequest, "invalid user code")
	}
	return cloneDevice(ent.rec), key, nil
}

// ApproveByUserCode implements oauth2.DeviceStore.
func (s *DeviceStore) ApproveByUserCode(_ context.Context, userCode, resourceOwner string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key, ok := s.byUser[oauth2.NormalizeUserCode(userCode)]
	if !ok {
		return oauth2.NewError(oauth2.ErrInvalidRequest, "invalid user code")
	}
	ent := s.byDevice[key]
	if ent == nil || ent.rec.Consumed {
		return oauth2.NewError(oauth2.ErrInvalidRequest, "invalid user code")
	}
	if time.Now().After(ent.rec.ExpiresAt) {
		return oauth2.NewError(oauth2.ErrExpiredToken, "device code expired")
	}
	ent.rec.Approved = true
	ent.rec.Denied = false
	ent.rec.ResourceOwner = resourceOwner
	return nil
}

// DenyByUserCode implements oauth2.DeviceStore.
func (s *DeviceStore) DenyByUserCode(_ context.Context, userCode string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key, ok := s.byUser[oauth2.NormalizeUserCode(userCode)]
	if !ok {
		return oauth2.NewError(oauth2.ErrInvalidRequest, "invalid user code")
	}
	ent := s.byDevice[key]
	if ent == nil {
		return oauth2.NewError(oauth2.ErrInvalidRequest, "invalid user code")
	}
	ent.rec.Denied = true
	ent.rec.Approved = false
	return nil
}

// RecordPoll implements oauth2.DeviceStore.
func (s *DeviceStore) RecordPoll(_ context.Context, deviceCodePlain string, now time.Time) (time.Duration, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ent, ok := s.byDevice[deviceKey(deviceCodePlain)]
	if !ok {
		return 0, false, oauth2.NewError(oauth2.ErrInvalidGrant, "invalid device code")
	}
	interval := ent.rec.PollInterval
	if !ent.lastPoll.IsZero() && now.Before(ent.lastPoll.Add(interval)) {
		ent.rec.PollInterval += 5 * time.Second
		return ent.rec.PollInterval, true, nil
	}
	ent.lastPoll = now
	return ent.rec.PollInterval, false, nil
}

// ConsumeDevice implements oauth2.DeviceStore.
func (s *DeviceStore) ConsumeDevice(_ context.Context, deviceCodePlain string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := deviceKey(deviceCodePlain)
	ent, ok := s.byDevice[key]
	if !ok {
		return oauth2.NewError(oauth2.ErrInvalidGrant, "invalid device code")
	}
	ent.rec.Consumed = true
	delete(s.byUser, oauth2.NormalizeUserCode(ent.rec.UserCode))
	return nil
}

func deviceKey(plain string) string { return string(oauth2.HashToken(plain)) }

func cloneDevice(rec *oauth2.DeviceAuthorization) *oauth2.DeviceAuthorization {
	if rec == nil {
		return nil
	}
	cp := *rec
	cp.Scope = append(oauth2.Scope(nil), rec.Scope...)
	return &cp
}
