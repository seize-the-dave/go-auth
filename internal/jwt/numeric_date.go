package jwt

import (
	"encoding/json"
	"fmt"
	"math"
	"time"
)

// NumericDate is a JWT NumericDate (RFC 7519 section 2): seconds since the Unix epoch.
type NumericDate struct {
	time.Time
}

// NewNumericDate returns a NumericDate truncated to whole seconds (UTC).
func NewNumericDate(t time.Time) *NumericDate {
	if t.IsZero() {
		return nil
	}
	return &NumericDate{Time: t.UTC().Truncate(time.Second)}
}

// Unix returns the NumericDate as Unix seconds.
func (n *NumericDate) Unix() int64 {
	if n == nil {
		return 0
	}
	return n.Time.Unix()
}

// MarshalJSON encodes the NumericDate as a JSON number.
func (n *NumericDate) MarshalJSON() ([]byte, error) {
	if n == nil {
		return []byte("null"), nil
	}
	return json.Marshal(n.Time.Unix())
}

// UnmarshalJSON decodes a JSON number (integer or fractional seconds) into a NumericDate.
func (n *NumericDate) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		n.Time = time.Time{}
		return nil
	}
	var v float64
	if err := json.Unmarshal(data, &v); err != nil {
		return fmt.Errorf("jwt: numeric date: %w", err)
	}
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return fmt.Errorf("jwt: numeric date: invalid value")
	}
	sec, frac := math.Modf(v)
	n.Time = time.Unix(int64(sec), int64(frac*1e9)).UTC()
	return nil
}
