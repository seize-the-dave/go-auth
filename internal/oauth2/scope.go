package oauth2

import (
	"slices"
	"strings"
)

// Scope is a set of space-delimited OAuth 2.0 scope values (RFC 6749 section 3.3).
type Scope []string

// ParseScope splits a space-delimited scope string into a normalized set.
func ParseScope(s string) Scope {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Fields(s)
	slices.Sort(parts)
	return dedupeSorted(parts)
}

// String returns scopes as a space-delimited string.
func (s Scope) String() string {
	if len(s) == 0 {
		return ""
	}
	cp := slices.Clone(s)
	slices.Sort(cp)
	return strings.Join(dedupeSorted(cp), " ")
}

// Contains reports whether scope value v is present.
func (s Scope) Contains(v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// ContainsAll returns true if every element of other is in s.
func (s Scope) ContainsAll(other Scope) bool {
	if len(other) == 0 {
		return true
	}
	set := make(map[string]struct{}, len(s))
	for _, v := range s {
		set[v] = struct{}{}
	}
	for _, v := range other {
		if _, ok := set[v]; !ok {
			return false
		}
	}
	return true
}

// Narrow returns the intersection when narrowing refresh scope; must be subset of original.
func (s Scope) Narrow(requested Scope) (Scope, bool) {
	if len(requested) == 0 {
		return slices.Clone(s), true
	}
	if !s.ContainsAll(requested) {
		return nil, false
	}
	return slices.Clone(requested), true
}

func dedupeSorted(sorted []string) []string {
	if len(sorted) == 0 {
		return nil
	}
	out := []string{sorted[0]}
	for i := 1; i < len(sorted); i++ {
		if sorted[i] != sorted[i-1] {
			out = append(out, sorted[i])
		}
	}
	return out
}
