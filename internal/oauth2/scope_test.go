package oauth2_test

import (
	"testing"

	"go-auth/internal/oauth2"
)

func TestParseScope(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", ""},
		{"single", "openid", "openid"},
		{"sorted", "profile openid", "openid profile"},
		{"dedupe", "openid openid", "openid"},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := oauth2.ParseScope(tt.in).String()
			if got != tt.want {
				t.Fatalf("got %q want %q", got, tt.want)
			}
		})
	}
}

func TestScopeContainsAllAndNarrow(t *testing.T) {
	t.Parallel()
	base := oauth2.ParseScope("openid profile email")
	if !base.ContainsAll(oauth2.ParseScope("openid profile")) {
		t.Fatal("expected subset")
	}
	narrow, ok := base.Narrow(oauth2.ParseScope("profile"))
	if !ok || narrow.String() != "profile" {
		t.Fatalf("narrow: ok=%v scope=%s", ok, narrow.String())
	}
	if _, ok := base.Narrow(oauth2.ParseScope("admin")); ok {
		t.Fatal("expected narrow failure")
	}
}
