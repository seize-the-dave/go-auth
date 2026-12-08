package oauth2_test

import (
	"testing"

	"go-auth/internal/oauth2"
)

func TestNormalizeAMR(t *testing.T) {
	t.Parallel()
	got := oauth2.NormalizeAMR([]string{" pwd ", "", "otp", "pwd", " mfa "})
	want := []string{"pwd", "otp", "mfa"}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
	if oauth2.NormalizeAMR(nil) != nil {
		t.Fatal("nil input should stay nil")
	}
}

func TestAMRSatisfies(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		actual   []string
		required []string
		ok       bool
	}{
		{name: "no requirement", actual: nil, required: nil, ok: true},
		{name: "empty required", actual: []string{oauth2.AMRPassword}, required: nil, ok: true},
		{name: "pwd matches", actual: []string{oauth2.AMRPassword}, required: []string{oauth2.AMRPassword}, ok: true},
		{name: "mfa+pwd satisfies otp requirement fails", actual: []string{oauth2.AMRPassword, oauth2.AMRMFA}, required: []string{oauth2.AMROTP}, ok: false},
		{name: "subset required", actual: []string{oauth2.AMRPassword, oauth2.AMROTP, oauth2.AMRMFA}, required: []string{oauth2.AMRPassword, oauth2.AMROTP}, ok: true},
		{name: "missing actual", actual: nil, required: []string{oauth2.AMRPassword}, ok: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := oauth2.AMRSatisfies(tc.actual, tc.required); got != tc.ok {
				t.Fatalf("AMRSatisfies(%v,%v)=%v want %v", tc.actual, tc.required, got, tc.ok)
			}
		})
	}
}

func TestIsKnownAMR(t *testing.T) {
	t.Parallel()
	if !oauth2.IsKnownAMR(oauth2.AMRPassword) {
		t.Fatal("pwd should be known")
	}
	if oauth2.IsKnownAMR("custom-method") {
		t.Fatal("custom should be unknown")
	}
	if len(oauth2.SupportedAMRValues()) == 0 {
		t.Fatal("supported list empty")
	}
}
