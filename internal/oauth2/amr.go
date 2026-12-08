package oauth2

import "strings"

// RFC 8176 Authentication Method Reference values supported by this authorization server.
// Custom values may still be emitted by authenticators; these are the documented defaults.
const (
	AMRFace              = "face"
	AMRFingerprint       = "fpt"
	AMRGeo               = "geo"
	AMRHardwareKey       = "hwk"
	AMRIris              = "iris"
	AMRKBA               = "kba"
	AMRMultiChannel      = "mca"
	AMRMFA               = "mfa"
	AMROTP               = "otp"
	AMRPIN               = "pin"
	AMRPassword          = "pwd"
	AMRRiskBased         = "rba"
	AMRRetina            = "retina"
	AMRSmartCard         = "sc"
	AMRSMS               = "sms"
	AMRSoftwareKey       = "swk"
	AMRTelephone         = "tel"
	AMRUserPresence      = "user"
	AMRVoiceBiometric    = "vbm"
	AMRWindowsIntegrated = "wia"
)

// SupportedAMRValues lists the RFC 8176 registry values this AS documents and understands.
func SupportedAMRValues() []string {
	return []string{
		AMRFace, AMRFingerprint, AMRGeo, AMRHardwareKey, AMRIris, AMRKBA,
		AMRMultiChannel, AMRMFA, AMROTP, AMRPIN, AMRPassword, AMRRiskBased,
		AMRRetina, AMRSmartCard, AMRSMS, AMRSoftwareKey, AMRTelephone,
		AMRUserPresence, AMRVoiceBiometric, AMRWindowsIntegrated,
	}
}

// CloneAMR returns a defensive copy of amr values.
func CloneAMR(amr []string) []string {
	if len(amr) == 0 {
		return nil
	}
	return append([]string(nil), amr...)
}

// NormalizeAMR trims values, drops empties, and de-duplicates while preserving order.
func NormalizeAMR(amr []string) []string {
	if len(amr) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(amr))
	out := make([]string, 0, len(amr))
	for _, v := range amr {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// AMRSatisfies reports whether actual contains every required AMR value (order-independent).
// Empty required always succeeds. Empty actual fails when required is non-empty.
func AMRSatisfies(actual, required []string) bool {
	req := NormalizeAMR(required)
	if len(req) == 0 {
		return true
	}
	have := make(map[string]struct{}, len(actual))
	for _, v := range NormalizeAMR(actual) {
		have[v] = struct{}{}
	}
	for _, v := range req {
		if _, ok := have[v]; !ok {
			return false
		}
	}
	return true
}

// IsKnownAMR reports whether value is in the RFC 8176 initial registry set.
func IsKnownAMR(value string) bool {
	value = strings.TrimSpace(value)
	for _, v := range SupportedAMRValues() {
		if v == value {
			return true
		}
	}
	return false
}
