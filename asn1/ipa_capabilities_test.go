package asn1

import (
	"encoding/hex"
	"testing"
)

func TestParseIPACapabilitiesFeatures(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name             string
		raw              string
		direct, indirect bool
	}{
		{name: "indirect only", raw: "a80480020640", indirect: true},
		{name: "direct only", raw: "a80480020680", direct: true},
		{name: "both with supported protocols", raw: "a808800202fc810203c0", direct: true, indirect: true},
		{name: "no ipaFeatures", raw: "a804810203c0"},
		{name: "only bit 0 encoded", raw: "a80480020780", direct: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw, err := hex.DecodeString(tc.raw)
			if err != nil {
				t.Fatal(err)
			}
			got, err := ParseIPACapabilities(raw)
			if err != nil {
				t.Fatalf("ParseIPACapabilities(%s) error = %v", tc.raw, err)
			}
			if d := got.Feature(IPAFeatureDirectRspServerCommunication); d != tc.direct {
				t.Fatalf("direct = %v, want %v", d, tc.direct)
			}
			if i := got.Feature(IPAFeatureIndirectRspServerCommunication); i != tc.indirect {
				t.Fatalf("indirect = %v, want %v", i, tc.indirect)
			}
		})
	}
}

func TestParseIPACapabilitiesRejects(t *testing.T) {
	t.Parallel()

	for name, raw := range map[string]string{
		"empty":                "",
		"wrong tag":            "a904800202fc",
		"unused count above 7": "a803800108",
		"non-zero padding":     "a80480020641",
		"truncated":            "a80580020640",
	} {
		value, err := hex.DecodeString(raw)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseIPACapabilities(value); err == nil {
			t.Fatalf("%s: ParseIPACapabilities(%s) error = nil", name, raw)
		}
	}
}

func TestIPACapabilitiesFeatureBounds(t *testing.T) {
	t.Parallel()

	var missing *IPACapabilities
	if missing.Feature(IPAFeatureDirectRspServerCommunication) {
		t.Fatal("nil IpaCapabilities reports a feature")
	}
	caps := &IPACapabilities{Features: []bool{true, true}}
	if caps.Feature(-1) || caps.Feature(2) {
		t.Fatal("bit outside the encoded length reports a feature")
	}
}
