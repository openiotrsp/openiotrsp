package asn1

import (
	"encoding/hex"
	"strings"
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

	for name, tc := range map[string]struct{ raw, wantText string }{
		"empty":                {raw: "", wantText: "empty BER-TLV input"},
		"wrong tag":            {raw: "a904800202fc", wantText: "want A8"},
		"unused count above 7": {raw: "a803800108", wantText: "invalid BIT STRING unused-bit count"},
		"non-zero padding":     {raw: "a80480020641", wantText: "non-zero BIT STRING padding bits"},
		"truncated":            {raw: "a80580020640", wantText: "truncated BER-TLV input"},
	} {
		value, err := hex.DecodeString(tc.raw)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseIPACapabilities(value); err == nil || !strings.Contains(err.Error(), tc.wantText) {
			t.Fatalf("%s: ParseIPACapabilities(%s) error = %v, want %q", name, tc.raw, err, tc.wantText)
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
