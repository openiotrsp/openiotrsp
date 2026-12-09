package api

import (
	"encoding/hex"
	"testing"
)

func TestNewIPAFeaturesDecodesRSPServerPath(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		raw  string
		want *ipaFeatures
	}{
		{name: "not stored", raw: "", want: nil},
		{name: "undecodable", raw: "a803800102", want: nil},
		{name: "wrong tag", raw: "a904800202fc", want: nil},
		{name: "indirect only", raw: "a80480020640", want: &ipaFeatures{IndirectRspServerCommunication: true}},
		{name: "direct only", raw: "a80480020680", want: &ipaFeatures{DirectRspServerCommunication: true}},
		{name: "both, mock IPA", raw: "a808800202fc810203c0", want: &ipaFeatures{DirectRspServerCommunication: true, IndirectRspServerCommunication: true}},
		{name: "no ipaFeatures", raw: "a804810203c0", want: &ipaFeatures{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw, err := hex.DecodeString(tc.raw)
			if err != nil {
				t.Fatal(err)
			}
			got := newIPAFeatures(raw)
			switch {
			case tc.want == nil && got != nil:
				t.Fatalf("newIPAFeatures(%s) = %#v, want nil", tc.raw, got)
			case tc.want != nil && (got == nil || *got != *tc.want):
				t.Fatalf("newIPAFeatures(%s) = %#v, want %#v", tc.raw, got, tc.want)
			}
		})
	}
}
