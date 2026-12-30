package verification

import "testing"

func TestDecodeStrictJSONRejectsTrailingData(t *testing.T) {
	var got struct {
		Value int `json:"value"`
	}
	err := decodeStrictJSON([]byte(`{"value":1}{"value":2}`), &got)
	if err == nil {
		t.Fatal("decodeStrictJSON accepted trailing JSON")
	}
}

func TestDecodeStrictJSONRejectsCaseVariantFields(t *testing.T) {
	var got struct {
		Claims []string `json:"claims"`
	}
	err := decodeStrictJSON([]byte(`{"Claims":[]}`), &got)
	if err == nil {
		t.Fatal("decodeStrictJSON accepted a case-variant field name")
	}
}
