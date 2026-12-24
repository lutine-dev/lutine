package plan

import (
	"encoding/json"
	"math"
	"math/rand"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestCanonicalNumbers(t *testing.T) {
	cases := map[string]string{
		"1": "1", "1.0": "1", "1e0": "1", "10E-1": "1", "0.1e1": "1",
		"0": "0", "-0": "0", "0.000": "0", "0e999999999": "0",
		"-1.50": "-1.5", "100": "100", "1e2": "100", "0.0010": "0.001",
		"9007199254740992":                   "9007199254740992",
		"9007199254740993":                   "9007199254740993",
		"9007199254740993.0":                 "9007199254740993",
		"900719925474099.3e1":                "9007199254740993",
		"123456789012345678901234567890":     "1.2345678901234567890123456789e+29",
		"0.12345678901234567890":             "0.1234567890123456789",
		"1e999999999":                        "1e+999999999",
		"-10e999999998":                      "-1e+999999999",
		"1e-999999999":                       "1e-999999999",
		"1e99999999999999999999999999999":    "1e99999999999999999999999999999",
		"1.5e-99999999999999999999999999999": "1.5e-99999999999999999999999999999",
	}
	for in, want := range cases {
		if got := CanonicalNumbers(json.Number(in)); got != json.Number(want) {
			t.Errorf("CanonicalNumbers(%s) = %v, want %s", in, got, want)
		}
	}
}

func TestCanonicalNumbersPrintLikeEncodingJSON(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	values := []float64{0.000001, 0.0000009, 1e20, 1e21, 123456789, 1.25, 5e-324, math.MaxFloat64}
	for range 20000 {
		values = append(values, math.Float64frombits(r.Uint64()), float64(r.Intn(1e6))/1000)
	}
	for _, f := range values {
		if math.IsNaN(f) || math.IsInf(f, 0) {
			continue
		}
		want, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, format := range []byte{'e', 'f'} {
			in := strconv.FormatFloat(f, format, -1, 64)
			if got := CanonicalNumbers(json.Number(in)); got != json.Number(want) {
				t.Fatalf("CanonicalNumbers(%s) = %v, want %s", in, got, want)
			}
		}
	}
}

func TestCanonicalNumbersDoesNotModifyInput(t *testing.T) {
	in := map[string]any{"list": []any{json.Number("1.0"), "1.0"}, "same": map[string]any{"n": json.Number("2")}}
	got := CanonicalNumbers(in)
	want := map[string]any{"list": []any{json.Number("1"), "1.0"}, "same": map[string]any{"n": json.Number("2")}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if in["list"].([]any)[0] != json.Number("1.0") {
		t.Errorf("input was modified: %v", in)
	}
}

func TestDecodeJSONRejectsTrailingData(t *testing.T) {
	for _, in := range []string{`{} {}`, `[1]]`, `{"a":1},`, ``} {
		if v, err := DecodeJSON([]byte(in)); err == nil {
			t.Errorf("DecodeJSON(%q) = %v, want an error", in, v)
		}
	}
}

func TestSurvivesFloat64(t *testing.T) {
	for in, want := range map[string]bool{
		"1.10": true, "1e3": true, "+1_000.5": true, ".inf": true, "0.1": true,
		"1e30": true, "36893488147419103233": false, "0.12345678901234567890": false, "1e999": false,
	} {
		if got := SurvivesFloat64(in); got != want {
			t.Errorf("SurvivesFloat64(%s) = %v, want %v", in, got, want)
		}
	}
}

func TestLoadReaderKeepsNumbersExact(t *testing.T) {
	p, _, err := LoadReader(strings.NewReader(`{
		"format_version": "1.2",
		"resource_changes": [{
			"address": "a.b[0]", "type": "a", "name": "b", "index": 0,
			"change": {
				"actions": ["delete", "create"],
				"before": {"id": 9007199254740992, "n": 1.0, "huge": 1e999999999},
				"after": {"id": 9007199254740993, "n": 1e0, "huge": 1e999999999},
				"replace_paths": [["disk", 0, "size"], ["disk", 1.0]]
			}
		}],
		"output_changes": {"id": {"actions": ["create"], "before": null, "after": 9007199254740993}}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	ch := p.ResourceChanges[0].Change
	before, after := ch.Before.(map[string]any), ch.After.(map[string]any)
	if before["id"] != json.Number("9007199254740992") || after["id"] != json.Number("9007199254740993") {
		t.Errorf("id = %v -> %v", before["id"], after["id"])
	}
	if before["n"] != after["n"] || before["huge"] != after["huge"] {
		t.Errorf("equal numbers differ: %v -> %v", before, after)
	}
	if got := FormatReplacePaths(ch.ReplacePaths); !reflect.DeepEqual(got, []string{"disk[0].size", "disk[1]"}) {
		t.Errorf("replace paths = %v", got)
	}
	if got := p.OutputChanges["id"].After; got != json.Number("9007199254740993") {
		t.Errorf("output = %v", got)
	}
}
