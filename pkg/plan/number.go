package plan

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// DecodeJSON decodes a single JSON value without rounding its numbers: they are returned as
// canonical json.Number values (see CanonicalNumbers).
func DecodeJSON(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected data after JSON value")
	}
	return CanonicalNumbers(v), nil
}

// CanonicalNumbers returns v with every json.Number in one exact canonical form, so that numbers
// equal by value (1, 1.0, 1e0) are equal as text too, and print the way encoding/json prints a
// float64. v is not modified; the result shares every part of v that needed no change.
func CanonicalNumbers(v any) any {
	out, _ := canonicalNumbers(v)
	return out
}

func canonicalNumbers(v any) (out any, changed bool) {
	switch x := v.(type) {
	case json.Number:
		c := json.Number(canonicalNumber(x.String()))
		return c, c != x
	case map[string]any:
		var copied map[string]any
		for k, cv := range x {
			if nv, ok := canonicalNumbers(cv); ok {
				if copied == nil {
					copied = maps.Clone(x)
				}
				copied[k] = nv
			}
		}
		if copied != nil {
			return copied, true
		}
	case []any:
		var copied []any
		for i, cv := range x {
			if nv, ok := canonicalNumbers(cv); ok {
				if copied == nil {
					copied = slices.Clone(x)
				}
				copied[i] = nv
			}
		}
		if copied != nil {
			return copied, true
		}
	}
	return v, false
}

// maxExponent keeps exponent arithmetic far from overflow. A number beyond it keeps its literal
// text, so it can only be reported as changed when it is not, never the reverse.
const maxExponent = 1 << 30

// canonicalNumber works on the decimal text alone: the literal comes from untrusted input, and
// expanding something like 1e999999999 into a big.Int or big.Float would exhaust memory.
func canonicalNumber(s string) string {
	mantissa, exponent := s, 0
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		e, err := strconv.ParseInt(s[i+1:], 10, 64)
		if err != nil || e > maxExponent || e < -maxExponent {
			return s
		}
		mantissa, exponent = s[:i], int(e)
	}
	mantissa, negative := strings.CutPrefix(mantissa, "-")
	whole, fraction, _ := strings.Cut(mantissa, ".")
	digits := whole + fraction
	if !isAllASCIIDigits(digits) {
		return s
	}
	// The value is 0.<digits> * 10^point once the leading zeros are gone.
	point := len(whole) + exponent
	trimmed := strings.TrimLeft(digits, "0")
	point -= len(digits) - len(trimmed)
	digits = strings.TrimRight(trimmed, "0")
	if digits == "" {
		return "0"
	}

	var out string
	switch {
	case point < -5 || point > 21: // same cut-offs as encoding/json
		out = digits[:1]
		if len(digits) > 1 {
			out += "." + digits[1:]
		}
		out += "e"
		if point > 0 {
			out += "+"
		}
		out += strconv.Itoa(point - 1)
	case point <= 0:
		out = "0." + strings.Repeat("0", -point) + digits
	case point >= len(digits):
		out = digits + strings.Repeat("0", point-len(digits))
	default:
		out = digits[:point] + "." + digits[point:]
	}
	if negative {
		out = "-" + out
	}
	return out
}

// SurvivesFloat64 reports whether the decimal literal s still has the same value after being read
// into a float64 and printed again. It is true for text that is not a decimal number, like .inf.
func SurvivesFloat64(s string) bool {
	s = strings.TrimPrefix(strings.ReplaceAll(s, "_", ""), "+")
	f, err := strconv.ParseFloat(s, 64)
	if errors.Is(err, strconv.ErrRange) {
		return false
	}
	return err != nil || canonicalNumber(s) == canonicalNumber(strconv.FormatFloat(f, 'e', -1, 64))
}
