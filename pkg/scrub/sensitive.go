package scrub

import (
	"fmt"
	"reflect"
	"strings"

	"github.com/lutine-dev/lutine/pkg/plan"
)

// anyIndex and anyKey stand for a list index and a map key in a path.
const (
	anyIndex = "[]"
	anyKey   = ".*"
)

// markMovedValues returns the sensitivity masks of ch, extended to the values that are the same as a
// sensitive one in another place. A mask counts for one index or key only, so a value that Terraform
// marks on just one side would be printed on the other side once it has moved:
//
//   - to another index of the same list
//   - to another key, on the other side of the change. The value of a key that did not change is not
//     the one that moved. The new key must be as deeply nested as the old one.
func markMovedValues(ch plan.Change) (beforeSens, afterSens any) {
	inBefore, inAfter := make(sensitiveValues), make(sensitiveValues)
	inBefore.collect("", "", ch.Before, ch.BeforeSensitive, false)
	inAfter.collect("", "", ch.After, ch.AfterSensitive, false)
	if len(inBefore) == 0 && len(inAfter) == 0 {
		return ch.BeforeSensitive, ch.AfterSensitive
	}
	beforeSens, _ = movedValues{inBefore, inAfter}.mark("", "", ch.Before, ch.After, ch.BeforeSensitive)
	afterSens, _ = movedValues{inAfter, inBefore}.mark("", "", ch.After, ch.Before, ch.AfterSensitive)
	return beforeSens, afterSens
}

// sensitiveValues is the set of sensitive scalars on one side of a change. It is only kept in memory
// while the change is scrubbed.
type sensitiveValues map[sensitiveValue]struct{}

// sensitiveValue is a scalar and where it stands: either its path without the list indexes, such as
// env[].value, or its shape, which is the path without the keys as well, such as .*[].*
type sensitiveValue struct{ path, shape, text string }

func (s sensitiveValues) has(v sensitiveValue) bool {
	_, ok := s[v]
	return ok
}

// sensitiveText returns false for values that say nothing about where they come from: null, booleans
// and empty strings.
func sensitiveText(val any) (string, bool) {
	if !isSecretScalar(val) {
		return "", false
	}
	text := fmt.Sprint(val)
	return text, text != ""
}

func (s sensitiveValues) collect(path, shape string, val, sens any, sensitive bool) {
	sensitive = sensitive || isTrueBool(sens)
	if !sensitive && isNoSens(sens) {
		return
	}
	switch v := val.(type) {
	case map[string]any:
		sensMap, _ := sens.(map[string]any)
		for k, cv := range v {
			s.collect(joinPath(path, k), shape+anyKey, cv, sensMap[k], sensitive)
		}
	case []any:
		sensSlice, _ := sens.([]any)
		for i, cv := range v {
			var csv any
			if i < len(sensSlice) {
				csv = sensSlice[i]
			}
			s.collect(path+anyIndex, shape+anyIndex, cv, csv, sensitive)
		}
	default:
		if text, ok := sensitiveText(val); ok && sensitive {
			s[sensitiveValue{path: path, text: text}] = struct{}{}
			s[sensitiveValue{shape: shape, text: text}] = struct{}{}
		}
	}
}

// movedValues holds the sensitive values of the side of a change that is marked, and of the other side.
type movedValues struct{ same, other sensitiveValues }

// mark returns sens with every value in val that is a sensitive one from elsewhere marked as sensitive,
// and whether that changed anything. other is what stands in the place of val on the other side. A mask
// that does not fit its value stays as it is, because scrubPairDepth fails closed on it.
func (m movedValues) mark(path, shape string, val, other, sens any) (any, bool) {
	if isTrueBool(sens) {
		return sens, false
	}
	changed := false
	switch v := val.(type) {
	case map[string]any:
		sensMap, ok := sens.(map[string]any)
		if !ok && !isNoSens(sens) {
			return sens, false
		}
		out := make(map[string]any, len(sensMap))
		for k, csv := range sensMap {
			out[k] = csv
		}
		otherMap, _ := other.(map[string]any)
		for k, cv := range v {
			if csv, marked := m.mark(joinPath(path, k), shape+anyKey, cv, otherMap[k], sensMap[k]); marked {
				out[k], changed = csv, true
			}
		}
		if changed {
			return out, true
		}
	case []any:
		sensSlice, ok := sens.([]any)
		if (!ok && !isNoSens(sens)) || (len(sensSlice) > 0 && len(sensSlice) < len(v)) {
			return sens, false
		}
		out := make([]any, max(len(v), len(sensSlice)))
		copy(out, sensSlice)
		otherSlice, _ := other.([]any)
		for i, cv := range v {
			var ov any
			if i < len(otherSlice) {
				ov = otherSlice[i]
			}
			if csv, marked := m.mark(path+anyIndex, shape+anyIndex, cv, ov, out[i]); marked {
				out[i], changed = csv, true
			}
		}
		if changed {
			return out, true
		}
	default:
		if text, ok := sensitiveText(val); ok && isNoSens(sens) && m.moved(path, shape, text, !reflect.DeepEqual(val, other)) {
			return true, true
		}
	}
	return sens, false
}

// moved reports whether an unmarked value is a sensitive one that stands elsewhere. changed says whether
// the value in this place is another one on the other side.
func (m movedValues) moved(path, shape, text string, changed bool) bool {
	inList := sensitiveValue{path: path, text: text}
	if strings.Contains(path, anyIndex) && (m.same.has(inList) || m.other.has(inList)) {
		return true
	}
	return changed && m.other.has(sensitiveValue{shape: shape, text: text})
}
