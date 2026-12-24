package scrub

import (
	"fmt"
	"strings"
)

// A redactedValue says what is known about a value after it was redacted: its path without the indexes
// of lists, the name of the secret if that stands in a field next to it, and the redacted text.
type redactedValue struct{ path, name, text string }

// markMovedSecrets corrects which secrets in after are marked as changed. The values of a list were
// compared by index, so a secret that moved was compared with an unrelated value or with none, but the
// diff of the encoded text shows it next to its old value. before and after are decoded documents, bOut
// and aOut their scrubbed copies. aOut is changed in place.
func markMovedSecrets(before, bOut, after, aOut any) {
	type rawValue struct {
		text  string
		mixed bool // there are several
	}
	places := make(map[string]redactedValue)
	values := make(map[redactedValue]rawValue)
	visitRedacted(before, bOut, "", redactedValue{}, func(place string, v redactedValue, raw string) string {
		places[place] = v
		if old, ok := values[v]; ok {
			values[v] = rawValue{old.text, old.mixed || old.text != raw}
		} else {
			values[v] = rawValue{text: raw}
		}
		return v.text
	})
	if len(values) == 0 {
		return
	}
	visitRedacted(after, aOut, "", redactedValue{}, func(place string, v redactedValue, raw string) string {
		text := v.text
		v.text = withChangedMarkers(text, false)
		old, ok := values[v]
		if !ok || places[place] == v {
			return text
		}
		return withChangedMarkers(text, old.mixed || old.text != raw)
	})
}

// withChangedMarkers returns text with all of its markers saying that the secret changed, or none.
func withChangedMarkers(text string, changed bool) string {
	return markerRe.ReplaceAllStringFunc(text, func(marker string) string {
		marker = strings.TrimSuffix(strings.TrimSuffix(marker, "]"), ":changed")
		if changed {
			marker += ":changed"
		}
		return marker + "]"
	})
}

// visitRedacted calls visit for every redacted value in a document and replaces it with the result.
// scrubbed is the scrubbed copy of raw, and place the path to it. It returns the new scrubbed.
func visitRedacted(raw, scrubbed any, place string, v redactedValue, visit func(place string, v redactedValue, raw string) string) any {
	switch raw := raw.(type) {
	case map[string]any:
		if out, ok := scrubbed.(map[string]any); ok {
			visitRedactedFields(raw, out, place, v, visit)
		}
	case map[any]any:
		if out, ok := scrubbed.(map[any]any); ok {
			visitRedactedFields(raw, out, place, v, visit)
		}
	case []any:
		if out, ok := scrubbed.([]any); ok && len(out) == len(raw) {
			for i := range raw {
				out[i] = visitRedacted(raw[i], out[i], fmt.Sprintf("%s[%d]", place, i), redactedValue{path: v.path + anyIndex}, visit)
			}
		}
	default:
		text, ok := scrubbed.(string)
		if rawText := fmt.Sprint(raw); ok && text != rawText && HasRedaction(text) {
			v.text = text
			return visit(place, v, rawText)
		}
	}
	return scrubbed
}

func visitRedactedFields[K comparable](raw, scrubbed map[K]any, place string, v redactedValue, visit func(place string, v redactedValue, raw string) string) {
	for k := range raw {
		key := fmt.Sprint(k)
		field := redactedValue{path: joinPath(v.path, key)}
		if isValueField(key) {
			field.name = secretNames(raw)
		}
		scrubbed[k] = visitRedacted(raw[k], scrubbed[k], joinPath(place, key), field, visit)
	}
}
