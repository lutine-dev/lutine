package scrub

import (
	"bytes"
	"io"
	"reflect"
	"strings"

	"gopkg.in/yaml.v3"
)

// This file writes the scrubbed copy of a YAML text. Everything but the secrets stays as it was written:
// comments, tags such as !Ref, and numbers such as 0440 and 3.10. Otherwise a change next to a secret
// would not show.

// encodeScrubbedYAML returns the text of input with the values of scrubbed, which is the scrubbed copy of
// its documents.
func encodeScrubbedYAML(resource, path, input string, scrubbed []any, rep *Report) (string, error) {
	n := strings.Count(input, "\n")
	isCRLF := n > 0 && strings.Count(input, "\r\n") == n
	if isCRLF {
		input = strings.ReplaceAll(input, "\r\n", "\n")
	}
	out, ok := redactYAMLText(resource, path, input, scrubbed, rep)
	if !ok {
		var err error
		if out, err = marshalYAMLDocs(scrubbed); err != nil {
			return "", err
		}
	}
	if isCRLF {
		out = strings.ReplaceAll(out, "\n", "\r\n")
	}
	return out, nil
}

// redactYAMLText returns false if the result does not hold exactly the values of scrubbed. That happens if
// a secret stands behind an anchor that is used in another place as well.
func redactYAMLText(resource, path, input string, scrubbed []any, rep *Report) (string, bool) {
	dec := yaml.NewDecoder(strings.NewReader(input))
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	for i := 0; ; {
		var node yaml.Node
		if err := dec.Decode(&node); err == io.EOF {
			if i != len(scrubbed) {
				return "", false
			}
			break
		} else if err != nil {
			return "", false
		}
		var raw any
		if err := node.Decode(&raw); err != nil {
			return "", false
		}
		if raw != nil {
			if i == len(scrubbed) {
				return "", false
			}
			redactNode(&node, scrubbed[i])
			i++
		}
		scrubComments(resource, path, &node, rep)
		if err := enc.Encode(&node); err != nil {
			return "", false
		}
	}
	if err := enc.Close(); err != nil {
		return "", false
	}
	docs, ok := parseYAMLDocs(buf.String(), true)
	return buf.String(), ok && reflect.DeepEqual(docs, scrubbed)
}

// markReferences replaces the values with a tag such as !Ref, which name something else, by a placeholder.
func markReferences(n *yaml.Node) {
	switch n.Tag {
	case "!Ref", "!GetAtt", "!ImportValue", "!secret", "!env", "!env_var":
		if n.Kind == yaml.ScalarNode {
			n.Tag, n.Value = "!!str", "${"+n.Value+"}"
		}
	}
	for _, c := range n.Content {
		markReferences(c)
	}
}

// redactNode writes the values of scrubbed that differ into the node they came from.
func redactNode(n *yaml.Node, scrubbed any) {
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) > 0 {
			redactNode(n.Content[0], scrubbed)
		}
	case yaml.AliasNode:
		redactNode(n.Alias, scrubbed)
	case yaml.SequenceNode:
		if list, ok := scrubbed.([]any); ok && len(list) == len(n.Content) {
			for i, c := range n.Content {
				redactNode(c, list[i])
			}
		}
	case yaml.MappingNode:
		values, ok := scrubbed.(map[any]any)
		if m, isMap := scrubbed.(map[string]any); isMap {
			values, ok = make(map[any]any, len(m)), true
			for k, v := range m {
				values[k] = v
			}
		}
		if !ok {
			return
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			key, value := n.Content[i], n.Content[i+1]
			if key.ShortTag() == "!!merge" {
				for _, merged := range append([]*yaml.Node{value}, value.Content...) {
					if merged.Kind == yaml.AliasNode {
						redactNode(merged, scrubbed)
					}
				}
				continue
			}
			var k any
			if key.Decode(&k) == nil {
				if v, ok := values[k]; ok {
					redactNode(value, v)
				}
			}
		}
	case yaml.ScalarNode:
		text, ok := scrubbed.(string)
		if !ok || !HasRedaction(text) || text == n.Value {
			return
		}
		n.Tag, n.Value = "!!str", text
		if !strings.Contains(text, "\n") {
			n.Style = 0
		}
	}
}

// scrubComments redacts the secrets in comments, which are no values of the document.
func scrubComments(resource, path string, n *yaml.Node, rep *Report) {
	for _, comment := range []*string{&n.HeadComment, &n.LineComment, &n.FootComment} {
		if *comment != "" {
			*comment, _ = scanAndRedactStringSlots(resource, path, *comment, rep)
		}
	}
	for _, c := range n.Content {
		scrubComments(resource, path, c, rep)
	}
}
