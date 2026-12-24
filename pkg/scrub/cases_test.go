package scrub

import (
	"bufio"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/lutine-dev/lutine/pkg/plan"
)

// TestScrubCases runs the cases in testdata/cases.jsonl. Each has the attributes of a resource before and
// after a change, and says what must be hidden, what must stay readable, and whether the change must still
// show. All of the secrets are made up. The file has "¦" inside of the ones that a scanner would take for
// real.
func TestScrubCases(t *testing.T) {
	f, err := os.Open("testdata/cases.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	lines := bufio.NewScanner(f)
	lines.Buffer(nil, 1<<20)
	n := 0
	for lines.Scan() {
		n++
		var c struct {
			ID              string
			Before, After   json.RawMessage
			BeforeSensitive any `json:"before_sensitive"`
			AfterSensitive  any `json:"after_sensitive"`
			Hide, Keep      []string
			Changed         bool
		}
		if err := json.Unmarshal([]byte(strings.ReplaceAll(lines.Text(), "¦", "")), &c); err != nil {
			t.Fatalf("line %d: %v", n, err)
		}
		t.Run(c.ID, func(t *testing.T) {
			ch := plan.Change{BeforeSensitive: c.BeforeSensitive, AfterSensitive: c.AfterSensitive}
			for raw, to := range map[*json.RawMessage]*any{&c.Before: &ch.Before, &c.After: &ch.After} {
				if len(*raw) == 0 {
					continue
				}
				if *to, err = plan.DecodeJSON(*raw); err != nil {
					t.Fatal(err)
				}
			}
			res := Plan(&plan.Plan{ResourceChanges: []plan.ResourceChange{{Address: "null_resource.x", Change: ch}}}, Options{})
			got := res.Plan.ResourceChanges[0].Change
			shown := append(textsIn(got.Before), textsIn(got.After)...)
			for _, secret := range c.Hide {
				if text := findText(shown, secret); text != "" {
					t.Errorf("shows %q in %q", secret, text)
				}
			}
			for _, text := range c.Keep {
				if findText(shown, text) == "" {
					t.Errorf("hides %q in %q", text, shown)
				}
			}
			if c.Changed && reflect.DeepEqual(got.Before, got.After) {
				t.Errorf("hides the change: %q", shown)
			}
		})
	}
	if err := lines.Err(); err != nil || n < 500 {
		t.Errorf("read %d cases: %v", n, err)
	}
}

// textsIn returns the keys and the values in v.
func textsIn(v any) []string {
	var texts []string
	switch v := v.(type) {
	case nil:
	case map[string]any:
		for k, child := range v {
			texts = append(append(texts, k), textsIn(child)...)
		}
	case []any:
		for _, child := range v {
			texts = append(texts, textsIn(child)...)
		}
	case string:
		texts = append(texts, v)
	default:
		b, _ := json.Marshal(v)
		texts = append(texts, string(b))
	}
	return texts
}

var unescapeJSON = strings.NewReplacer(`\\`, `\`, `\"`, `"`, `\n`, "\n", `\/`, "/", `\u003c`, "<", `\u003e`, ">", `\u0026`, "&")

// findText returns the first of texts that contains want, which may be escaped as in JSON.
func findText(texts []string, want string) string {
	for _, text := range texts {
		for range 4 {
			if strings.Contains(text, want) {
				return text
			}
			text = unescapeJSON.Replace(text)
		}
	}
	return ""
}
