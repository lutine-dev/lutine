package scrub

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/lutine-dev/lutine/pkg/plan"
)

func TestScrubSensitiveValueWithRenamedKey(t *testing.T) {
	const s, c = SensitiveSentinel, SensitiveChangedSentinel
	type l = []any
	for _, tc := range []struct {
		name                  string
		before, after         any
		beforeSens, afterSens any
		wantBefore, wantAfter any
	}{
		{"marked before", obj{"a": "hunter2"}, obj{"b": "hunter2"}, obj{"a": true}, obj{}, obj{"a": c}, obj{"b": c}},
		{"marked after", obj{"a": "hunter2"}, obj{"b": "hunter2"}, nil, obj{"b": true}, obj{"a": c}, obj{"b": c}},
		{"marked on both", obj{"a": "hunter2"}, obj{"b": "hunter2"}, obj{"a": true}, obj{"b": true}, obj{"a": c}, obj{"b": c}},
		{"number", obj{"a": json.Number("4711")}, obj{"b": "4711"}, obj{"a": true}, nil, obj{"a": c}, obj{"b": c}},
		{"value of a key that stays", obj{"a": "hunter2", "b": "x"}, obj{"b": "hunter2"}, obj{"a": true}, nil, obj{"a": c, "b": s}, obj{"b": c}},
		{"two values swapped", obj{"a": "hunter2", "b": "x"}, obj{"a": "x", "b": "hunter2"}, obj{"a": true}, nil, obj{"a": s, "b": s}, obj{"a": c, "b": c}},
		{"copied", obj{"a": "hunter2"}, obj{"a": "hunter2", "b": "hunter2"}, obj{"a": true}, nil, obj{"a": s}, obj{"a": s, "b": c}},
		{"in an object", obj{"a": obj{"pw": "hunter2", "n": "1"}}, obj{"b": obj{"pw": "hunter2", "n": "1"}}, obj{"a": obj{"pw": true}}, nil, obj{"a": obj{"pw": c, "n": "1"}}, obj{"b": obj{"pw": c, "n": "1"}}},
		{"whole object marked", obj{"a": obj{"pw": "hunter2"}}, obj{"b": obj{"pw": "hunter2"}}, obj{"a": true}, nil, obj{"a": c}, obj{"b": obj{"pw": c}}},
		{"key and field renamed", obj{"a": obj{"pw": "hunter2"}}, obj{"b": obj{"key": "hunter2"}}, obj{"a": obj{"pw": true}}, nil, obj{"a": obj{"pw": c}}, obj{"b": obj{"key": c}}},
		{
			"from one block to another",
			obj{"set_sensitive": l{obj{"name": "x", "value": "hunter2"}}, "set": l{obj{"name": "y", "value": "1"}}},
			obj{"set_sensitive": l{}, "set": l{obj{"name": "y", "value": "1"}, obj{"name": "x", "value": "hunter2"}}},
			obj{"set_sensitive": l{obj{"value": true}}, "set": l{obj{}}}, obj{"set_sensitive": l{}, "set": l{obj{}, obj{}}},
			obj{"set_sensitive": l{obj{"name": "x", "value": c}}, "set": l{obj{"name": "y", "value": "1"}}},
			obj{"set_sensitive": l{}, "set": l{obj{"name": "y", "value": "1"}, obj{"name": "x", "value": c}}},
		},

		// What says nothing about the secret stays.
		{"another value", obj{"a": "hunter2", "b": "x"}, obj{"c": "y", "b": "z"}, obj{"a": true}, nil, obj{"a": c, "b": "x"}, obj{"c": "y", "b": "z"}},
		{"same value in a key that did not change", obj{"name": "app", "user": "app"}, obj{"name": "app", "user": "new"}, obj{"user": true}, nil, obj{"name": "app", "user": s}, obj{"name": "app", "user": c}},
		{"boolean, null and empty", obj{"a": true, "b": "", "c": nil}, obj{"d": true, "e": "", "f": nil}, obj{"a": true, "b": true, "c": true}, nil, obj{"a": c, "b": c, "c": nil}, obj{"d": true, "e": "", "f": nil}},
		{"same value on the same side", obj{"a": "x"}, obj{"a": "x", "user": "app", "name": "app"}, nil, obj{"user": true}, obj{"a": "x"}, obj{"a": "x", "user": c, "name": "app"}},
		{"another depth", obj{"a": "1", "n": obj{"x": "2"}}, obj{"n": obj{"x": "1"}}, obj{"a": true}, nil, obj{"a": c, "n": obj{"x": "2"}}, obj{"n": obj{"x": "1"}}},
	} {
		ch := plan.Change{Actions: []string{"update"}, Before: tc.before, After: tc.after, BeforeSensitive: tc.beforeSens, AfterSensitive: tc.afterSens}
		p := &plan.Plan{ResourceChanges: []plan.ResourceChange{{Address: "example_app.a", Change: ch}}, OutputChanges: map[string]plan.Change{"out": ch}}
		raw, _ := json.Marshal(p)
		res := Plan(p, Options{})
		for _, got := range []plan.Change{res.Plan.ResourceChanges[0].Change, res.Plan.OutputChanges["out"]} {
			if !reflect.DeepEqual(got.Before, tc.wantBefore) || !reflect.DeepEqual(got.After, tc.wantAfter) {
				t.Errorf("%s:\n got %v -> %v\nwant %v -> %v", tc.name, got.Before, got.After, tc.wantBefore, tc.wantAfter)
			}
		}
		if again, _ := json.Marshal(p); string(again) != string(raw) {
			t.Errorf("%s: the input was changed to %s", tc.name, again)
		}
		if out, _ := json.Marshal(Plan(p, Options{DisableSecondaryScanner: true}).Plan); strings.Contains(string(out), "hunter2") {
			t.Errorf("%s: leaked without the scanner: %s", tc.name, out)
		}
	}

	// Without another side of the change nothing has moved.
	for _, ch := range []plan.Change{
		{Actions: []string{"create"}, After: obj{"name": "app", "user": "app"}, AfterSensitive: obj{"user": true}},
		{Actions: []string{"delete"}, Before: obj{"name": "app", "user": "app"}, BeforeSensitive: obj{"user": true}},
	} {
		got := Plan(&plan.Plan{ResourceChanges: []plan.ResourceChange{{Address: "example_app.a", Change: ch}}}, Options{}).Plan.ResourceChanges[0].Change
		for _, side := range []any{got.Before, got.After} {
			if side != nil && !reflect.DeepEqual(side, obj{"name": "app", "user": c}) {
				t.Errorf("%s: got %v", ch.Actions[0], side)
			}
		}
	}
}
