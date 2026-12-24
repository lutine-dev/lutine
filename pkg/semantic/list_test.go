package semantic

import (
	"fmt"
	"math/rand"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lutine-dev/lutine/pkg/plan"
	"github.com/lutine-dev/lutine/pkg/scrub"
)

func rule(port int, cidr string) string {
	return fmt.Sprintf(`{"cidr_blocks":[%q],"description":"","from_port":%d,"protocol":"tcp","self":false,"to_port":%d}`, cidr, port, port)
}

func listChange(attr string, before, after []string, extra string) string {
	return fmt.Sprintf(`{"actions":["update"],"before":{%q:[%s]},"after":{%q:[%s]}%s}`,
		attr, strings.Join(before, ","), attr, strings.Join(after, ","), extra)
}

// summary renders entries as "action path", with "!" for sensitive and "*" for forcing replacement.
func summary(diffs []AttrDiff) []string {
	var out []string
	for _, d := range diffs {
		s := d.Action + " " + d.Path
		if d.Sensitive {
			s += "!"
		}
		if d.ForcesReplacement {
			s += "*"
		}
		out = append(out, s)
	}
	return out
}

func TestDiffListMatchesByContent(t *testing.T) {
	ssh, http, https := rule(22, "10.0.0.0/8"), rule(80, "0.0.0.0/0"), rule(443, "0.0.0.0/0")
	narrowed := rule(443, "10.1.0.0/16")
	cases := []struct {
		name          string
		before, after []string
		extra         string
		want          []string
	}{
		{"remove first", []string{ssh, http, https}, []string{http, https}, "", []string{"remove ingress[0]"}},
		{"insert first", []string{http, https}, []string{ssh, http, https}, "", []string{"add ingress[0]"}},
		{"remove first and change last", []string{ssh, http, https}, []string{http, narrowed}, "",
			[]string{"remove ingress[0]", "update ingress[1].cidr_blocks[0]"}},
		{"replace a rule elsewhere", []string{ssh, http}, []string{http, narrowed}, "",
			[]string{"remove ingress[0]", "add ingress[1]"}},
		{"change in place", []string{ssh, http}, []string{ssh, rule(8080, "0.0.0.0/0")}, "",
			[]string{"update ingress[1].from_port", "update ingress[1].to_port"}},
		{"single block with nothing in common", []string{`{"subnet":"a"}`}, []string{`{"subnet":"b"}`}, "",
			[]string{"update ingress[0].subnet"}},
		{"reorder", []string{ssh, http, https}, []string{https, ssh, http}, "", []string{"update ingress"}},
		{"reorder and remove", []string{ssh, http, https}, []string{https, ssh}, "",
			[]string{"update ingress", "remove ingress[1]"}},
		{"equal elements that swapped places", []string{`"a"`, `"a"`, `"b"`}, []string{`"c"`, `"a"`, `"a"`}, "",
			[]string{"add ingress[0]", "remove ingress[2]"}},
		{"scalars", []string{`"a"`, `"b"`, `"c"`}, []string{`"b"`, `"c"`, `"d"`}, "",
			[]string{"remove ingress[0]", "add ingress[2]"}},
		{"changed scalar", []string{`"a"`, `"b"`}, []string{`"a"`, `"x"`}, "", []string{"update ingress[1]"}},
		{"repeated values", []string{`"b"`, `"a"`, `"a"`}, []string{`"a"`, `"a"`}, "", []string{"remove ingress[0]"}},
		{"null becomes a block", []string{`null`}, []string{ssh}, "", []string{"add ingress[0]"}},
		{"empty block", nil, []string{`{}`}, "", []string{"add ingress[0]"}},
		{"null removed", []string{`null`, `"a"`}, []string{`"a"`}, "", []string{"remove ingress[0]"}},
		{"null added", []string{`"a"`}, []string{`"a"`, `null`}, "", []string{"add ingress[1]"}},
		{"unknown metadata longer than the list", []string{ssh}, nil, `,"after_unknown":{"ingress":[{},{}]}`, []string{"remove ingress[0]"}},
		{"replace path on the list", []string{ssh, http}, []string{http}, `,"replace_paths":[["ingress"]]`,
			[]string{"remove ingress[0]*"}},
		{"replace path on the old index", []string{ssh, http, https}, []string{http, narrowed}, `,"replace_paths":[["ingress",2,"cidr_blocks"]]`,
			[]string{"remove ingress[0]", "update ingress[1].cidr_blocks[0]*"}},
		{"replace path on the new index", []string{ssh, http, https}, []string{http, narrowed}, `,"replace_paths":[["ingress",1,"cidr_blocks"]]`,
			[]string{"remove ingress[0]", "update ingress[1].cidr_blocks[0]*"}},
		{"replace path inside an added element", []string{ssh}, []string{ssh, http}, `,"replace_paths":[["ingress",1,"from_port"]]`,
			[]string{"add ingress[1]*"}},
		{"replace path on an element that only shifted", []string{ssh, http, https}, []string{http, https}, `,"replace_paths":[["ingress",1,"from_port"]]`,
			[]string{"remove ingress[0]*"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := summary(diffPlan(t, scrub.Options{}, listChange("ingress", c.before, c.after, c.extra)))
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

func TestDiffListElementEntry(t *testing.T) {
	diffs := diffPlan(t, scrub.Options{}, `{
		"actions": ["update"],
		"before": {"disk": [{"name": "a", "key": "old"}, {"name": "b"}], "tags": null},
		"after": {"disk": [{"name": "b"}, {"name": "c", "key": "new", "opts": {}}], "tags": [["x"]]},
		"after_unknown": {"disk": [{}, {"id": true, "opts": {"serial": true}}]},
		"before_sensitive": {"disk": [{"key": true}, {}]},
		"after_sensitive": {"disk": [{}, {"key": true}]}
	}`)
	if got, want := summary(diffs), []string{"remove disk[0]!", "add disk[1]!", "add tags[0]"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	added := findDiffByPath(t, diffs, "disk[1]").UnifiedDiff
	for _, want := range []string{`+  "id": "(known after apply)"`, `+    "serial": "(known after apply)"`, `+  "name": "c"`, "[SENSITIVE"} {
		if !strings.Contains(added, want) {
			t.Errorf("added element lacks %q:\n%s", want, added)
		}
	}

	unknownSecret := diffPlan(t, scrub.Options{}, `{
		"actions": ["update"],
		"before": {"disk": []},
		"after": {"disk": [{"name": "a"}, {"name": "b", "key": null}]},
		"after_unknown": {"disk": [{"key": true}, {"id": true}]},
		"after_sensitive": {"disk": [{"key": true}, {"key": true}]}
	}`)
	if got, want := summary(unknownSecret), []string{"add disk[0]!", "add disk[1]"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestDiffListReorderEntry(t *testing.T) {
	short := diffPlan(t, scrub.Options{}, listChange("args", []string{`"-a"`, `"-b"`, `"-c"`}, []string{`"-c"`, `"-a"`, `"-b"`}, ""))
	if len(short) != 1 || short[0].Before != `["-a","-b","-c"]` || short[0].After != `["-c","-a","-b"]` || short[0].FormattingOnly {
		t.Errorf("got %+v", short)
	}
	a, b, c := rule(22, "10.0.0.0/8"), rule(80, "0.0.0.0/0"), rule(443, "0.0.0.0/0")
	long := diffPlan(t, scrub.Options{}, listChange("ingress", []string{a, b, c}, []string{c, a, b}, ""))
	want := "@@ -1,3 +1,3 @@\n+" + c + "\n " + a + "\n " + b + "\n-" + c
	if len(long) != 1 || long[0].UnifiedDiff != want || long[0].AddedLines != 1 || long[0].RemovedLines != 1 {
		t.Errorf("got %+v, want\n%s", long, want)
	}

	// An element that also changed or was removed has its own entry and stays out of this one.
	mixed := diffPlan(t, scrub.Options{}, listChange("ingress", []string{a, b, c}, []string{rule(443, "10.1.0.0/16"), a}, ""))
	if got, want := summary(mixed), []string{"update ingress", "update ingress[0].cidr_blocks[0]", "remove ingress[1]"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if d := mixed[0].UnifiedDiff; strings.Contains(d, "10.1.0.0/16") || strings.Contains(d, b) {
		t.Errorf("reorder entry repeats other changes:\n%s", d)
	}
}

// Reviews are compared by their content, so two different orders must never look the same.
func TestDiffListEveryOrderIsDistinct(t *testing.T) {
	var before []any
	for i := range 6 {
		before = append(before, fmt.Sprintf("%d-%s", i, strings.Repeat("x", 30)))
	}
	seen := map[string]bool{}
	var permute func(order, rest []any)
	permute = func(order, rest []any) {
		if len(rest) == 0 {
			diffs := DiffChange(plan.Change{Before: map[string]any{"l": before}, After: map[string]any{"l": order}})
			seen[fmt.Sprint(diffs)] = true
			return
		}
		for i := range rest {
			permute(append(slices.Clone(order), rest[i]), slices.Delete(slices.Clone(rest), i, i+1))
		}
	}
	permute(nil, before)
	if len(seen) != 720 {
		t.Errorf("720 orders gave %d different results", len(seen))
	}
}

// The scrubber compares lists index by index, so equal markers at different indices prove nothing.
func TestDiffListNeverMatchesMarkersAcrossIndices(t *testing.T) {
	const marked = `,"before_sensitive":{"users":[{"pw":true},{"pw":true}]},"after_sensitive":{"users":[{"pw":true},{"pw":true}]}`
	cases := []struct {
		name  string
		opts  scrub.Options
		field string
		extra string
	}{
		{"sensitive", scrub.Options{}, "pw", marked},
		{"redacted", scrub.Options{}, "password", ""},
		{"paranoid", scrub.Options{Paranoid: true}, "pw", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			user := func(name, secret string) string {
				return fmt.Sprintf(`{"name":%q,%q:%q}`, name, c.field, secret)
			}
			for _, tc := range []struct {
				name          string
				before, after []string
				want          []string
			}{
				// "b" moves to index 0 and takes the secret "aa" had there. Its entry is identical on
				// both sides after scrubbing, yet its secret was rotated.
				{"rotated while moving", []string{user("aa", "secret-1"), user("b", "secret-2")}, []string{user("b", "secret-1"), user("ccc", "secret-2")},
					[]string{"update users[0].name", "update users[1].name"}},
				{"swapped", []string{user("a", "secret-1"), user("a", "secret-2")}, []string{user("a", "secret-2"), user("a", "secret-1")},
					[]string{"update users[0]." + c.field, "update users[1]." + c.field}},
			} {
				var got []string
				for _, d := range diffPlan(t, c.opts, listChange("users", tc.before, tc.after, c.extra)) {
					got = append(got, d.Action+" "+d.Path)
				}
				if !reflect.DeepEqual(got, tc.want) {
					t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
				}
			}
		})
	}

	t.Run("scalars", func(t *testing.T) {
		for _, marker := range []string{"[SENSITIVE]", "[REDACTED:secret-key]", "x=[REDACTED:vault-token]", "[string:12]", "[number]"} {
			diffs := DiffChange(plan.Change{
				Before: map[string]any{"l": []any{"first", marker}},
				After:  map[string]any{"l": []any{marker}},
			})
			if got := len(diffs); got != 2 {
				t.Errorf("%s: want an entry for both indices, got %v", marker, summary(diffs))
			}
		}
	})
}

func TestDiffListWholeResourceListsEveryAttribute(t *testing.T) {
	list := `{"ingress":[` + rule(22, "10.0.0.0/8") + `,` + rule(80, "0.0.0.0/0") + `]}`
	for _, change := range []string{
		`{"actions":["create"],"before":null,"after":` + list + `}`,
		`{"actions":["delete"],"before":` + list + `,"after":null}`,
	} {
		diffs := diffPlan(t, scrub.Options{}, change)
		if len(diffs) != 12 {
			t.Errorf("got %v", summary(diffs))
		}
		findDiffByPath(t, diffs, "ingress[1].cidr_blocks[0]")
	}
}

// Every element that differs must be covered by an entry at its old or new index, whatever the
// edits, and equal lists must produce none.
func TestDiffListRandomEdits(t *testing.T) {
	type item struct{ name, value string }
	modes := []struct {
		field     string
		sensitive bool
		opts      scrub.Options
	}{{field: "value"}, {field: "value", sensitive: true}, {field: "password"}, {field: "value", opts: scrub.Options{Paranoid: true}}}
	r := rand.New(rand.NewSource(1))
	for range 5000 {
		mode := modes[r.Intn(len(modes))]
		var before []item
		for i := range r.Intn(6) {
			before = append(before, item{fmt.Sprint("n", i), fmt.Sprint("v", r.Intn(3))})
		}
		after := append([]item{}, before...)
		for k := range r.Intn(4) {
			i := r.Intn(len(after) + 1)
			switch {
			case i == len(after):
				after = append(after, item{fmt.Sprint("m", k), "v0"})
			case r.Intn(3) == 0:
				after = append(after[:i], after[i+1:]...)
			case r.Intn(2) == 0:
				after[i].value = fmt.Sprint("v", r.Intn(3))
			default:
				j := r.Intn(len(after))
				after[i], after[j] = after[j], after[i]
			}
		}
		encode := func(items []item) (values, sensitive any) {
			vs, ss := []any{}, []any{}
			for _, it := range items {
				vs = append(vs, map[string]any{"name": it.name, mode.field: it.value, "protocol": "tcp"})
				ss = append(ss, map[string]any{mode.field: mode.sensitive})
			}
			return map[string]any{"l": vs}, map[string]any{"l": ss}
		}
		ch := plan.Change{Actions: []string{"update"}}
		ch.Before, ch.BeforeSensitive = encode(before)
		ch.After, ch.AfterSensitive = encode(after)
		same := reflect.DeepEqual(ch.Before, ch.After)
		ch = scrub.Plan(&plan.Plan{ResourceChanges: []plan.ResourceChange{{Change: ch}}}, mode.opts).Plan.ResourceChanges[0].Change

		diffs := DiffChange(ch)
		if (len(diffs) == 0) != same {
			t.Fatalf("%v -> %v: got %v", before, after, summary(diffs))
		}
		if again := DiffChange(ch); !reflect.DeepEqual(diffs, again) {
			t.Fatalf("%v -> %v: output differs between runs", before, after)
		}
		covered := func(index int) bool {
			for _, d := range diffs {
				if strings.HasPrefix(d.Path, fmt.Sprintf("l[%d]", index)) {
					return true
				}
			}
			return false
		}
		for i, b := range before {
			for j, a := range after {
				if a.name == b.name && a.value != b.value && !covered(i) && !covered(j) {
					t.Fatalf("%v -> %v: change to %s hidden: %v", before, after, a.name, summary(diffs))
				}
			}
		}
	}
}

func TestDiffListLargeListsStayFast(t *testing.T) {
	const n = 10000
	var before, renamed, reversed, shuffled []any
	for i := range n {
		before = append(before, map[string]any{"name": fmt.Sprint("a", i), "protocol": "tcp", "zone": "x"})
		renamed = append(renamed, map[string]any{"name": fmt.Sprint("b", i), "protocol": "tcp", "zone": "x"})
		reversed = append(reversed, map[string]any{"name": fmt.Sprint("a", n-1-i), "protocol": "tcp", "zone": "x"})
	}
	for _, i := range rand.New(rand.NewSource(1)).Perm(n) {
		shuffled = append(shuffled, before[i])
	}
	start := time.Now()
	for _, c := range []struct {
		after []any
		want  int
	}{{renamed, n}, {reversed, 1}, {shuffled, 1}, {before[1:], 1}} {
		if got := DiffChange(plan.Change{Before: map[string]any{"l": before}, After: map[string]any{"l": c.after}}); len(got) != c.want {
			t.Errorf("got %d entries, want %d", len(got), c.want)
		}
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("took %s", took)
	}
}

// Whatever types a list mixes, it must have entries exactly when the two sides differ.
func TestDiffListRandomTypes(t *testing.T) {
	values := []string{
		`null`, `{}`, `[]`, `""`, `"a"`, `"b"`, `1`, `0`, `false`, `[null]`, `["a","b"]`, `["b","a"]`,
		`{"x":"a"}`, `{"x":"b","y":["a"]}`, `{"x":"b","y":["a","b"]}`,
		`"[SENSITIVE]"`, `{"x":"[SENSITIVE]"}`, `{"x":"[SENSITIVE]","y":1}`,
	}
	r := rand.New(rand.NewSource(1))
	list := func() []any {
		out := []any{}
		for range r.Intn(6) {
			v, err := plan.DecodeJSON([]byte(values[r.Intn(len(values))]))
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, v)
		}
		return out
	}
	for range 5000 {
		before, after := list(), list()
		diffs := DiffChange(plan.Change{Before: map[string]any{"l": before}, After: map[string]any{"l": after}})
		if (len(diffs) == 0) != reflect.DeepEqual(before, after) {
			t.Fatalf("%v -> %v: got %v", before, after, summary(diffs))
		}
	}
}
