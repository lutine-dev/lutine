package semantic

import (
	"cmp"
	"fmt"
	"hash/fnv"
	"reflect"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/lutine-dev/lutine/pkg/scrub"
)

// maxPairingWork bounds the search for similar elements in one list. Past it, a changed element is
// only paired with the element at the same index.
const maxPairingWork = 2_000_000

// element is one entry of a list, on either side of the change.
type element struct {
	value, unknown, sensitive any
	// portable elements may be matched at another index. The scrubber compared the two lists index
	// by index, so a marker it left ("[SENSITIVE]", "[REDACTED:...]", "[string:12]") only means
	// "unchanged" against the same index; anywhere else an equal marker can hide a different value.
	portable bool
	// key identifies the content of a portable, fully known element. It is empty for all others.
	key string
}

func newElement(value, unknown, sensitive any) element {
	e := element{value: value, unknown: unknown, sensitive: sensitive, portable: !containsString(value, scrub.HasMarker)}
	if e.portable && !containsTrue(unknown) {
		e.key, _ = marshalJSON(value, "")
	}
	return e
}

// diffList matches elements by content, so that removing one is not reported as an edit to every
// element after it, and reports the ones that were added, removed, changed or reordered.
func (w *walker) diffList(p diffPath, bs, as, us []any, sensitive any) {
	for len(us) > len(as) && !containsTrue(us[len(us)-1]) {
		us = us[:len(us)-1]
	}
	before, after := make([]element, len(bs)), make([]element, max(len(as), len(us)))
	for i, v := range bs {
		before[i] = newElement(v, nil, nil)
	}
	for j := range after {
		after[j] = newElement(valueAt(as, j), valueAt(us, j), metaIndex(sensitive, j))
	}

	m := newMatching(len(before), len(after))
	m.matchEqual(before, after)
	equal := slices.Clone(m.after)
	m.matchSimilar(before, after)
	if moved := m.moved(); len(moved) > 0 {
		w.add(p, reorderDiff(bs, withUnknown(as, us), moved, m))
	}
	for i := range min(len(before), len(after)) {
		if m.after[i] < 0 && m.before[i] < 0 {
			m.match(i, i)
		}
	}

	for i, b := range before {
		switch j := m.after[i]; {
		case j < 0 && b.value == nil:
			w.add(p.index(i, i), AttrDiff{Action: "remove", Format: "scalar", Before: "null"})
		case j < 0:
			w.diffElement(p.index(i, i), b.value, element{})
		case equal[i] < 0:
			w.diffElement(p.index(i, j), b.value, after[j])
		}
	}
	for j, a := range after {
		switch {
		case m.before[j] >= 0:
		case a.value == nil && !containsTrue(a.unknown):
			w.add(p.index(j, j), AttrDiff{Action: "add", Format: "scalar", After: "null"})
		default:
			w.diffElement(p.index(j, j), nil, a)
		}
	}
}

// diffElement reports an added or removed map or list as a single entry, and anything else field by
// field.
func (w *walker) diffElement(p diffPath, before any, after element) {
	shown := withUnknown(after.value, after.unknown)
	switch {
	case before == nil && isContainer(shown):
		text, _ := marshalJSON(shown, "  ")
		d := DiffBlob("", text)
		d.Action = "add"
		d.Sensitive = containsString(shown, scrub.HasRedaction) || sensitiveUnknown(after.unknown, after.sensitive)
		w.add(p, d)
	case shown == nil && isContainer(before):
		text, _ := marshalJSON(before, "  ")
		d := DiffBlob(text, "")
		d.Action = "remove"
		d.Sensitive = containsString(before, scrub.HasRedaction)
		w.add(p, d)
	default:
		w.walk(p, before, after.value, after.unknown, after.sensitive)
	}
}

// matching pairs up list elements: after[i] is the index of before element i in the after list, and
// before[j] the reverse. Unmatched elements hold -1.
type matching struct {
	after, before []int
}

func newMatching(nBefore, nAfter int) *matching {
	return &matching{after: slices.Repeat([]int{-1}, nBefore), before: slices.Repeat([]int{-1}, nAfter)}
}

func (m *matching) match(i, j int) {
	m.after[i], m.before[j] = j, i
}

func (m *matching) matchEqual(before, after []element) {
	equal := func(i, j int) bool {
		if i == j {
			return !containsTrue(after[j].unknown) && reflect.DeepEqual(before[i].value, after[j].value)
		}
		return before[i].key != "" && before[i].key == after[j].key
	}
	// Match both ends first, which keeps repeated values in order.
	lo, hiB, hiA := 0, len(before), len(after)
	for ; lo < hiB && lo < hiA && equal(lo, lo); lo++ {
		m.match(lo, lo)
	}
	for ; hiB > lo && hiA > lo && equal(hiB-1, hiA-1); hiB, hiA = hiB-1, hiA-1 {
		m.match(hiB-1, hiA-1)
	}
	for i := lo; i < min(hiB, hiA); i++ {
		if equal(i, i) {
			m.match(i, i)
		}
	}
	byKey := make(map[string][]int)
	for i := lo; i < hiB; i++ {
		if key := before[i].key; key != "" && m.after[i] < 0 {
			byKey[key] = append(byKey[key], i)
		}
	}
	for j := lo; j < hiA; j++ {
		if candidates := byKey[after[j].key]; m.before[j] < 0 && len(candidates) > 0 {
			m.match(candidates[0], j)
			byKey[after[j].key] = candidates[1:]
		}
	}
}

// matchSimilar pairs the elements that are left and share at least half of their content, most
// similar first.
func (m *matching) matchSimilar(before, after []element) {
	type side struct {
		index    int
		features []uint64
	}
	var bs, as []side
	bSize, aSize := 0, 0
	for i, e := range before {
		if m.after[i] < 0 && e.portable {
			f := features(e.value)
			bs, bSize = append(bs, side{i, f}), bSize+len(f)
		}
	}
	for j, e := range after {
		if m.before[j] < 0 && e.portable {
			f := features(e.value)
			as, aSize = append(as, side{j, f}), aSize+len(f)
		}
	}
	if len(bs)*(aSize+1)+len(as)*(bSize+1) > maxPairingWork {
		return
	}

	type candidate struct{ i, j, common, total int }
	var candidates []candidate
	for _, b := range bs {
		for _, a := range as {
			common, total := countCommon(b.features, a.features), len(b.features)+len(a.features)
			if common > 0 && 4*common >= total {
				candidates = append(candidates, candidate{b.index, a.index, common, total})
			}
		}
	}
	distance := func(c candidate) int { return max(c.i-c.j, c.j-c.i) }
	slices.SortFunc(candidates, func(x, y candidate) int {
		return cmp.Or(
			cmp.Compare(y.common*x.total, x.common*y.total),
			cmp.Compare(distance(x), distance(y)),
			cmp.Compare(x.i, y.i),
			cmp.Compare(x.j, y.j),
		)
	})
	for _, c := range candidates {
		if m.after[c.i] < 0 && m.before[c.j] < 0 {
			m.match(c.i, c.j)
		}
	}
}

// moved returns the smallest set of before indices whose elements changed places. Elements that only
// shifted because others were added or removed keep their relative order and are not included.
func (m *matching) moved() []int {
	// Longest increasing subsequence of the after indices: tails[k] ends the best one of length k+1.
	var tails []int
	previous := make([]int, len(m.after))
	for i, j := range m.after {
		if j < 0 {
			continue
		}
		k, _ := slices.BinarySearchFunc(tails, j, func(i, j int) int { return cmp.Compare(m.after[i], j) })
		previous[i] = -1
		if k > 0 {
			previous[i] = tails[k-1]
		}
		if k == len(tails) {
			tails = append(tails, i)
		} else {
			tails[k] = i
		}
	}
	inOrder := make(map[int]bool, len(tails))
	if len(tails) > 0 {
		for i := tails[len(tails)-1]; i >= 0; i = previous[i] {
			inOrder[i] = true
		}
	}
	var moved []int
	for i, j := range m.after {
		if j >= 0 && !inOrder[i] {
			moved = append(moved, i)
		}
	}
	return moved
}

// reorderDiff shows both lists if they are short enough to read, and otherwise which elements moved.
func reorderDiff(before []any, after any, moved []int, m *matching) AttrDiff {
	d := AttrDiff{Action: "update", Format: "scalar", Before: formatScalar(before), After: formatScalar(after)}
	if max(utf8.RuneCountInString(d.Before), utf8.RuneCountInString(d.After)) <= 80 {
		return d
	}
	const maxShown = 3
	var shown []string
	for _, i := range moved[:min(len(moved), maxShown)] {
		shown = append(shown, fmt.Sprintf("[%d] → [%d]", i, m.after[i]))
	}
	d.Before, d.After = "previous order", "reordered: "+strings.Join(shown, ", ")
	if len(moved) > maxShown {
		d.After += fmt.Sprintf(" (+%d more)", len(moved)-maxShown)
	}
	return d
}

// features returns a sorted list of hashes of the non-empty values in v and where they are.
func features(v any) []uint64 {
	var out []uint64
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, cv := range x {
				walk(path+"\x00"+k, cv)
			}
			return
		case []any:
			for _, cv := range x {
				walk(path+"\x00[]", cv)
			}
			return
		case string:
			for line := range strings.Lines(x) {
				if line = strings.TrimSpace(line); line != "" {
					out = append(out, hash(path, line))
				}
			}
			return
		}
		if text := formatScalar(v); text != "null" && text != "false" && text != "0" {
			out = append(out, hash(path, text))
		}
	}
	walk("", v)
	slices.Sort(out)
	return out
}

func hash(parts ...string) uint64 {
	h := fnv.New64a()
	for _, s := range parts {
		_, _ = h.Write([]byte(s))
		_, _ = h.Write([]byte{0})
	}
	return h.Sum64()
}

// countCommon returns how many values two sorted lists share.
func countCommon(a, b []uint64) int {
	n := 0
	for len(a) > 0 && len(b) > 0 {
		switch cmp.Compare(a[0], b[0]) {
		case -1:
			a = a[1:]
		case 1:
			b = b[1:]
		default:
			n++
			a, b = a[1:], b[1:]
		}
	}
	return n
}
