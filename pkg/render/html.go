package render

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"html"
	"strings"

	"github.com/lutine-dev/lutine/pkg/bundle"
)

//go:embed review.html
var htmlTemplate string

// RenderHTML produces a zero-dependency, self-contained interactive HTML preview
// of a scrubbed bundle, usable offline via `lutine render --format html` or as a CI artifact.
func RenderHTML(b *bundle.Bundle) (string, error) {
	// Marshal escapes <, >, &, U+2028 and U+2029, so the JSON cannot end its script element
	// or open a comment in it.
	bundleJSON, err := json.Marshal(b)
	if err != nil {
		return "", fmt.Errorf("marshal bundle for HTML: %w", err)
	}

	title := "Plan Review"
	if b.Context.Repo != "" {
		title += " — " + b.Context.Repo
		if b.Context.PRNumber > 0 {
			title += fmt.Sprintf(" #%d", b.Context.PRNumber)
		}
	}

	// Split the template before inserting anything, so that values are never searched for
	// placeholders.
	head, rest, _ := strings.Cut(htmlTemplate, "{{title}}")
	body, tail, _ := strings.Cut(rest, "{{bundle}}")
	return head + html.EscapeString(title) + body + string(bundleJSON) + tail, nil
}
