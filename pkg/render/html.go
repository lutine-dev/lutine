package render

import (
	"encoding/json"
	"fmt"
	"html"
	"strings"

	"github.com/lutine-dev/lutine/pkg/bundle"
)

// RenderHTML produces a zero-dependency, self-contained interactive HTML preview
// of a scrubbed bundle—usable offline via `lutine preview` or embedded in CI artifacts.
func RenderHTML(b *bundle.Bundle) (string, error) {
	rawJSON, err := json.Marshal(b)
	if err != nil {
		return "", fmt.Errorf("marshal bundle for HTML: %w", err)
	}
	// Safely escape </script> sequences inside embedded JSON
	safeJSON := strings.ReplaceAll(string(rawJSON), "</", `<\/`)

	title := "Plan Review"
	if b.Context.Repo != "" {
		if b.Context.PRNumber > 0 {
			title = fmt.Sprintf("Plan Review — %s #%d", html.EscapeString(b.Context.Repo), b.Context.PRNumber)
		} else {
			title = fmt.Sprintf("Plan Review — %s", html.EscapeString(b.Context.Repo))
		}
	}

	return fmt.Sprintf(htmlTemplate, title, safeJSON), nil
}

const htmlTemplate = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>%s</title>
<style>
  :root {
    --bg: #0d1117; --panel: #161b22; --border: #30363d; --text: #e6edf3; --muted: #8b949e;
    --crit: #f85149; --high: #db6d28; --med: #d29922; --low: #3fb950; --accent: #58a6ff;
    --add-bg: rgba(46,160,67,0.18); --del-bg: rgba(248,81,73,0.18); --hunk: #58a6ff;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; background: var(--bg); color: var(--text); }
  .wrap { max-width: 1180px; margin: 0 auto; padding: 24px; }
  header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 20px; }
  h1 { margin: 0; font-size: 20px; }
  h2 { margin: 24px 0 12px; font-size: 16px; color: var(--text); }
  .meta { color: var(--muted); font-size: 13px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; margin-bottom: 20px; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; }
  .card .label { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }
  .card .val { font-size: 22px; font-weight: 600; margin-top: 4px; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; text-transform: uppercase; vertical-align: middle; }
  .badge.critical { background: rgba(248,81,73,0.2); color: var(--crit); border: 1px solid var(--crit); }
  .badge.high { background: rgba(219,109,40,0.2); color: var(--high); border: 1px solid var(--high); }
  .badge.medium { background: rgba(210,153,34,0.2); color: var(--med); border: 1px solid var(--med); }
  .badge.low { background: rgba(63,185,80,0.2); color: var(--low); border: 1px solid var(--low); }
  .badge.replace { background: rgba(248,81,73,0.16); color: var(--crit); border: 1px solid rgba(248,81,73,0.6); }
  .badge.param { background: rgba(88,166,255,0.16); color: var(--accent); border: 1px solid rgba(88,166,255,0.5); }
  .badge.muted { background: rgba(139,148,158,0.15); color: var(--muted); border: 1px solid var(--border); }
  .findings { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 14px 16px; margin-bottom: 20px; }
  .finding { padding: 6px 0; border-bottom: 1px solid rgba(48,54,61,0.5); font-size: 14px; }
  .finding:last-child { border-bottom: none; }
  .controls { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 16px; align-items: center; }
  input[type=search], select { background: var(--panel); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 8px 10px; font-size: 14px; }
  input[type=search] { flex: 1; min-width: 240px; }
  .group { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; margin-bottom: 14px; overflow: hidden; }
  .group summary { list-style: none; cursor: pointer; padding: 12px 16px; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; background: rgba(255,255,255,0.02); }
  .group summary::-webkit-details-marker { display: none; }
  .group-body { padding: 14px 16px; border-top: 1px solid var(--border); }
  .risk-reasons, .replace-paths { font-size: 13px; color: var(--muted); margin-bottom: 10px; }
  .replace-paths code { color: var(--text); }
  .targets { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; }
  .chip { background: #0d1117; border: 1px solid var(--border); border-radius: 6px; padding: 2px 8px; font-size: 12px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .attr-title { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; color: var(--muted); margin: 10px 0 6px; }
  .output-item { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 12px 16px; margin-bottom: 10px; }
  .output-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 6px; }
  pre.diff { margin: 0; padding: 10px 12px; background: #0b0f14; border: 1px solid var(--border); border-radius: 6px; overflow-x: auto; font-size: 12.5px; line-height: 1.45; }
  .diff-line { display: block; padding: 0 4px; }
  .diff-add { background: var(--add-bg); color: #aff5b4; }
  .diff-del { background: var(--del-bg); color: #ffdcd7; }
  .diff-hunk { color: var(--hunk); font-weight: 600; margin-top: 4px; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1 id="title">Plan Review</h1>
      <div class="meta" id="meta"></div>
    </div>
    <div id="max-risk"></div>
  </header>
  <section class="cards" id="cards"></section>
  <section class="findings" id="findings" style="display:none"></section>
  <div class="controls">
    <input id="search" type="search" placeholder="Filter by resource, project, region, or diff text..." />
    <select id="risk-filter">
      <option value="all">All risks</option>
      <option value="critical">Critical</option>
      <option value="high">High</option>
      <option value="medium">Medium</option>
      <option value="low">Low</option>
    </select>
  </div>
  <main id="groups"></main>
  <section id="drift-section" style="display:none"></section>
  <section id="outputs-section" style="display:none"></section>
</div>
<script>
const BUNDLE = %s;

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function fmtBytes(n) {
  if (n >= 1048576) return (n/1048576).toFixed(1) + ' MB';
  if (n >= 1024) return (n/1024).toFixed(1) + ' KB';
  return n + ' B';
}
function renderDiffText(diff) {
  return diff.split('\n').map(line => {
    let cls = '';
    if (line.startsWith('@@')) cls = 'diff-hunk';
    else if (line.startsWith('+') && !line.startsWith('+++')) cls = 'diff-add';
    else if (line.startsWith('-') && !line.startsWith('---')) cls = 'diff-del';
    return '<span class="diff-line ' + cls + '">' + esc(line) + '</span>';
  }).join('');
}

const s = BUNDLE.summary || {};
const ctx = BUNDLE.context || {};
const maxRisk = s.max_risk || 'low';
document.getElementById('title').textContent = ctx.repo
  ? (ctx.pr_number > 0 ? (ctx.repo + ' #' + ctx.pr_number) : ctx.repo)
  : 'Plan Review';
document.getElementById('meta').textContent = 'hash ' + (BUNDLE.plan_hash || '').slice(0, 19) + ' · ' + fmtBytes(s.raw_bytes || 0) + ' -> ' + fmtBytes(s.compact_bytes || 0);
document.getElementById('max-risk').innerHTML =
  (s.incomplete ? '<span class="badge medium">incomplete plan</span> ' : '') +
  '<span class="badge ' + esc(maxRisk) + '">' + esc(maxRisk) + ' risk</span>';

const driftCount = s.drift || (BUNDLE.drift_groups ? BUNDLE.drift_groups.reduce((n, g) => n + ((g.members && g.members.length) || 0), 0) : 0);
const outputsCount = s.outputs_changed || (BUNDLE.output_changes ? BUNDLE.output_changes.length : 0);

const cards = [
  ['Projects', (s.projects_changed || 0) + ' / ' + (s.projects_total || 0)],
  ['Add', '+' + (s.add || 0)],
  ['Change', '~' + (s.change || 0)],
  ['Replace', '±' + (s.replace || 0)],
  ['Destroy', '-' + (s.destroy || 0)],
];
if (driftCount > 0) cards.push(['Drift', driftCount]);
if (outputsCount > 0) cards.push(['Outputs', outputsCount]);
if (s.deferred_changes > 0) cards.push(['Deferred', s.deferred_changes]);
cards.push(['Sensitive Δ', s.sensitive_changes || 0]);
cards.push(['Redacted', s.secondary_redactions || 0]);
document.getElementById('cards').innerHTML = cards.map(([k,v]) => '<div class="card"><div class="label">'+esc(k)+'</div><div class="val">'+esc(v)+'</div></div>').join('');

if (BUNDLE.risk_findings && BUNDLE.risk_findings.length) {
  const el = document.getElementById('findings');
  el.style.display = 'block';
  el.innerHTML = '<strong>Risk Findings</strong>' + BUNDLE.risk_findings.map(f =>
    '<div class="finding"><span class="badge '+esc(f.severity)+'">'+esc(f.severity)+'</span> <code>'+esc(f.rule_id)+'</code> — '+esc(f.message)+'</div>'
  ).join('');
}

function formatActionLabel(g) {
  if ((g.action === 'replace' || g.action === 'unsupported') && g.actions && g.actions.length) {
    return g.action + ': ' + g.actions.join(' → ');
  }
  return g.action;
}

function renderGroup(g) {
  const open = (g.risk === 'critical' || g.risk === 'high' || g.action === 'delete' || g.action === 'replace' || g.action === 'unsupported') ? ' open' : '';
  const badges = [
    '<span class="badge ' + esc(g.risk || 'low') + '">' + esc(g.risk || 'low') + '</span>',
    g.parameterized ? '<span class="badge param">parameterized</span>' : '',
    g.formatting_only ? '<span class="badge muted">formatting-only</span>' : '',
  ].filter(Boolean).join(' ');
  const reasons = (g.risk_reasons && g.risk_reasons.length)
    ? '<div class="risk-reasons">Risk: ' + esc(g.risk_reasons.join('; ')) + '</div>'
    : '';
  const replacePaths = (g.replace_paths && g.replace_paths.length)
    ? '<div class="replace-paths"><span class="badge replace">forces replacement</span> ' + g.replace_paths.map(p => '<code>' + esc(p) + '</code>').join(', ') + '</div>'
    : '';
  const members = g.members || [];
  const targets = members.map(m => '<span class="chip">' + esc(m.project + ':' + m.address) + '</span>').join('');
  const diffs = (g.attr_diffs || []).map(d => {
    const replBadge = d.forces_replacement ? ' <span class="badge replace">forces replacement</span>' : '';
    if (d.unified_diff) {
      return '<div class="attr-title">' + esc(d.path) + ' (' + esc(d.format) + ' +' + (d.added_lines || 0) + '/-' + (d.removed_lines || 0) + ')' + replBadge + '</div><pre class="diff">' + renderDiffText(d.unified_diff) + '</pre>';
    }
    return '<div class="attr-title">' + esc(d.path) + ': <code>' + esc(d.before) + '</code> → <code>' + esc(d.after) + '</code>' + replBadge + '</div>';
  }).join('');
  return '<details class="group"' + open + '><summary><div>' + badges + ' <strong>' + esc(g.resource_type) + '</strong> (' + esc(formatActionLabel(g)) + ')</div><div class="meta">' + members.length + ' target(s)</div></summary><div class="group-body">' + reasons + replacePaths + '<div class="targets">' + targets + '</div>' + diffs + '</div></details>';
}

function renderOutputChange(oc) {
  const target = oc.project ? (oc.project + ':' + oc.name) : oc.name;
  const d = oc.diff || {};
  const sensBadge = (oc.sensitive || d.sensitive) ? ' <span class="badge medium">sensitive</span>' : '';
  const body = d.unified_diff
    ? '<div class="attr-title">' + esc(d.format) + ' +' + (d.added_lines || 0) + '/-' + (d.removed_lines || 0) + '</div><pre class="diff">' + renderDiffText(d.unified_diff) + '</pre>'
    : '<div class="attr-title"><code>' + esc(d.before) + '</code> → <code>' + esc(d.after) + '</code></div>';
  return '<div class="output-item"><div class="output-head"><div><code>' + esc(target) + '</code> (' + esc(oc.action) + ')' + sensBadge + '</div>' + (oc.region ? '<div class="meta">' + esc(oc.region) + '</div>' : '') + '</div>' + body + '</div>';
}

function draw() {
  const q = document.getElementById('search').value.toLowerCase();
  const rf = document.getElementById('risk-filter').value;
  const matchGroup = g => {
    if (rf !== 'all' && g.risk !== rf) return false;
    if (!q) return true;
    return JSON.stringify(g).toLowerCase().includes(q);
  };

  const allGroups = BUNDLE.diff_groups || [];
  const groups = allGroups.filter(matchGroup);
  const emptyGroupsMsg = allGroups.length === 0
    ? ((BUNDLE.drift_groups && BUNDLE.drift_groups.length) || (BUNDLE.output_changes && BUNDLE.output_changes.length)
        ? '<div class="meta">No planned resource changes.</div>'
        : (s.incomplete
            ? '<div class="meta">Plan is incomplete (deferred or partial changes reported); full impact cannot be verified.</div>'
            : '<div class="meta">No infrastructure changes detected.</div>'))
    : '<div class="meta">No matching diff groups.</div>';
  document.getElementById('groups').innerHTML = groups.map(renderGroup).join('') || emptyGroupsMsg;

  const allDrift = BUNDLE.drift_groups || [];
  const driftEl = document.getElementById('drift-section');
  if (allDrift.length > 0) {
    driftEl.style.display = 'block';
    const matchedDrift = allDrift.filter(matchGroup);
    driftEl.innerHTML = '<h2>Detected Drift (' + matchedDrift.length + ' group(s))</h2>' +
      (matchedDrift.map(renderGroup).join('') || '<div class="meta">No matching drift groups.</div>');
  } else {
    driftEl.style.display = 'none';
  }

  const allOutputs = BUNDLE.output_changes || [];
  const outputsEl = document.getElementById('outputs-section');
  if (allOutputs.length > 0) {
    outputsEl.style.display = 'block';
    const matchedOutputs = allOutputs.filter(oc => !q || JSON.stringify(oc).toLowerCase().includes(q));
    outputsEl.innerHTML = '<h2>Output Changes (' + matchedOutputs.length + ')</h2>' +
      (matchedOutputs.map(renderOutputChange).join('') || '<div class="meta">No matching output changes.</div>');
  } else {
    outputsEl.style.display = 'none';
  }
}

document.getElementById('search').addEventListener('input', draw);
document.getElementById('risk-filter').addEventListener('change', draw);
draw();
</script>
</body>
</html>
`
