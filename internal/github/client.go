package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/lutine-dev/lutine/pkg/bundle"
	"github.com/lutine-dev/lutine/pkg/scrub"
)

const (
	// DefaultAPIBaseURL is the default GitHub REST API base URL.
	DefaultAPIBaseURL = "https://api.github.com"

	githubAPIVersion   = "2022-11-28"
	userAgent          = "lutine"
	commentsPerPage    = 100
	maxCommentPages    = 10
	maxErrorBodyBytes  = 512
	defaultHTTPTimeout = 30 * time.Second
)

// CommentMarker returns the HTML comment marker used to identify a sticky PR comment.
func CommentMarker(key string) string {
	key = strings.TrimSpace(key)
	if key == "" {
		key = "default"
	}
	return fmt.Sprintf("<!-- LUTINE_COMMENT_KEY:%s -->", key)
}

// CommentOptions configures a sticky pull request comment upsert.
type CommentOptions struct {
	BaseURL    string
	Token      string
	Repo       string // owner/name
	PRNumber   int
	Body       string
	MarkerKey  string
	HTTPClient *http.Client
}

// CommentResult describes the created or updated GitHub PR comment.
type CommentResult struct {
	CommentID int64
	HTMLURL   string
	Updated   bool
}

type githubComment struct {
	ID      int64  `json:"id"`
	NodeID  string `json:"node_id"`
	Body    string `json:"body"`
	HTMLURL string `json:"html_url"`
}

type commentPayload struct {
	Body string `json:"body"`
}

// UpsertPRComment creates or updates a sticky comment on a GitHub pull request.
// It searches existing PR comments for one that starts with CommentMarker(opts.MarkerKey)
// and was written by the token's own identity, across up to 10 pages (100 comments/page).
// If found, it PATCHes that comment; otherwise it POSTs a new one. Anyone can copy the
// marker into a comment, so the marker alone never selects a comment to update.
func UpsertPRComment(ctx context.Context, opts CommentOptions) (*CommentResult, error) {
	if strings.TrimSpace(opts.Token) == "" {
		return nil, errors.New("github token is required")
	}
	owner, repo, err := splitRepo(opts.Repo)
	if err != nil {
		return nil, err
	}
	if opts.PRNumber <= 0 {
		return nil, fmt.Errorf("invalid PR number %d: must be > 0", opts.PRNumber)
	}

	baseURL := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	if baseURL == "" {
		baseURL = DefaultAPIBaseURL
	}

	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}

	marker := CommentMarker(opts.MarkerKey)
	body := opts.Body
	if !strings.HasPrefix(body, marker) {
		body = marker + "\n" + body
	}

	existingID, err := findStickyComment(ctx, client, baseURL, opts.Token, owner, repo, opts.PRNumber, marker)
	if err != nil {
		return nil, err
	}

	payload, err := json.Marshal(commentPayload{Body: body})
	if err != nil {
		return nil, fmt.Errorf("marshal comment body: %w", err)
	}

	var (
		method   string
		endpoint string
		updated  bool
	)
	if existingID > 0 {
		method = http.MethodPatch
		endpoint = fmt.Sprintf("%s/repos/%s/%s/issues/comments/%d",
			baseURL, url.PathEscape(owner), url.PathEscape(repo), existingID)
		updated = true
	} else {
		method = http.MethodPost
		endpoint = fmt.Sprintf("%s/repos/%s/%s/issues/%d/comments",
			baseURL, url.PathEscape(owner), url.PathEscape(repo), opts.PRNumber)
		updated = false
	}

	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("build %s comment request: %w", method, err)
	}
	setGitHubHeaders(req, opts.Token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, endpoint, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read comment response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("github %s %s failed with status %d: %s",
			method, endpoint, resp.StatusCode, truncateErrorBody(respBody))
	}

	var saved githubComment
	if err := json.Unmarshal(respBody, &saved); err != nil {
		return nil, fmt.Errorf("decode github comment response: %w", err)
	}

	return &CommentResult{
		CommentID: saved.ID,
		HTMLURL:   saved.HTMLURL,
		Updated:   updated,
	}, nil
}

func findStickyComment(
	ctx context.Context,
	client *http.Client,
	baseURL, token, owner, repo string,
	prNumber int,
	marker string,
) (int64, error) {
	for page := 1; page <= maxCommentPages; page++ {
		endpoint := fmt.Sprintf("%s/repos/%s/%s/issues/%d/comments?per_page=%d&page=%d",
			baseURL, url.PathEscape(owner), url.PathEscape(repo), prNumber, commentsPerPage, page)

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return 0, fmt.Errorf("build list comments request: %w", err)
		}
		setGitHubHeaders(req, token)

		resp, err := client.Do(req)
		if err != nil {
			return 0, fmt.Errorf("GET %s: %w", endpoint, err)
		}

		respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if readErr != nil {
			return 0, fmt.Errorf("read list comments response: %w", readErr)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return 0, fmt.Errorf("github GET %s failed with status %d: %s",
				endpoint, resp.StatusCode, truncateErrorBody(respBody))
		}

		var comments []githubComment
		if err := json.Unmarshal(respBody, &comments); err != nil {
			return 0, fmt.Errorf("decode github comments page %d: %w", page, err)
		}

		var candidates []githubComment
		for _, c := range comments {
			if strings.HasPrefix(c.Body, marker) {
				candidates = append(candidates, c)
			}
		}
		if len(candidates) > 0 {
			id, err := firstOwnComment(ctx, client, baseURL, token, candidates)
			if err != nil || id > 0 {
				return id, err
			}
		}

		if len(comments) < commentsPerPage {
			break
		}
	}
	return 0, nil
}

const ownCommentsQuery = `query($ids: [ID!]!) { nodes(ids: $ids) { ... on IssueComment { id viewerDidAuthor } } }`

// firstOwnComment returns the ID of the first candidate written by the token's identity,
// or 0. GraphQL answers this for every token type, while REST cannot name the identity
// behind an installation token such as the Actions GITHUB_TOKEN.
func firstOwnComment(ctx context.Context, client *http.Client, baseURL, token string, candidates []githubComment) (int64, error) {
	ids := make([]string, len(candidates))
	for i, c := range candidates {
		ids[i] = c.NodeID
	}
	payload, err := json.Marshal(map[string]any{
		"query":     ownCommentsQuery,
		"variables": map[string]any{"ids": ids},
	})
	if err != nil {
		return 0, fmt.Errorf("marshal comment author query: %w", err)
	}
	endpoint := graphQLURL(baseURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return 0, fmt.Errorf("build comment author request: %w", err)
	}
	setGitHubHeaders(req, token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("POST %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, fmt.Errorf("read comment author response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("github POST %s failed with status %d: %s",
			endpoint, resp.StatusCode, truncateErrorBody(respBody))
	}

	var result struct {
		Data struct {
			Nodes []struct {
				ID              string `json:"id"`
				ViewerDidAuthor bool   `json:"viewerDidAuthor"`
			} `json:"nodes"`
		} `json:"data"`
		Errors []struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return 0, fmt.Errorf("decode comment author response: %w", err)
	}
	for _, e := range result.Errors {
		// A comment deleted since it was listed is simply not a match.
		if e.Type != "NOT_FOUND" {
			return 0, fmt.Errorf("check comment author: %s", e.Message)
		}
	}
	own := make(map[string]bool, len(result.Data.Nodes))
	for _, n := range result.Data.Nodes {
		own[n.ID] = n.ID != "" && n.ViewerDidAuthor
	}
	for _, c := range candidates {
		if own[c.NodeID] {
			return c.ID, nil
		}
	}
	return 0, nil
}

// graphQLURL derives the GraphQL endpoint from a REST base URL. GitHub Enterprise
// Server serves REST from /api/v3 and GraphQL from /api/graphql.
func graphQLURL(restBaseURL string) string {
	if root, ok := strings.CutSuffix(restBaseURL, "/api/v3"); ok {
		return root + "/api/graphql"
	}
	return restBaseURL + "/graphql"
}

// FetchGitHubOIDCToken requests a short-lived GitHub Actions OIDC JWT from the
// Actions ID token endpoint (typically ACTIONS_ID_TOKEN_REQUEST_URL).
func FetchGitHubOIDCToken(ctx context.Context, requestURL, requestToken, audience string, client *http.Client) (string, error) {
	requestURL = strings.TrimSpace(requestURL)
	if requestURL == "" {
		return "", errors.New("github OIDC request URL is required")
	}
	if strings.TrimSpace(requestToken) == "" {
		return "", errors.New("github OIDC request token is required")
	}

	u, err := url.Parse(requestURL)
	if err != nil {
		return "", fmt.Errorf("parse OIDC request URL: %w", err)
	}
	if strings.TrimSpace(audience) != "" {
		q := u.Query()
		q.Set("audience", audience)
		u.RawQuery = q.Encode()
	}

	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", fmt.Errorf("build OIDC token request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+requestToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch github OIDC token: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("read OIDC token response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("github OIDC token request failed with status %d: %s",
			resp.StatusCode, truncateErrorBody(respBody))
	}

	var tokenResp struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(respBody, &tokenResp); err != nil {
		return "", fmt.Errorf("decode OIDC token response: %w", err)
	}
	if strings.TrimSpace(tokenResp.Value) == "" {
		return "", errors.New("github OIDC token response contained empty value")
	}
	return tokenResp.Value, nil
}

// PushOptions configures uploading a scrubbed bundle to a Lutine review server.
type PushOptions struct {
	ServerURL   string
	BearerToken string
	AuthType    string // "oidc" or "token"
	Bundle      *bundle.Bundle
	HTTPClient  *http.Client
}

// PushResult holds the review server response from uploading a bundle.
type PushResult struct {
	BundleID string `json:"bundle_id"`
	ViewURL  string `json:"view_url"`
	Status   string `json:"status"`
	// ReportsToGitHub is true when the server posts its own PR comment for this review.
	// Servers that predate the field omit it.
	ReportsToGitHub bool `json:"reports_to_github"`
}

// PushBundle uploads a scrubbed bundle.v1.json payload to POST {ServerURL}/api/v1/bundles.
func PushBundle(ctx context.Context, opts PushOptions) (*PushResult, error) {
	serverURL := strings.TrimRight(strings.TrimSpace(opts.ServerURL), "/")
	if serverURL == "" {
		return nil, errors.New("server URL is required")
	}
	if opts.Bundle == nil {
		return nil, errors.New("bundle is required")
	}

	payload, err := json.Marshal(opts.Bundle)
	if err != nil {
		return nil, fmt.Errorf("marshal bundle: %w", err)
	}

	endpoint := serverURL + "/api/v1/bundles"
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("build push bundle request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if strings.TrimSpace(opts.BearerToken) != "" {
		req.Header.Set("Authorization", "Bearer "+opts.BearerToken)
	}
	if strings.TrimSpace(opts.AuthType) != "" {
		req.Header.Set("X-Lutine-Auth-Type", opts.AuthType)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("POST %s: %w", endpoint, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read push bundle response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("push bundle to %s failed with status %d: %s",
			endpoint, resp.StatusCode, truncateErrorBody(respBody))
	}

	res := &PushResult{}
	trimmed := bytes.TrimSpace(respBody)
	if len(trimmed) > 0 {
		if err := json.Unmarshal(trimmed, res); err != nil {
			return nil, fmt.Errorf("decode push bundle response: %w", err)
		}
	}
	if res.Status == "" {
		res.Status = strings.ToLower(http.StatusText(resp.StatusCode))
	}
	return res, nil
}

// PushPlanOptions configures uploading a single scrubbed-plan.v1 artifact to
// POST /api/v1/plans for server-side multi-project PR aggregation.
type PushPlanOptions struct {
	ServerURL        string
	BearerToken      string
	AuthType         string // "oidc" or "token"
	Context          bundle.Context
	ExpectedProjects []string
	Artifact         *scrub.Artifact
	HTTPClient       *http.Client
}

// PushPlanResult holds the review server response from POST /api/v1/plans.
type PushPlanResult struct {
	Status           string `json:"status"`
	Repo             string `json:"repo,omitempty"`
	PRNumber         int    `json:"pr_number,omitempty"`
	Project          string `json:"project,omitempty"`
	CommitSHA        string `json:"commit_sha,omitempty"`
	TerraformVersion string `json:"terraform_version,omitempty"`
	ChangesHash      string `json:"changes_hash,omitempty"`
	ViewURL          string `json:"view_url,omitempty"`
	ReportsToGitHub  bool   `json:"reports_to_github,omitempty"`
}

// PushPlan uploads a single scrubbed-plan.v1 artifact to POST {ServerURL}/api/v1/plans.
func PushPlan(ctx context.Context, opts PushPlanOptions) (*PushPlanResult, error) {
	serverURL := strings.TrimRight(strings.TrimSpace(opts.ServerURL), "/")
	if serverURL == "" {
		return nil, errors.New("server URL is required")
	}
	if opts.Artifact == nil {
		return nil, errors.New("artifact is required")
	}

	body := struct {
		Context          bundle.Context  `json:"context"`
		ExpectedProjects []string        `json:"expected_projects,omitempty"`
		Artifact         *scrub.Artifact `json:"artifact"`
	}{
		Context:          opts.Context,
		ExpectedProjects: opts.ExpectedProjects,
		Artifact:         opts.Artifact,
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal plan upload: %w", err)
	}

	endpoint := serverURL + "/api/v1/plans"
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("build push plan request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if strings.TrimSpace(opts.BearerToken) != "" {
		req.Header.Set("Authorization", "Bearer "+opts.BearerToken)
	}
	if strings.TrimSpace(opts.AuthType) != "" {
		req.Header.Set("X-Lutine-Auth-Type", opts.AuthType)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("POST %s: %w", endpoint, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read push plan response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("push plan to %s failed with status %d: %s",
			endpoint, resp.StatusCode, truncateErrorBody(respBody))
	}

	res := &PushPlanResult{}
	trimmed := bytes.TrimSpace(respBody)
	if len(trimmed) > 0 {
		if err := json.Unmarshal(trimmed, res); err != nil {
			return nil, fmt.Errorf("decode push plan response: %w", err)
		}
	}
	if res.Status == "" {
		res.Status = strings.ToLower(http.StatusText(resp.StatusCode))
	}
	return res, nil
}

// PolicyFinding is one scrubbed rule denial or checker error inside a policy receipt.
type PolicyFinding struct {
	Rule     string `json:"rule,omitempty"`
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
	Severity string `json:"severity,omitempty"`
	Message  string `json:"message"`
	Owner    string `json:"owner,omitempty"`
}

// ReportPolicyOptions configures uploading a fail-closed policy receipt to
// POST {ServerURL}/api/v1/policy-results.
type ReportPolicyOptions struct {
	ServerURL   string
	BearerToken string
	AuthType    string // "oidc" or "token"
	Repo        string
	PRNumber    int
	Project     string
	PolicySet   string
	Status      string // "pass", "deny", or "error"
	CommitSHA   string
	PlanDigest  string
	ChangesHash string
	HashVersion int
	Owner       string
	Tool        string
	Summary     string
	Findings    []PolicyFinding
	HTTPClient  *http.Client
}

// ReportPolicyResult holds the server response from POST /api/v1/policy-results.
type ReportPolicyResult struct {
	Seq        int64           `json:"seq"`
	Repo       string          `json:"repo"`
	PRNumber   int             `json:"pr_number"`
	Project    string          `json:"project"`
	PolicySet  string          `json:"policy_set"`
	Status     string          `json:"status"`
	Owner      string          `json:"owner,omitempty"`
	Tool       string          `json:"tool,omitempty"`
	Summary    string          `json:"summary,omitempty"`
	Findings   []PolicyFinding `json:"findings,omitempty"`
	ReceivedAt string          `json:"received_at,omitempty"`
}

// ReportPolicy uploads a scrubbed policy check receipt to POST {ServerURL}/api/v1/policy-results.
func ReportPolicy(ctx context.Context, opts ReportPolicyOptions) (*ReportPolicyResult, error) {
	serverURL := strings.TrimRight(strings.TrimSpace(opts.ServerURL), "/")
	if serverURL == "" {
		return nil, errors.New("server URL is required")
	}
	body := struct {
		Repo        string          `json:"repo,omitempty"`
		PRNumber    int             `json:"pr_number"`
		Project     string          `json:"project"`
		PolicySet   string          `json:"policy_set"`
		Status      string          `json:"status"`
		CommitSHA   string          `json:"commit_sha,omitempty"`
		PlanDigest  string          `json:"plan_digest,omitempty"`
		ChangesHash string          `json:"changes_hash,omitempty"`
		HashVersion int             `json:"hash_version,omitempty"`
		Owner       string          `json:"owner,omitempty"`
		Tool        string          `json:"tool,omitempty"`
		Summary     string          `json:"summary,omitempty"`
		Findings    []PolicyFinding `json:"findings,omitempty"`
	}{
		Repo:        opts.Repo,
		PRNumber:    opts.PRNumber,
		Project:     opts.Project,
		PolicySet:   opts.PolicySet,
		Status:      opts.Status,
		CommitSHA:   opts.CommitSHA,
		PlanDigest:  opts.PlanDigest,
		ChangesHash: opts.ChangesHash,
		HashVersion: opts.HashVersion,
		Owner:       opts.Owner,
		Tool:        opts.Tool,
		Summary:     opts.Summary,
		Findings:    opts.Findings,
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal policy result: %w", err)
	}

	endpoint := serverURL + "/api/v1/policy-results"
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("build policy result request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if strings.TrimSpace(opts.BearerToken) != "" {
		req.Header.Set("Authorization", "Bearer "+opts.BearerToken)
	}
	if strings.TrimSpace(opts.AuthType) != "" {
		req.Header.Set("X-Lutine-Auth-Type", opts.AuthType)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("POST %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read policy result response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("report policy to %s failed with status %d: %s",
			endpoint, resp.StatusCode, truncateErrorBody(respBody))
	}
	res := &ReportPolicyResult{}
	if trimmed := bytes.TrimSpace(respBody); len(trimmed) > 0 {
		if err := json.Unmarshal(trimmed, res); err != nil {
			return nil, fmt.Errorf("decode policy result response: %w", err)
		}
	}
	return res, nil
}

// VerifyPlanOptions configures a pre-apply plan verification check against POST /api/v1/verify.
type VerifyPlanOptions struct {
	ServerURL         string
	BearerToken       string
	AuthType          string
	Repo              string
	PRNumber          int
	Project           string
	CommitSHA         string
	ChangesHash       string
	BundleChangesHash string
	HashVersion       int
	PlanDigest        string
	TerraformVersion  string
	CLIVersion        string
	HasChanges        bool
	Incomplete        bool
	RequireDigest     bool
	StrictConflicts   bool
	AllowConflicts    bool
	HTTPClient        *http.Client
}

// VerifyCheck records one gate evaluated by POST /api/v1/verify.
type VerifyCheck struct {
	Name    string `json:"name"`
	Status  string `json:"status"`
	Message string `json:"message"`
}

// PolicyCheckStatus describes one evaluated policy set returned by POST /api/v1/verify.
type PolicyCheckStatus struct {
	Project   string          `json:"project"`
	PolicySet string          `json:"policy_set"`
	Status    string          `json:"status"`
	Mandatory bool            `json:"mandatory"`
	Owner     string          `json:"owner,omitempty"`
	Summary   string          `json:"summary,omitempty"`
	Findings  []PolicyFinding `json:"findings,omitempty"`
}

// ProjectConflict describes a competing unmerged PR touching the same project.
type ProjectConflict struct {
	Repo              string   `json:"repo"`
	PRNumber          int      `json:"pr_number"`
	Project           string   `json:"project"`
	State             string   `json:"state"`
	Merged            bool     `json:"merged"`
	Author            string   `json:"author,omitempty"`
	CommitSHA         string   `json:"commit_sha,omitempty"`
	Approved          bool     `json:"approved,omitempty"`
	HasChanges        bool     `json:"has_changes,omitempty"`
	ApplyStatus       string   `json:"apply_status,omitempty"`
	LiveChanges       bool     `json:"live_changes,omitempty"`
	LiveResourceCount int      `json:"live_resource_count,omitempty"`
	LiveResources     []string `json:"live_resources,omitempty"`
	ApplyActor        string   `json:"apply_actor,omitempty"`
}

// VerifyPlanResult holds the structured verdict from POST /api/v1/verify.
type VerifyPlanResult struct {
	Allowed      bool                `json:"allowed"`
	Repo         string              `json:"repo"`
	PRNumber     int                 `json:"pr_number"`
	Project      string              `json:"project"`
	ReviewID     string              `json:"review_id,omitempty"`
	ApprovedBy   []string            `json:"approved_by,omitempty"`
	Checks       []VerifyCheck       `json:"checks"`
	Reasons      []string            `json:"reasons,omitempty"`
	Warnings     []string            `json:"warnings,omitempty"`
	PolicyChecks []PolicyCheckStatus `json:"policy_checks,omitempty"`
	Conflicts    []ProjectConflict   `json:"conflicts,omitempty"`
}

// VerifyPlan posts a scrubbed plan fingerprint to POST {ServerURL}/api/v1/verify.
func VerifyPlan(ctx context.Context, opts VerifyPlanOptions) (*VerifyPlanResult, error) {
	serverURL := strings.TrimRight(strings.TrimSpace(opts.ServerURL), "/")
	if serverURL == "" {
		return nil, errors.New("server URL is required")
	}
	body := struct {
		Repo              string `json:"repo,omitempty"`
		PRNumber          int    `json:"pr_number"`
		Project           string `json:"project"`
		CommitSHA         string `json:"commit_sha,omitempty"`
		ChangesHash       string `json:"changes_hash,omitempty"`
		BundleChangesHash string `json:"bundle_changes_hash,omitempty"`
		HashVersion       int    `json:"hash_version,omitempty"`
		PlanDigest        string `json:"plan_digest,omitempty"`
		TerraformVersion  string `json:"terraform_version,omitempty"`
		CLIVersion        string `json:"cli_version,omitempty"`
		HasChanges        bool   `json:"has_changes"`
		Incomplete        bool   `json:"incomplete,omitempty"`
		RequireDigest     bool   `json:"require_digest,omitempty"`
		StrictConflicts   bool   `json:"strict_conflicts,omitempty"`
		AllowConflicts    bool   `json:"allow_conflicts,omitempty"`
	}{
		Repo:              opts.Repo,
		PRNumber:          opts.PRNumber,
		Project:           opts.Project,
		CommitSHA:         opts.CommitSHA,
		ChangesHash:       opts.ChangesHash,
		BundleChangesHash: opts.BundleChangesHash,
		HashVersion:       opts.HashVersion,
		PlanDigest:        opts.PlanDigest,
		TerraformVersion:  opts.TerraformVersion,
		CLIVersion:        opts.CLIVersion,
		HasChanges:        opts.HasChanges,
		Incomplete:        opts.Incomplete,
		RequireDigest:     opts.RequireDigest,
		StrictConflicts:   opts.StrictConflicts,
		AllowConflicts:    opts.AllowConflicts,
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal verify request: %w", err)
	}

	endpoint := serverURL + "/api/v1/verify"
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("build verify request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if strings.TrimSpace(opts.BearerToken) != "" {
		req.Header.Set("Authorization", "Bearer "+opts.BearerToken)
	}
	if strings.TrimSpace(opts.AuthType) != "" {
		req.Header.Set("X-Lutine-Auth-Type", opts.AuthType)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("POST %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read verify response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("verify plan at %s failed with status %d: %s",
			endpoint, resp.StatusCode, truncateErrorBody(respBody))
	}
	res := &VerifyPlanResult{}
	if err := json.Unmarshal(bytes.TrimSpace(respBody), res); err != nil {
		return nil, fmt.Errorf("decode verify response: %w", err)
	}
	return res, nil
}

// AppliedResource describes one resource address completed or errored during apply.
type AppliedResource struct {
	Address        string  `json:"address"`
	Action         string  `json:"action,omitempty"`
	ResourceType   string  `json:"resource_type,omitempty"`
	ElapsedSeconds float64 `json:"elapsed_seconds,omitempty"`
}

// ApplyDiagnostic describes one scrubbed OpenTofu/Terraform diagnostic emitted during apply.
type ApplyDiagnostic struct {
	Severity string `json:"severity,omitempty"`
	Summary  string `json:"summary"`
	Detail   string `json:"detail,omitempty"`
	Address  string `json:"address,omitempty"`
}

// ReportApplyOptions configures posting one event to POST {ServerURL}/api/v1/apply-events.
type ReportApplyOptions struct {
	ServerURL          string
	BearerToken        string
	AuthType           string // "oidc" or "token"
	Repo               string
	PRNumber           int
	Project            string
	AttemptID          string
	Status             string // started | succeeded | failed_partial | failed_clean | refused | interrupted
	CommitSHA          string
	PlanDigest         string
	ChangesHash        string
	TerraformVersion   string
	Actor              string
	Runner             string
	NoChanges          bool
	CompletedResources []AppliedResource
	ErroredResources   []AppliedResource
	Diagnostics        []ApplyDiagnostic
	Summary            string
	ExitCode           *int
	StartedAt          *time.Time
	FinishedAt         *time.Time
	HTTPClient         *http.Client
}

// ReportApplyResult holds the server response from POST /api/v1/apply-events.
type ReportApplyResult struct {
	Seq        int64  `json:"seq"`
	Repo       string `json:"repo"`
	PRNumber   int    `json:"pr_number"`
	Project    string `json:"project"`
	AttemptID  string `json:"attempt_id"`
	Status     string `json:"status"`
	RecordedAt string `json:"recorded_at,omitempty"`
}

// ReportApply posts one append-only apply ledger event to POST {ServerURL}/api/v1/apply-events.
func ReportApply(ctx context.Context, opts ReportApplyOptions) (*ReportApplyResult, error) {
	serverURL := strings.TrimRight(strings.TrimSpace(opts.ServerURL), "/")
	if serverURL == "" {
		return nil, errors.New("server URL is required")
	}
	body := struct {
		Repo               string            `json:"repo,omitempty"`
		PRNumber           int               `json:"pr_number"`
		Project            string            `json:"project"`
		AttemptID          string            `json:"attempt_id,omitempty"`
		Status             string            `json:"status"`
		CommitSHA          string            `json:"commit_sha,omitempty"`
		PlanDigest         string            `json:"plan_digest,omitempty"`
		ChangesHash        string            `json:"changes_hash,omitempty"`
		TerraformVersion   string            `json:"terraform_version,omitempty"`
		Actor              string            `json:"actor,omitempty"`
		Runner             string            `json:"runner,omitempty"`
		NoChanges          bool              `json:"no_changes,omitempty"`
		CompletedResources []AppliedResource `json:"completed_resources,omitempty"`
		ErroredResources   []AppliedResource `json:"errored_resources,omitempty"`
		Diagnostics        []ApplyDiagnostic `json:"diagnostics,omitempty"`
		Summary            string            `json:"summary,omitempty"`
		ExitCode           *int              `json:"exit_code,omitempty"`
		StartedAt          *time.Time        `json:"started_at,omitempty"`
		FinishedAt         *time.Time        `json:"finished_at,omitempty"`
	}{
		Repo:               opts.Repo,
		PRNumber:           opts.PRNumber,
		Project:            opts.Project,
		AttemptID:          opts.AttemptID,
		Status:             opts.Status,
		CommitSHA:          opts.CommitSHA,
		PlanDigest:         opts.PlanDigest,
		ChangesHash:        opts.ChangesHash,
		TerraformVersion:   opts.TerraformVersion,
		Actor:              opts.Actor,
		Runner:             opts.Runner,
		NoChanges:          opts.NoChanges,
		CompletedResources: opts.CompletedResources,
		ErroredResources:   opts.ErroredResources,
		Diagnostics:        opts.Diagnostics,
		Summary:            opts.Summary,
		ExitCode:           opts.ExitCode,
		StartedAt:          opts.StartedAt,
		FinishedAt:         opts.FinishedAt,
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("marshal apply event: %w", err)
	}

	endpoint := serverURL + "/api/v1/apply-events"
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("build apply event request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if strings.TrimSpace(opts.BearerToken) != "" {
		req.Header.Set("Authorization", "Bearer "+opts.BearerToken)
	}
	if strings.TrimSpace(opts.AuthType) != "" {
		req.Header.Set("X-Lutine-Auth-Type", opts.AuthType)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("POST %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read apply event response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("report apply event to %s failed with status %d: %s",
			endpoint, resp.StatusCode, truncateErrorBody(respBody))
	}
	res := &ReportApplyResult{}
	if trimmed := bytes.TrimSpace(respBody); len(trimmed) > 0 {
		if err := json.Unmarshal(trimmed, res); err != nil {
			return nil, fmt.Errorf("decode apply event response: %w", err)
		}
	}
	return res, nil
}

func setGitHubHeaders(req *http.Request, token string) {
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
	req.Header.Set("User-Agent", userAgent)
}

func splitRepo(repo string) (string, string, error) {
	repo = strings.TrimSpace(repo)
	parts := strings.Split(repo, "/")
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return "", "", fmt.Errorf("invalid repo %q: expected owner/name", repo)
	}
	if strings.ContainsAny(parts[0], " \t\r\n") || strings.ContainsAny(parts[1], " \t\r\n") {
		return "", "", fmt.Errorf("invalid repo %q: whitespace not allowed", repo)
	}
	return parts[0], parts[1], nil
}

func truncateErrorBody(b []byte) string {
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "<empty body>"
	}
	if len(s) > maxErrorBodyBytes {
		return s[:maxErrorBodyBytes] + "...(truncated)"
	}
	return s
}
