package github

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lutine-dev/lutine/pkg/bundle"
	"github.com/lutine-dev/lutine/pkg/plan"
	"github.com/lutine-dev/lutine/pkg/scrub"
)

func TestCommentMarker(t *testing.T) {
	if got := CommentMarker(""); got != "<!-- LUTINE_COMMENT_KEY:default -->" {
		t.Fatalf("empty key marker = %q", got)
	}
	if got := CommentMarker("   "); got != "<!-- LUTINE_COMMENT_KEY:default -->" {
		t.Fatalf("whitespace key marker = %q", got)
	}
	if got := CommentMarker("prod-eu"); got != "<!-- LUTINE_COMMENT_KEY:prod-eu -->" {
		t.Fatalf("custom key marker = %q", got)
	}
}

func TestUpsertPRComment_CreateNew(t *testing.T) {
	var (
		gotGet  bool
		gotPost bool
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept"); got != "application/vnd.github+json" {
			t.Errorf("Accept = %q", got)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer ghs_testtoken" {
			t.Errorf("Authorization = %q", got)
		}
		if got := r.Header.Get("X-GitHub-Api-Version"); got != "2022-11-28" {
			t.Errorf("X-GitHub-Api-Version = %q", got)
		}
		if got := r.Header.Get("User-Agent"); got != "lutine" {
			t.Errorf("User-Agent = %q", got)
		}

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/infra/issues/42/comments":
			gotGet = true
			if r.URL.Query().Get("per_page") != "100" || r.URL.Query().Get("page") != "1" {
				t.Errorf("unexpected query: %s", r.URL.RawQuery)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"id": 10, "body": "unrelated comment"}]`))
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/infra/issues/42/comments":
			gotPost = true
			var body commentPayload
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode POST body: %v", err)
			}
			wantPrefix := "<!-- LUTINE_COMMENT_KEY:default -->\n### Plan Review"
			if !strings.HasPrefix(body.Body, wantPrefix) {
				t.Errorf("POST body = %q, want prefix %q", body.Body, wantPrefix)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id": 555, "html_url": "https://github.com/acme/infra/pull/42#issuecomment-555"}`))
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	res, err := UpsertPRComment(context.Background(), CommentOptions{
		BaseURL:    srv.URL,
		Token:      "ghs_testtoken",
		Repo:       "acme/infra",
		PRNumber:   42,
		Body:       "### Plan Review\nAll good.",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("UpsertPRComment returned error: %v", err)
	}
	if !gotGet || !gotPost {
		t.Fatalf("expected GET (%v) and POST (%v)", gotGet, gotPost)
	}
	if res.Updated {
		t.Errorf("expected Updated=false, got true")
	}
	if res.CommentID != 555 {
		t.Errorf("CommentID = %d, want 555", res.CommentID)
	}
	if res.HTMLURL != "https://github.com/acme/infra/pull/42#issuecomment-555" {
		t.Errorf("HTMLURL = %q", res.HTMLURL)
	}
}

func TestUpsertPRComment_UpdateAcrossPagination(t *testing.T) {
	var (
		pagesFetched []string
		gotPatch     bool
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/infra/issues/7/comments":
			page := r.URL.Query().Get("page")
			pagesFetched = append(pagesFetched, page)
			w.Header().Set("Content-Type", "application/json")

			if page == "1" {
				comments := make([]githubComment, 100)
				for i := range comments {
					comments[i] = githubComment{
						ID:   int64(1000 + i),
						Body: fmt.Sprintf("comment %d", i),
					}
				}
				_ = json.NewEncoder(w).Encode(comments)
				return
			}
			if page == "2" {
				comments := []githubComment{
					{ID: 2000, NodeID: "IC_quote", Body: "see " + CommentMarker("")},
					{ID: 2001, NodeID: "IC_other", Body: CommentMarker("") + "\nplanted by someone else"},
					{ID: 2002, NodeID: "IC_own", Body: "<!-- LUTINE_COMMENT_KEY:default -->\nold summary"},
					{ID: 2003, Body: "trailing note"},
				}
				_ = json.NewEncoder(w).Encode(comments)
				return
			}
			t.Errorf("unexpected page requested: %s", page)
		case r.Method == http.MethodPost && r.URL.Path == "/graphql":
			var q struct {
				Variables struct {
					IDs []string `json:"ids"`
				} `json:"variables"`
			}
			if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
				t.Fatalf("decode GraphQL body: %v", err)
			}
			// Comments that only quote the marker are not candidates.
			if got := strings.Join(q.Variables.IDs, ","); got != "IC_other,IC_own" {
				t.Errorf("GraphQL ids = %q", got)
			}
			_, _ = w.Write([]byte(`{"data":{"nodes":[{"id":"IC_other","viewerDidAuthor":false},{"id":"IC_own","viewerDidAuthor":true}]}}`))
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/acme/infra/issues/comments/2002":
			gotPatch = true
			var body commentPayload
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode PATCH body: %v", err)
			}
			// Ensure marker isn't duplicated when caller already included it.
			if strings.Count(body.Body, CommentMarker("")) != 1 {
				t.Errorf("expected exactly 1 marker, got body: %q", body.Body)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id": 2002, "html_url": "https://github.com/acme/infra/pull/7#issuecomment-2002"}`))
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	res, err := UpsertPRComment(context.Background(), CommentOptions{
		BaseURL:    srv.URL,
		Token:      "tok",
		Repo:       "acme/infra",
		PRNumber:   7,
		Body:       CommentMarker("") + "\nupdated summary",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("UpsertPRComment error: %v", err)
	}
	if len(pagesFetched) != 2 || pagesFetched[0] != "1" || pagesFetched[1] != "2" {
		t.Fatalf("pagesFetched = %v, want [1 2]", pagesFetched)
	}
	if !gotPatch {
		t.Fatalf("expected PATCH request")
	}
	if !res.Updated || res.CommentID != 2002 {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestUpsertPRComment_CustomMarkerNoCollision(t *testing.T) {
	var gotPost bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`[{"id": 99, "body": "<!-- LUTINE_COMMENT_KEY:staging -->\nstaging diff"}]`))
		case r.Method == http.MethodPost:
			gotPost = true
			var body commentPayload
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode POST body: %v", err)
			}
			if !strings.Contains(body.Body, "<!-- LUTINE_COMMENT_KEY:production -->") {
				t.Errorf("missing production marker in %q", body.Body)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id": 100, "html_url": "https://github.com/acme/infra/pull/9#issuecomment-100"}`))
		default:
			t.Errorf("unexpected %s %s (should not PATCH staging comment)", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	res, err := UpsertPRComment(context.Background(), CommentOptions{
		BaseURL:    srv.URL,
		Token:      "tok",
		Repo:       "acme/infra",
		PRNumber:   9,
		MarkerKey:  "production",
		Body:       "prod diff",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("UpsertPRComment error: %v", err)
	}
	if !gotPost || res.Updated || res.CommentID != 100 {
		t.Fatalf("expected new comment (POST), got updated=%v id=%d", res.Updated, res.CommentID)
	}
}

func TestUpsertPRComment_IgnoresOtherAuthors(t *testing.T) {
	for name, tc := range map[string]struct {
		graphQL  string
		wantPost bool
	}{
		"another author":      {`{"data":{"nodes":[{"id":"IC_1","viewerDidAuthor":false}]}}`, true},
		"deleted meanwhile":   {`{"data":{"nodes":[null]},"errors":[{"type":"NOT_FOUND","message":"gone"}]}`, true},
		"author check failed": {`{"data":null,"errors":[{"type":"FORBIDDEN","message":"no access"}]}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			posted := false
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /repos/acme/infra/issues/7/comments":
					_ = json.NewEncoder(w).Encode([]githubComment{{ID: 1, NodeID: "IC_1", Body: CommentMarker("") + "\nplanted"}})
				case "POST /graphql":
					_, _ = w.Write([]byte(tc.graphQL))
				case "POST /repos/acme/infra/issues/7/comments":
					posted = true
					_, _ = w.Write([]byte(`{"id": 2}`))
				default:
					t.Errorf("unexpected request: %s %s", r.Method, r.URL)
				}
			}))
			defer srv.Close()
			res, err := UpsertPRComment(context.Background(), CommentOptions{
				BaseURL: srv.URL, Token: "tok", Repo: "acme/infra", PRNumber: 7, Body: "review", HTTPClient: srv.Client(),
			})
			if posted != tc.wantPost || (err == nil) != tc.wantPost {
				t.Fatalf("posted = %v, result = %+v, err = %v", posted, res, err)
			}
		})
	}
}

func TestGraphQLURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://api.github.com":         "https://api.github.com/graphql",
		"https://ghe.example.com/api/v3": "https://ghe.example.com/api/graphql",
	} {
		if got := graphQLURL(in); got != want {
			t.Errorf("graphQLURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestUpsertPRComment_ErrorsAndValidation(t *testing.T) {
	validationCases := []struct {
		name string
		opts CommentOptions
	}{
		{"missing token", CommentOptions{Repo: "acme/infra", PRNumber: 1}},
		{"empty repo", CommentOptions{Token: "t", Repo: "", PRNumber: 1}},
		{"no slash repo", CommentOptions{Token: "t", Repo: "acme", PRNumber: 1}},
		{"missing owner", CommentOptions{Token: "t", Repo: "/infra", PRNumber: 1}},
		{"missing name", CommentOptions{Token: "t", Repo: "acme/", PRNumber: 1}},
		{"too many slashes", CommentOptions{Token: "t", Repo: "a/b/c", PRNumber: 1}},
		{"zero PR", CommentOptions{Token: "t", Repo: "acme/infra", PRNumber: 0}},
		{"negative PR", CommentOptions{Token: "t", Repo: "acme/infra", PRNumber: -3}},
	}
	for _, tc := range validationCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := UpsertPRComment(context.Background(), tc.opts); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}

	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError} {
		t.Run(fmt.Sprintf("status_%d", status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"message":"boom"}`))
			}))
			defer srv.Close()

			_, err := UpsertPRComment(context.Background(), CommentOptions{
				BaseURL:    srv.URL,
				Token:      "tok",
				Repo:       "acme/infra",
				PRNumber:   1,
				Body:       "hello",
				HTTPClient: srv.Client(),
			})
			if err == nil {
				t.Fatalf("expected error for status %d", status)
			}
			if !strings.Contains(err.Error(), fmt.Sprintf("%d", status)) || !strings.Contains(err.Error(), "boom") {
				t.Errorf("error %q should include status %d and body", err.Error(), status)
			}
		})
	}
}

func TestFetchGitHubOIDCToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("method = %s, want GET", r.Method)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer req-tok-123" {
			t.Errorf("Authorization = %q", got)
		}
		if got := r.URL.Query().Get("api-version"); got != "2.0" {
			t.Errorf("api-version = %q, want 2.0", got)
		}
		if got := r.URL.Query().Get("audience"); got != "https://review.example.com" {
			t.Errorf("audience = %q, want https://review.example.com", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"value":"eyJhbGciOiJSUzI1NiJ9.payload.sig"}`))
	}))
	defer srv.Close()

	jwt, err := FetchGitHubOIDCToken(
		context.Background(),
		srv.URL+"/token?api-version=2.0",
		"req-tok-123",
		"https://review.example.com",
		srv.Client(),
	)
	if err != nil {
		t.Fatalf("FetchGitHubOIDCToken error: %v", err)
	}
	if jwt != "eyJhbGciOiJSUzI1NiJ9.payload.sig" {
		t.Fatalf("jwt = %q", jwt)
	}
}

func TestFetchGitHubOIDCToken_Errors(t *testing.T) {
	if _, err := FetchGitHubOIDCToken(context.Background(), "", "tok", "aud", nil); err == nil {
		t.Fatal("expected error for empty URL")
	}
	if _, err := FetchGitHubOIDCToken(context.Background(), "https://example.com", "", "aud", nil); err == nil {
		t.Fatal("expected error for empty request token")
	}

	srvErr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"id-token permission missing"}`))
	}))
	defer srvErr.Close()

	if _, err := FetchGitHubOIDCToken(context.Background(), srvErr.URL, "tok", "", srvErr.Client()); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 error, got %v", err)
	}

	srvEmpty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"value":""}`))
	}))
	defer srvEmpty.Close()

	if _, err := FetchGitHubOIDCToken(context.Background(), srvEmpty.URL, "tok", "", srvEmpty.Client()); err == nil {
		t.Fatal("expected error for empty OIDC value")
	}
}

func TestPushBundle(t *testing.T) {
	inputBundle := &bundle.Bundle{
		SchemaVersion: bundle.SchemaVersion,
		PlanHash:      "sha256:abcdef123456",
		Context: bundle.Context{
			Repo:     "acme/infra",
			PRNumber: 42,
			Runner:   "github-actions",
		},
		Summary: bundle.Summary{
			ProjectsTotal:   2,
			ProjectsChanged: 1,
			Add:             3,
			MaxRisk:         "high",
		},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if r.URL.Path != "/api/v1/bundles" {
			t.Errorf("path = %s, want /api/v1/bundles", r.URL.Path)
		}
		if got := r.Header.Get("Content-Type"); got != "application/json" {
			t.Errorf("Content-Type = %q", got)
		}
		if got := r.Header.Get("User-Agent"); got != "lutine" {
			t.Errorf("User-Agent = %q", got)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer jwt-oidc-token" {
			t.Errorf("Authorization = %q", got)
		}
		if got := r.Header.Get("X-Lutine-Auth-Type"); got != "oidc" {
			t.Errorf("X-Lutine-Auth-Type = %q", got)
		}

		var decoded bundle.Bundle
		if err := json.NewDecoder(r.Body).Decode(&decoded); err != nil {
			t.Fatalf("decode bundle body: %v", err)
		}
		if decoded.PlanHash != inputBundle.PlanHash || decoded.Context.Repo != "acme/infra" || decoded.Summary.Add != 3 {
			t.Errorf("decoded bundle mismatch: %+v", decoded)
		}

		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"bundle_id":"bnd_123","view_url":"https://review.example.com/b/bnd_123","status":"stored","reports_to_github":true}`))
	}))
	defer srv.Close()

	res, err := PushBundle(context.Background(), PushOptions{
		ServerURL:   srv.URL + "/",
		BearerToken: "jwt-oidc-token",
		AuthType:    "oidc",
		Bundle:      inputBundle,
		HTTPClient:  srv.Client(),
	})
	if err != nil {
		t.Fatalf("PushBundle error: %v", err)
	}
	if res.BundleID != "bnd_123" || res.ViewURL != "https://review.example.com/b/bnd_123" || res.Status != "stored" || !res.ReportsToGitHub {
		t.Fatalf("unexpected PushResult: %+v", res)
	}
}

func TestPushBundle_Empty202AndErrors(t *testing.T) {
	if _, err := PushBundle(context.Background(), PushOptions{Bundle: &bundle.Bundle{}}); err == nil {
		t.Fatal("expected error for empty ServerURL")
	}
	if _, err := PushBundle(context.Background(), PushOptions{ServerURL: "https://review.example.com"}); err == nil {
		t.Fatal("expected error for nil Bundle")
	}

	srv202 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Errorf("expected no Authorization header, got %q", r.Header.Get("Authorization"))
		}
		if r.Header.Get("X-Lutine-Auth-Type") != "" {
			t.Errorf("expected no X-Lutine-Auth-Type header, got %q", r.Header.Get("X-Lutine-Auth-Type"))
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv202.Close()

	res, err := PushBundle(context.Background(), PushOptions{
		ServerURL:  srv202.URL,
		Bundle:     &bundle.Bundle{SchemaVersion: bundle.SchemaVersion},
		HTTPClient: srv202.Client(),
	})
	if err != nil {
		t.Fatalf("expected empty 202 to succeed, got error: %v", err)
	}
	if res.Status != "accepted" {
		t.Errorf("Status = %q, want accepted", res.Status)
	}
	if res.ReportsToGitHub {
		t.Error("ReportsToGitHub must be false when the server does not send it")
	}

	srvErr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid token"}`))
	}))
	defer srvErr.Close()

	_, err = PushBundle(context.Background(), PushOptions{
		ServerURL:   srvErr.URL,
		BearerToken: "bad",
		AuthType:    "token",
		Bundle:      &bundle.Bundle{SchemaVersion: bundle.SchemaVersion},
		HTTPClient:  srvErr.Client(),
	})
	if err == nil || !strings.Contains(err.Error(), "401") || !strings.Contains(err.Error(), "invalid token") {
		t.Fatalf("expected 401 error with body, got %v", err)
	}
}

func TestPushPlan_SuccessAndErrors(t *testing.T) {
	if _, err := PushPlan(context.Background(), PushPlanOptions{Artifact: &scrub.Artifact{}}); err == nil {
		t.Fatal("expected error for empty ServerURL")
	}
	if _, err := PushPlan(context.Background(), PushPlanOptions{ServerURL: "https://review.example.com"}); err == nil {
		t.Fatal("expected error for nil Artifact")
	}

	art := &scrub.Artifact{
		SchemaVersion: scrub.ArtifactSchemaVersion,
		Project:       "prod-eu",
		Region:        "eu-west-1",
		Plan:          &plan.Plan{FormatVersion: "1.2", TerraformVersion: "1.13.12"},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/plans" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer lut_secret" {
			t.Errorf("Authorization = %q", got)
		}
		var payload struct {
			Context          bundle.Context `json:"context"`
			ExpectedProjects []string       `json:"expected_projects"`
			Artifact         scrub.Artifact `json:"artifact"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if payload.Context.Repo != "acme/infra" || payload.Context.PRNumber != 42 || payload.Artifact.Project != "prod-eu" || len(payload.ExpectedProjects) != 2 {
			t.Errorf("unexpected payload: %+v", payload)
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"status":"accepted","repo":"acme/infra","pr_number":42,"project":"prod-eu","view_url":"https://review.example.com/r/acme/infra/pull/42","reports_to_github":true}`))
	}))
	defer srv.Close()

	res, err := PushPlan(context.Background(), PushPlanOptions{
		ServerURL:        srv.URL + "/",
		BearerToken:      "lut_secret",
		AuthType:         "token",
		Context:          bundle.Context{Repo: "acme/infra", PRNumber: 42, CommitSHA: "abc1234", Runner: "atlantis"},
		ExpectedProjects: []string{"prod-eu", "prod-us"},
		Artifact:         art,
		HTTPClient:       srv.Client(),
	})
	if err != nil {
		t.Fatalf("PushPlan error: %v", err)
	}
	if res.Status != "accepted" || res.Project != "prod-eu" || !res.ReportsToGitHub {
		t.Fatalf("unexpected PushPlanResult: %+v", res)
	}
}
