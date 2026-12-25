package scrub

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/lutine-dev/lutine/pkg/plan"
)

// buildRealisticText returns a realistic Terraform/infra text blob of approximately targetBytes
// composed of shell user_data scripts, nginx/HCL/INI configs, Helm templates, JSON policies,
// Markdown tables, URLs, certificates, and a small number of embedded secrets when withSecrets is true.
func buildRealisticText(targetBytes int, withSecrets bool) string {
	cleanChunks := []string{
		`#!/bin/bash
set -euo pipefail
# Bootstrap web application instance in eu-west-1
export DEBIAN_FRONTEND=noninteractive
export APP_ENV=production
export LOG_LEVEL=info
export SERVICE_PORT=8080
export METRICS_ENDPOINT="https://metrics.internal.example.com/v1/ingest?env=prod&region=eu-west-1"

apt-get update -qq
apt-get install -y --no-install-recommends curl jq ca-certificates gnupg lsb-release unzip

cat <<'NGINX' > /etc/nginx/sites-available/app.conf
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name api.internal.example.com;

    location /healthz {
        access_log off;
        return 200 "ok\n";
    }

    location /api/ {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_read_timeout 60s;
    }
}
NGINX

systemctl enable --now nginx
curl -fsSL --retry 3 --max-time 15 https://releases.example.com/agent/v2.14.3/linux-amd64/agent.tar.gz -o /tmp/agent.tar.gz
`,
		`job "payments-worker" {
  datacenters = ["eu-west-1", "eu-central-1"]
  type        = "service"

  group "worker" {
    count = 3

    network {
      port "http" { to = 9090 }
      port "grpc" { to = 9091 }
    }

    task "server" {
      driver = "docker"
      config {
        image = "ghcr.io/acme/payments-worker:v3.8.2"
        args  = ["--config", "/etc/worker/config.yaml", "--listen", ":9090", "--log-format", "json"]
        ports = ["http", "grpc"]
      }
      env {
        REGION           = "eu-west-1"
        CLUSTER_NAME     = "prod-core-01"
        MAX_CONCURRENCY  = "64"
        RETRY_BACKOFF_MS = "250"
        OTEL_EXPORTER    = "http://otel-collector.monitoring.svc.cluster.local:4317"
      }
      resources {
        cpu    = 2000
        memory = 4096
      }
    }
  }
}
`,
		`# Helm chart values template (contains Go templates, not valid YAML)
{{- if .Values.enabled }}
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ include "app.fullname" . }}
  namespace: {{ .Release.Namespace }}
  labels:
    app.kubernetes.io/name: {{ include "app.name" . }}
    app.kubernetes.io/instance: {{ .Release.Name }}
spec:
  replicas: {{ .Values.replicaCount | default 3 }}
  template:
    spec:
      containers:
        - name: web
          image: "{{ .Values.image.repository }}:{{ .Values.image.tag }}"
          env:
            - name: ENVIRONMENT
              value: production
            - name: CACHE_HOST
              value: redis-primary.internal.example.com
            - name: DB_PASSWORD
              value: "${DB_PASSWORD}"
            - name: API_TOKEN
              value: "{{ .Values.apiToken }}"
          resources:
            limits:
              cpu: "1000m"
              memory: "1Gi"
{{- end }}
`,
		`# Operations runbook and configuration reference
| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| APP_PORT | number | 8080 | HTTP listen port |
| READ_TIMEOUT | string | 30s | Upstream read timeout |
| WORKER_POOL_SIZE | number | 16 | Number of background workers |
| AUDIT_LOG_BUCKET | string | s3://acme-audit-logs-eu-west-1/prod | Archive bucket path |
| COMMIT_SHA | string | a1b2c3d4e5f60718293a4b5c6d7e8f9012345678 | Deployed git revision |

[database]
host = db-ro.internal.example.com
port = 5432
dbname = analytics_prod
sslmode = require
connect_timeout = 10
application_name = reporting-service
pool_max_conns = 25
pool_min_conns = 5

# Certificate fingerprint and public key metadata
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl deploy@example.com
sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=
arn:aws:iam::123456789012:role/production-app-execution-role
`,
		`resource "aws_iam_policy_document" "service" {
  statement {
    sid    = "ReadConfigObjects"
    effect = "Allow"
    actions = [
      "s3:GetObject",
      "s3:ListBucket",
      "kms:Decrypt",
      "ssm:GetParameter",
      "logs:CreateLogStream",
      "logs:PutLogEvents",
    ]
    resources = [
      "arn:aws:s3:::acme-prod-config-eu-west-1",
      "arn:aws:s3:::acme-prod-config-eu-west-1/*",
      "arn:aws:ssm:eu-west-1:123456789012:parameter/prod/app/*",
    ]
  }
}
`,
	}

	encodedConfig := base64.StdEncoding.EncodeToString([]byte("host=db.internal.example.com\nport=5432\ndbname=app\nsslmode=verify-full\n"))
	cleanChunks = append(cleanChunks, fmt.Sprintf("# Encoded non-secret config\nCONFIG_B64=%s\nREQUEST_ID=550e8400-e29b-41d4-a716-446655440000\n", encodedConfig))

	secretChunk := fmt.Sprintf(`# Section with embedded secrets
DB_PASSWORD=Sup3rS3cretPass!987
DATABASE_URL=postgres://appuser:ConnStrP@ss42@db.internal.example.com:5432/prod
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c
curl -u deploy:CurlP@ssw0rd99 https://artifacts.example.com/upload
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
B64_SECRET=%s
`, base64.StdEncoding.EncodeToString([]byte("API_TOKEN=Tok3nInBase64Value99\n")))

	var b strings.Builder
	b.Grow(targetBytes + 4096)
	i := 0
	for b.Len() < targetBytes {
		b.WriteString(cleanChunks[i%len(cleanChunks)])
		b.WriteByte('\n')
		if withSecrets && i%25 == 24 {
			b.WriteString(secretChunk)
		}
		i++
	}
	return b.String()
}

func buildRealisticPlan4MB(withSecrets bool) *plan.Plan {
	const numResources = 16
	const chunkSize = (4 << 20) / numResources // 256 KB per resource => ~4 MB total
	changes := make([]plan.ResourceChange, 0, numResources)
	for i := 0; i < numResources; i++ {
		before := buildRealisticText(chunkSize, withSecrets)
		after := before + fmt.Sprintf("\n# rollout revision %d\n", i+1)
		changes = append(changes, plan.ResourceChange{
			Address: fmt.Sprintf("aws_launch_template.worker[%d]", i),
			Change: plan.Change{
				Actions: []string{"update"},
				Before: map[string]any{
					"name":      fmt.Sprintf("worker-%d", i),
					"region":    "eu-west-1",
					"user_data": before,
				},
				After: map[string]any{
					"name":      fmt.Sprintf("worker-%d", i),
					"region":    "eu-west-1",
					"user_data": after,
				},
			},
		})
	}
	return &plan.Plan{
		FormatVersion:    "1.2",
		TerraformVersion: "1.9.0",
		ResourceChanges:  changes,
	}
}

func BenchmarkScanText4MB(b *testing.B) {
	text := buildRealisticText(4<<20, true)
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var rep Report
		_, _ = scanAndRedactStringSlots("aws_instance.web", "user_data", text, &rep)
	}
}

func BenchmarkScanTextClean4MB(b *testing.B) {
	text := buildRealisticText(4<<20, false)
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var rep Report
		_, _ = scanAndRedactStringSlots("aws_instance.web", "user_data", text, &rep)
	}
}

func BenchmarkPlan4MB(b *testing.B) {
	p := buildRealisticPlan4MB(true)
	// Before and after each have ~4 MB, total ~8 MB scanned across pairs
	var totalBytes int64
	for _, rc := range p.ResourceChanges {
		totalBytes += int64(len(rc.Change.Before.(map[string]any)["user_data"].(string)))
		totalBytes += int64(len(rc.Change.After.(map[string]any)["user_data"].(string)))
	}
	b.SetBytes(totalBytes)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Plan(p, Options{})
	}
}
