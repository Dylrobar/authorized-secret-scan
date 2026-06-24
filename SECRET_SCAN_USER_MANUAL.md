# Authorized Secret Exposure Scan User Manual

This repo contains a GitHub Actions workflow for authorized bug bounty and security assessment monitoring. It discovers subdomains/live hosts, probes for sensitive files, runs Nuclei/TruffleHog/Gitleaks, filters high-quality findings, redacts sensitive URL query values, and uploads artifacts for review.

Only run this against targets you are explicitly authorized to test.

## 1. Files

- `.github/workflows/secret-scan.yml` - main GitHub Actions workflow.
- `targets.txt` - optional target list in the repo root; one domain or URL per line.
- `targets_excluded.txt` - optional exact-host and wildcard denylist for explicit out-of-scope assets.
- `tests/test_secret_scan_workflow.py` - offline regression tests for the workflow.
- `.gitignore` - ignores Python cache files and local `scan-output/`.

## 2. Quick Start From This Workspace

Linux, Kali, Ubuntu, or WSL:

```bash
cd /mnt/c/Users/Demon/OneDrive/Documents/5
git status --short
```

Windows PowerShell:

```powershell
cd "C:\Users\Demon\OneDrive\Documents\5"
git status --short
```

Add authorized fallback targets:

```bash
cat > targets.txt <<'EOF'
example.com
https://api.example.org
EOF

cat > targets_excluded.txt <<'EOF'
support.example.com
*.third-party-example.net
EOF
```

PowerShell version:

```powershell
@(
  "example.com",
  "https://api.example.org"
) | Set-Content -Encoding utf8 targets.txt

@(
  "support.example.com",
  "*.third-party-example.net"
) | Set-Content -Encoding utf8 targets_excluded.txt
```

Commit and push the workflow:

```bash
git add .github/workflows/secret-scan.yml tests/test_secret_scan_workflow.py .gitignore targets.txt targets_excluded.txt SECRET_SCAN_USER_MANUAL.md
git commit -m "Add authorized secret exposure scan workflow"
git push
```

## 3. Local Validation Install

Use this to check the workflow before pushing. These commands do not run live recon.

Ubuntu/Kali/WSL:

```bash
sudo apt-get update
sudo apt-get install -y python3 python3-venv python3-pip ruby git
cd /mnt/c/Users/Demon/OneDrive/Documents/5
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip pytest pyyaml
python -m pytest tests/test_secret_scan_workflow.py -q
ruby -e "require 'yaml'; YAML.load_file('.github/workflows/secret-scan.yml'); puts 'Ruby YAML parse OK'"
python - <<'PY'
import yaml
from pathlib import Path
yaml.safe_load(Path(".github/workflows/secret-scan.yml").read_text())
print("PyYAML parse OK")
PY
```

PowerShell using WSL:

```powershell
wsl
cd /mnt/c/Users/Demon/OneDrive/Documents/5
python3 -m pytest tests/test_secret_scan_workflow.py -q
```

Expected test result:

```text
42 passed
```

## 4. GitHub Actions Usage

The workflow name is:

```text
Authorized Secret Exposure Scan
```

It runs on:

- Manual trigger with `target_domain`.
- Daily schedule.
- Push.
- Pull request from the same repository.

### Manual Run With One Target

With GitHub CLI:

```bash
gh auth login
gh workflow run secret-scan.yml -f target_domain=example.com
```

URL target example:

```bash
gh workflow run secret-scan.yml -f target_domain=https://api.example.com
```

Multiple manual targets can be comma-separated or semicolon-separated:

```bash
gh workflow run secret-scan.yml -f target_domain='example.com,api.example.org,https://app.example.net'
```

### Optional Passive Dark Web / Source Intelligence

This workflow does not crawl Tor, marketplaces, credential shops, or illegal sources. The safe mode is ingestion-only: provide a repo-local export from a lawful intelligence provider, manual search, or approved OSINT source, and the workflow will scan it for scoped brand/domain mentions.

Create a local source file:

```bash
mkdir -p intel
cat > intel/darkweb-export.jsonl <<'EOF'
{"source":"lawful-provider-export","text":"example.com mention from approved source"}
EOF
git add intel/darkweb-export.jsonl
git commit -m "Add approved intelligence export"
git push
```

Run with passive ingestion enabled:

```bash
gh workflow run secret-scan.yml \
  -f target_domain='example.com,api.example.org' \
  -f darkweb_recon=true \
  -f darkweb_source_file='intel/darkweb-export.jsonl' \
  -f darkweb_terms='Example,example.com'
```

Notes:

- `darkweb_source_file` must be a relative file path inside this repository.
- `darkweb_terms` is optional; if omitted, the workflow uses scoped domains and root labels from `targets.txt` or `target_domain`.
- Reports redact emails, passwords, cookies, bearer values, token-like key/value pairs, and URL query values.
- Treat matches as leads only. Do not buy, trade, use, or validate leaked credentials. Prove impact only through owned or program-provided accounts.

GitHub web UI:

1. Open the repository on GitHub.
2. Go to **Actions**.
3. Select **Authorized Secret Exposure Scan**.
4. Click **Run workflow**.
5. Enter `target_domain`.
6. Start the run.

### Fallback Run With targets.txt

Leave the manual `target_domain` input empty. The workflow will read `targets.txt` from the repository root.

Create or update `targets.txt`:

```bash
cat > targets.txt <<'EOF'
example.com
*.example.org
https://api.example.net
EOF
git add targets.txt
git commit -m "Update authorized secret scan targets"
git push
```

The workflow normalizes:

- `*.example.org` to `example.org`.
- URLs to their host and seed URL.
- Exact hosts and simple wildcard patterns from `targets_excluded.txt` out of discovery and httpx inputs.
- Invalid lines into `scan-output/raw/skipped_targets.json`.

## 5. Watch And Download Runs

List recent runs:

```bash
gh run list --workflow secret-scan.yml --limit 10
```

Watch the newest run:

```bash
RUN_ID="$(gh run list --workflow secret-scan.yml --limit 1 --json databaseId --jq '.[0].databaseId')"
gh run watch "$RUN_ID"
```

Download artifacts from the newest run:

```bash
RUN_ID="$(gh run list --workflow secret-scan.yml --limit 1 --json databaseId --jq '.[0].databaseId')"
mkdir -p downloaded-scan
gh run download "$RUN_ID" -D downloaded-scan
find downloaded-scan -maxdepth 5 -type f | sort
```

If GitHub CLI is not available, use the GitHub web UI:

1. Open the workflow run.
2. Scroll to **Artifacts**.
3. Download `authorized-secret-scan-<run_id>`.
4. Extract the zip.

## 6. Review Output Files

The artifact directory contains `scan-output/`.

Most important files:

- `scan-output/good_findings.json` - structured high-quality findings.
- `scan-output/good_findings.txt` - human-readable review list.
- `scan-output/reports/top_real_bug_leads.tsv` - ranked manual-review leads from crawl, JS, API docs, CSP, mobile links, and cloud references.
- `scan-output/reports/noise_or_context_leads.tsv` - demoted context leads, including repeated fallback-shaped client config markers that are useful background but not strong top leads.
- `scan-output/reports/openapi_endpoint_leads.tsv` - scored endpoints parsed from public Swagger/OpenAPI docs, including specs resolved from Swagger UI/Redoc pages found by Nuclei or crawling.
- `scan-output/reports/openapi_lead_summary.json` - count summary for OpenAPI document resolution, parsing, and endpoint scoring.
- `scan-output/reports/darkweb_mentions.tsv` - redacted, scored mentions from the optional passive dark-web/source export ingestion stage.
- `scan-output/reports/darkweb_lead_summary.json` - count summary for optional passive intelligence ingestion.
- `scan-output/reports/route_candidates.txt` - route/API paths extracted from JavaScript, OpenAPI, and crawler output.
- `scan-output/reports/sourcemap_references.txt` - JavaScript sourcemap references for manual review.
- `scan-output/reports/cloud_asset_references.txt` - cloud storage/CDN URLs found in downloaded content.
- `scan-output/reports/bug_lead_summary.json` - counts for the ranked lead pipeline.
- `scan-output/reports/good_findings.json` - copy of structured findings.
- `scan-output/reports/good_findings.txt` - copy of human-readable findings.
- `scan-output/reports/run_manifest.json` - run metadata and counts.
- `scan-output/reports/artifact_sanitization.json` - upload redaction summary.
- `scan-output/scope_exclusions.txt` - normalized denylist used by the run.
- `scan-output/raw/excluded_hosts.json` - discovered hosts removed by the denylist.
- `scan-output/raw/excluded_httpx_inputs.json` - httpx inputs removed by the denylist.
- `scan-output/raw/excluded_live_urls.json` - redirected/final live URLs removed by the denylist.
- `scan-output/raw/nuclei-input.txt` - bounded URL list scanned by Nuclei.
- `scan-output/raw/nuclei-input-meta.json` - live URL count and Nuclei cap used by the run.
- `scan-output/raw/katana.jsonl` - bounded Katana crawl output.
- `scan-output/raw/crawled_urls.txt` - in-scope URLs extracted from Katana.
- `scan-output/raw/javascript_urls.txt` - in-scope JavaScript URLs selected for content mining.
- `scan-output/raw/api_doc_urls.txt` - in-scope API documentation URLs selected for content mining.
- `scan-output/raw/openapi-doc-candidates.txt` - Swagger/OpenAPI document URLs gathered from crawl, Nuclei findings, Swagger UI config, and common same-origin spec paths.
- `scan-output/raw/openapi-doc-fetch-log.json` - cached/fetched/skipped status for OpenAPI documents.
- `scan-output/raw/` - raw scanner outputs.
- `scan-output/logs/` - tool install/version/error logs.

Review summary:

```bash
cd downloaded-scan
find . -maxdepth 5 -type f | sort
jq '.summary' scan-output/good_findings.json
sed -n '1,160p' scan-output/good_findings.txt
jq '.counts' scan-output/reports/run_manifest.json
jq '.rate_limits' scan-output/reports/run_manifest.json
jq . scan-output/reports/bug_lead_summary.json
jq . scan-output/reports/openapi_lead_summary.json
jq . scan-output/reports/darkweb_lead_summary.json 2>/dev/null || true
column -t -s $'\t' scan-output/reports/top_real_bug_leads.tsv | sed -n '1,40p'
column -t -s $'\t' scan-output/reports/noise_or_context_leads.tsv | sed -n '1,40p'
column -t -s $'\t' scan-output/reports/openapi_endpoint_leads.tsv | sed -n '1,80p'
column -t -s $'\t' scan-output/reports/darkweb_mentions.tsv 2>/dev/null | sed -n '1,80p' || true
```

Review skipped or invalid targets:

```bash
jq . scan-output/raw/skipped_targets.json
```

Review scanner errors:

```bash
find scan-output/logs -type f -maxdepth 1 -print
sed -n '1,120p' scan-output/logs/tool-versions.txt
sed -n '1,120p' scan-output/logs/httpx.err 2>/dev/null || true
sed -n '1,120p' scan-output/logs/nuclei.err 2>/dev/null || true
sed -n '1,120p' scan-output/logs/gitleaks.err 2>/dev/null || true
```

## 7. Output Format

Example `good_findings.json` shape:

```json
{
  "generated_at": "2026-06-22T00:00:00+00:00",
  "target_source": "workflow_dispatch.target_domain",
  "summary": {
    "total_good_findings": 2,
    "by_tool": {
      "trufflehog": 1,
      "nuclei": 1
    },
    "by_type": {
      "verified_secret": 1,
      "nuclei_exposure": 1
    }
  },
  "findings": [
    {
      "id": "abc123",
      "tool": "trufflehog",
      "confidence": "verified",
      "type": "verified_secret",
      "target": "filesystem",
      "rule": "GitHub",
      "evidence": "redacted"
    }
  ]
}
```

`good_findings.txt` is the fast human review file. Start there, then open the JSON for exact fields.

## 8. Local Scanner Install For Manual One-Off Checks

The GitHub workflow installs tools automatically. Use this only if you also want local Kali/Ubuntu runs.

Ubuntu/Kali/WSL:

```bash
sudo apt-get update
sudo apt-get install -y git curl jq ca-certificates build-essential golang-go
mkdir -p "$HOME/go/bin"
grep -q 'HOME/go/bin' "$HOME/.bashrc" || echo 'export PATH="$HOME/go/bin:$PATH"' >> "$HOME/.bashrc"
export PATH="$HOME/go/bin:$PATH"

go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/ffuf/ffuf/v2@latest
go install github.com/trufflesecurity/trufflehog/v3@latest
go install github.com/gitleaks/gitleaks/v8@latest

subfinder -version
"$HOME/go/bin/httpx" -version
katana -version
nuclei -version
ffuf -V
trufflehog --version
gitleaks version
```

Windows PowerShell:

```powershell
winget install Git.Git
winget install GoLang.Go
winget install Python.Python.3.13
winget install jqlang.jq

$goBin = "$env:USERPROFILE\go\bin"
$env:Path = "$goBin;$env:Path"
[Environment]::SetEnvironmentVariable("Path", "$goBin;" + [Environment]::GetEnvironmentVariable("Path", "User"), "User")

go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/ffuf/ffuf/v2@latest
go install github.com/trufflesecurity/trufflehog/v3@latest
go install github.com/gitleaks/gitleaks/v8@latest
```

## 9. Manual Local Recon Commands

These commands mirror the main workflow stages for a single authorized domain. They are useful for debugging tool installs.

```bash
export TARGET_DOMAIN="example.com"
export OUT_DIR="scan-output-local/$(date +%Y%m%d-%H%M%S)"
export HTTPX_RATE_LIMIT="75"
export SUBFINDER_SCAN_TIMEOUT_SECONDS="180"
export KATANA_RATE_LIMIT="10"
export KATANA_DEPTH="1"
export KATANA_MAX_URLS="40"
export KATANA_MAX_OUTPUT_LINES="5000"
export KATANA_SCAN_TIMEOUT_SECONDS="180"
export NUCLEI_RATE_LIMIT="25"
export NUCLEI_MAX_TARGETS="75"
export NUCLEI_SCAN_TIMEOUT_SECONDS="1200"
export FFUF_RATE_LIMIT="20"
export FFUF_THREADS="10"
mkdir -p "$OUT_DIR/raw/ffuf" "$OUT_DIR/logs" "$OUT_DIR/wordlists"
printf '%s\n' "$TARGET_DOMAIN" > "$OUT_DIR/domains.txt"

timeout --kill-after=20s "${SUBFINDER_SCAN_TIMEOUT_SECONDS}s" subfinder -dL "$OUT_DIR/domains.txt" -all -silent -json -o "$OUT_DIR/raw/subfinder.jsonl" 2> "$OUT_DIR/logs/subfinder.err" || true
jq -r '.host? // .Host? // empty' "$OUT_DIR/raw/subfinder.jsonl" 2>/dev/null | sort -u > "$OUT_DIR/subdomains.txt"
cat "$OUT_DIR/domains.txt" "$OUT_DIR/subdomains.txt" | sed '/^$/d' | sort -u > "$OUT_DIR/all_hosts.txt"

"$HOME/go/bin/httpx" -l "$OUT_DIR/all_hosts.txt" -json -silent -follow-redirects -status-code -title -tech-detect -web-server -content-length -ip -cdn -rate "$HTTPX_RATE_LIMIT" -timeout 10 -retries 1 -o "$OUT_DIR/raw/httpx.jsonl" 2> "$OUT_DIR/logs/httpx.err" || true
jq -r '.url? // empty' "$OUT_DIR/raw/httpx.jsonl" 2>/dev/null | sort -u > "$OUT_DIR/live_urls.txt"

head -n "$KATANA_MAX_URLS" "$OUT_DIR/live_urls.txt" > "$OUT_DIR/raw/crawl-input.txt"
timeout --kill-after=20s "${KATANA_SCAN_TIMEOUT_SECONDS}s" katana -list "$OUT_DIR/raw/crawl-input.txt" -silent -jsonl -jc -d "$KATANA_DEPTH" -rl "$KATANA_RATE_LIMIT" -o "$OUT_DIR/raw/katana.jsonl" > /dev/null 2> "$OUT_DIR/logs/katana.err" || true
if [ -s "$OUT_DIR/raw/katana.jsonl" ]; then
  head -n "$KATANA_MAX_OUTPUT_LINES" "$OUT_DIR/raw/katana.jsonl" > "$OUT_DIR/raw/katana.trimmed.jsonl"
  mv "$OUT_DIR/raw/katana.trimmed.jsonl" "$OUT_DIR/raw/katana.jsonl"
fi
jq -r '.request.endpoint? // .url? // .endpoint? // empty' "$OUT_DIR/raw/katana.jsonl" 2>/dev/null | sort -u > "$OUT_DIR/raw/crawled_urls.txt"
grep -Ei '\.m?js($|\?)|/_next/static/|/_nuxt/' "$OUT_DIR/raw/crawled_urls.txt" > "$OUT_DIR/raw/javascript_urls.txt" || true
grep -Ei 'swagger|openapi|api-docs|/docs|/redoc' "$OUT_DIR/raw/crawled_urls.txt" > "$OUT_DIR/raw/api_doc_urls.txt" || true

cat > "$OUT_DIR/wordlists/sensitive-files.txt" <<'EOF'
.env
.env.local
.env.production
.git/config
config.json
appsettings.json
application.yml
docker-compose.yml
wp-config.php
backup.zip
backup.sql
database.sql
EOF

while IFS= read -r base_url; do
  [ -z "$base_url" ] && continue
  safe_name="$(printf '%s' "$base_url" | sed -E 's#^https?://##; s#[^A-Za-z0-9._-]+#_#g' | cut -c1-120)"
  ffuf -w "$OUT_DIR/wordlists/sensitive-files.txt:PATH" \
    -u "${base_url%/}/PATH" \
    -mc 200,204,301,302,307,308,401,403 \
    -rate "$FFUF_RATE_LIMIT" -t "$FFUF_THREADS" \
    -of json -o "$OUT_DIR/raw/ffuf/${safe_name}.json" \
    2>> "$OUT_DIR/logs/ffuf.err" || true
done < "$OUT_DIR/live_urls.txt"

sort -u "$OUT_DIR/live_urls.txt" | head -n "$NUCLEI_MAX_TARGETS" > "$OUT_DIR/raw/nuclei-input.txt"
timeout 180s nuclei -update-templates -silent 2>> "$OUT_DIR/logs/nuclei.err" || true
timeout "${NUCLEI_SCAN_TIMEOUT_SECONDS}s" nuclei -l "$OUT_DIR/raw/nuclei-input.txt" \
  -t "$HOME/nuclei-templates/http/exposures/" \
  -t "$HOME/nuclei-templates/http/secrets/" \
  -jsonl -silent -retries 1 -timeout 10 -rl "$NUCLEI_RATE_LIMIT" \
  -o "$OUT_DIR/raw/nuclei-secrets-exposures.jsonl" \
  2>> "$OUT_DIR/logs/nuclei.err" || true

trufflehog filesystem "$PWD" --only-verified --json --no-update > "$OUT_DIR/raw/trufflehog-filesystem.jsonl" 2> "$OUT_DIR/logs/trufflehog-filesystem.err" || true
trufflehog git "file://$PWD" --only-verified --json --no-update > "$OUT_DIR/raw/trufflehog-git.jsonl" 2> "$OUT_DIR/logs/trufflehog-git.err" || true

gitleaks dir "$PWD" --report-format json --report-path "$OUT_DIR/raw/gitleaks-dir.json" --redact=100 --exit-code 0 2>> "$OUT_DIR/logs/gitleaks.err" || true
gitleaks git "$PWD" --report-format json --report-path "$OUT_DIR/raw/gitleaks-git.json" --redact=100 --exit-code 0 2>> "$OUT_DIR/logs/gitleaks.err" || true

find "$OUT_DIR" -maxdepth 4 -type f | sort
```

For production-quality filtered `good_findings.json`, use the GitHub Actions workflow because its reporter and artifact sanitizer are built into the YAML.

## 10. Customize Rate Limits

Edit these values in `.github/workflows/secret-scan.yml`:

```yaml
OUT_DIR: scan-output
HTTPX_RATE_LIMIT: "75"
SUBFINDER_SCAN_TIMEOUT_SECONDS: "180"
KATANA_RATE_LIMIT: "10"
KATANA_DEPTH: "1"
KATANA_MAX_URLS: "40"
KATANA_MAX_OUTPUT_LINES: "5000"
KATANA_SCAN_TIMEOUT_SECONDS: "180"
NUCLEI_RATE_LIMIT: "25"
NUCLEI_MAX_TARGETS: "75"
NUCLEI_SCAN_TIMEOUT_SECONDS: "1200"
FFUF_RATE_LIMIT: "20"
FFUF_THREADS: "10"
JS_FETCH_MAX: "80"
OPENAPI_FETCH_MAX: "25"
OPENAPI_FETCH_TIMEOUT_SECONDS: "5"
TOP_LEADS_MAX: "75"
```

Lower the rate values if a program has strict rate limits. Lower `SUBFINDER_SCAN_TIMEOUT_SECONDS`, `KATANA_DEPTH`, `KATANA_MAX_URLS`, `KATANA_MAX_OUTPUT_LINES`, `KATANA_SCAN_TIMEOUT_SECONDS`, `OPENAPI_FETCH_MAX`, `NUCLEI_MAX_TARGETS`, or `NUCLEI_SCAN_TIMEOUT_SECONDS` if a broad target set is too slow.

## 11. Slack Notification

The Slack step is commented out by default.

Add the webhook secret:

```bash
gh secret set SLACK_WEBHOOK_URL --body 'https://hooks.slack.com/services/REDACTED/REDACTED/REDACTED'
```

Then uncomment the Slack step at the bottom of `.github/workflows/secret-scan.yml`.

Do not hardcode Slack webhooks in the workflow.

## 12. Subdomain Takeover Integration

Recommended add-on:

1. Keep the current workflow as the secret/exposure scan.
2. Add a second Nuclei step using takeover templates against `scan-output/live_urls.txt` or `scan-output/all_hosts.txt`.
3. Keep takeover output separate, for example `scan-output/raw/nuclei-takeovers.jsonl`.
4. Add only high-confidence takeover findings into reporting after manual validation.

Example command:

```bash
nuclei -l scan-output/live_urls.txt \
  -tags takeover,dangling \
  -jsonl -silent -retries 1 -timeout 10 -rl 15 \
  -o scan-output/raw/nuclei-takeovers.jsonl
```

Manual validation is important for takeover findings because false positives are common.

## 13. Troubleshooting

No targets found:

```bash
jq . scan-output/raw/skipped_targets.json
cat scan-output/raw/input_targets.txt
```

No live hosts:

```bash
cat scan-output/all_hosts.txt
sed -n '1,160p' scan-output/logs/httpx.err
```

No Nuclei results:

```bash
sed -n '1,160p' scan-output/logs/nuclei.err
find "$HOME/nuclei-templates/http" -maxdepth 2 -type d | sort | head
```

No TruffleHog results:

```bash
sed -n '1,160p' scan-output/logs/trufflehog-filesystem.err
sed -n '1,160p' scan-output/logs/trufflehog-git.err
```

Remember: TruffleHog runs with `--only-verified`, so no output can be normal.

## 14. Safe Operating Rules

- Scan only authorized domains and URLs.
- Keep the repository private if targets or findings are sensitive.
- Treat artifacts as sensitive even after redaction.
- Prefer lower rate limits for continuous monitoring.
- Manually validate findings before reporting.
- Do not publish raw scanner output without review.
