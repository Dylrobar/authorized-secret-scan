#!/usr/bin/env python3
"""Regression checks for the authorized secret scan GitHub Actions workflow.

These tests intentionally avoid live network scanning. They validate the
workflow structure and the embedded Python/Bash logic that prepares targets and
promotes high-quality findings.
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import subprocess
import tempfile


ROOT = pathlib.Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "secret-scan.yml"


def workflow_text() -> str:
    return WORKFLOW.read_text(encoding="utf-8")


def extract_run_scripts(tmpdir: pathlib.Path) -> list[pathlib.Path]:
    extractor = r'''
require 'yaml'
require 'fileutils'
data = YAML.load_file(ARGV[0])
steps = data.fetch('jobs').fetch('authorized-secret-scan').fetch('steps')
FileUtils.mkdir_p(ARGV[1])
count = 0
steps.each_with_index do |step, idx|
  next unless step['run']
  count += 1
  name = step['name'].to_s.gsub(/[^A-Za-z0-9_.-]+/, '_')[0,80]
  File.write(File.join(ARGV[1], "%02d_%s.sh" % [idx + 1, name]), step['run'])
end
puts count
'''
    result = subprocess.run(
        ["ruby", "-e", extractor, str(WORKFLOW), str(tmpdir)],
        text=True,
        capture_output=True,
        check=True,
    )
    assert int(result.stdout.strip()) >= 10
    return sorted(tmpdir.glob("*.sh"))


def find_script(scripts: list[pathlib.Path], name_part: str) -> pathlib.Path:
    matches = [path for path in scripts if name_part in path.name]
    assert matches, f"missing extracted script containing {name_part!r}"
    return matches[0]


def test_workflow_uploads_reports_not_fetched_response_bodies() -> None:
    text = workflow_text()
    assert "WEB_CONTENT_DIR" in text
    assert "${WEB_CONTENT_DIR}" in text
    assert "path: ${{ env.OUT_DIR }}/" in text
    assert "scan-output/content" not in text


def test_workflow_does_not_use_runner_context_in_job_env() -> None:
    text = workflow_text()
    assert "${{ runner.temp }}" not in text


def test_scanner_outputs_are_redacted_before_artifact_upload() -> None:
    text = workflow_text()
    assert "--redact=100" in text
    assert "RawV2" not in text
    assert "Raw\" " not in text
    assert "redact_trufflehog_jsonl" in text


def test_tool_install_commands_match_current_upstream_install_paths() -> None:
    text = workflow_text()
    assert "raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh" in text
    assert 'install_go_tool "gitleaks" "github.com/zricethezav/gitleaks/v8"' in text
    assert 'install_go_tool "trufflehog" "github.com/trufflesecurity/trufflehog/v3"' not in text
    assert "github.com/gitleaks/gitleaks/v8" not in text


def test_httpx_uses_supported_rate_limit_flag() -> None:
    text = workflow_text()
    assert '-rl "${HTTPX_RATE_LIMIT}"' in text
    assert '-rate "${HTTPX_RATE_LIMIT}"' not in text


def test_run_blocks_and_embedded_python_parse() -> None:
    with tempfile.TemporaryDirectory() as td:
        scripts = extract_run_scripts(pathlib.Path(td))
        for script in scripts:
            subprocess.run(["bash", "-n", str(script)], check=True)

        count = 0
        for script in scripts:
            lines = script.read_text(encoding="utf-8").splitlines()
            index = 0
            while index < len(lines):
                if re.search(r"python3\s+-\s+<<'PY'", lines[index]):
                    start = index + 1
                    end = start
                    while end < len(lines) and lines[end] != "PY":
                        end += 1
                    assert end < len(lines), f"missing PY terminator in {script}"
                    count += 1
                    py_file = pathlib.Path(td) / f"{script.stem}_{count}.py"
                    py_file.write_text("\n".join(lines[start:end]) + "\n", encoding="utf-8")
                    subprocess.run(["python3", "-m", "py_compile", str(py_file)], check=True)
                    index = end
                index += 1
        assert count >= 3


def test_trufflehog_output_is_sanitized_without_dropping_records() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        trufflehog_step = find_script(scripts, "TruffleHog_verified_secrets")

        bin_dir = work / "bin"
        bin_dir.mkdir()
        fake_trufflehog = bin_dir / "trufflehog"
        fake_trufflehog.write_text(
            "#!/usr/bin/env bash\n"
            "printf '%s\\n' '{\"Verified\":true,\"DetectorName\":\"GitHub\","
            "\"Raw\":\"ghp_real_secret\",\"RawV2\":\"ghp_real_secret_v2\","
            "\"Redacted\":\"ghp_********\"}'\n",
            encoding="utf-8",
        )
        fake_trufflehog.chmod(0o755)

        (work / "scan-output" / "raw").mkdir(parents=True)
        (work / "scan-output" / "logs").mkdir(parents=True)
        web_content = work / "web-content"
        web_content.mkdir()
        (web_content / "candidate.body").write_text("token=ghp_real_secret\n", encoding="utf-8")

        env = os.environ.copy()
        env.update(
            {
                "OUT_DIR": "scan-output",
                "GITHUB_WORKSPACE": str(work),
                "WEB_CONTENT_DIR": str(web_content),
                "PATH": f"{bin_dir}:{env['PATH']}",
            }
        )
        subprocess.run(["bash", str(trufflehog_step)], cwd=work, env=env, check=True)

        output = (work / "scan-output" / "raw" / "trufflehog-filesystem.jsonl").read_text(encoding="utf-8")
        assert "ghp_********" in output
        assert "ghp_real_secret" not in output
        assert output.strip(), "sanitizer must preserve sanitized records"


def test_httpx_step_skips_non_projectdiscovery_httpx_binary() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        httpx_step = find_script(scripts, "probe_live_hosts_with_httpx")

        out = work / "scan-output"
        (out / "raw").mkdir(parents=True)
        (out / "logs").mkdir(parents=True)
        (out / "all_hosts.txt").write_text("example.com\n", encoding="utf-8")
        (out / "seed_urls.txt").write_text("", encoding="utf-8")

        bin_dir = work / "bin"
        bin_dir.mkdir()
        fake_httpx = bin_dir / "httpx"
        marker = work / "wrong-httpx-called"
        fake_httpx.write_text(
            "#!/usr/bin/env bash\n"
            "if [[ \"$*\" == *\"-version\"* ]]; then echo 'httpx 0.28.0'; exit 0; fi\n"
            f"touch {marker}\n",
            encoding="utf-8",
        )
        fake_httpx.chmod(0o755)

        env = os.environ.copy()
        env.update(
            {
                "OUT_DIR": "scan-output",
                "HTTPX_RATE_LIMIT": "75",
                "HOME": str(work / "home"),
                "PATH": f"{bin_dir}:{env['PATH']}",
            }
        )
        subprocess.run(["bash", str(httpx_step)], cwd=work, env=env, check=True)
        assert not marker.exists(), "non-ProjectDiscovery httpx binary must not be used for probing"
        assert (out / "live_urls.txt").read_text(encoding="utf-8") == ""


def test_good_findings_sanitizes_query_values_and_writes_reports_copy() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        report = find_script(scripts, "Reporting_-_create_good_findings")

        raw = work / "scan-output" / "raw"
        ffuf = raw / "ffuf"
        ffuf.mkdir(parents=True, exist_ok=True)
        secret_url = "https://app.example.test/.env?token=supersecret&debug=true"
        (raw / "nuclei-secrets-exposures.jsonl").write_text(
            '{"template-id":"exposed-env","template-path":"/templates/http/exposures/files/env.yaml",'
            '"info":{"name":"Exposed env file","severity":"high","tags":["exposure","env"]},'
            f'"host":"{secret_url}","matched-at":"{secret_url}","matcher-name":"env"}}\n',
            encoding="utf-8",
        )
        (ffuf / "app.json").write_text(
            f'{{"results":[{{"url":"{secret_url}","status":200,"length":1234}}]}}',
            encoding="utf-8",
        )

        env = os.environ.copy()
        env.update(
            {
                "OUT_DIR": "scan-output",
                "TARGET_SOURCE": "test",
                "GITHUB_REPOSITORY": "local/test",
                "GITHUB_RUN_ID": "1",
            }
        )
        subprocess.run(["bash", str(report)], cwd=work, env=env, check=True)

        txt = (work / "scan-output" / "good_findings.txt").read_text(encoding="utf-8")
        good = json.loads((work / "scan-output" / "good_findings.json").read_text(encoding="utf-8"))
        assert "supersecret" not in txt
        assert "debug=true" not in txt
        assert "token=REDACTED" in txt
        assert (work / "scan-output" / "reports" / "good_findings.json").exists()
        assert (work / "scan-output" / "reports" / "good_findings.txt").exists()
        assert all("supersecret" not in json.dumps(item) for item in good["findings"])


def test_good_findings_sanitizes_url_values_inside_metadata_strings() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        report = find_script(scripts, "Reporting_-_create_good_findings")

        raw = work / "scan-output" / "raw"
        raw.mkdir(parents=True, exist_ok=True)
        (raw / "trufflehog-filesystem.jsonl").write_text(
            json.dumps(
                {
                    "Verified": True,
                    "DetectorName": "GitHub",
                    "SourceName": "filesystem",
                    "Redacted": "ghp_********",
                    "SourceMetadata": {
                        "Data": {
                            "Filesystem": {
                                "file": "https://app.example.test/config?token=buriedsecret&debug=true"
                            }
                        }
                    },
                }
            )
            + "\n",
            encoding="utf-8",
        )

        env = os.environ.copy()
        env.update(
            {
                "OUT_DIR": "scan-output",
                "TARGET_SOURCE": "test",
                "GITHUB_REPOSITORY": "local/test",
                "GITHUB_RUN_ID": "1",
            }
        )
        subprocess.run(["bash", str(report)], cwd=work, env=env, check=True)
        serialized = (work / "scan-output" / "good_findings.json").read_text(encoding="utf-8")
        assert "buriedsecret" not in serialized
        assert "debug=true" not in serialized
        assert "token=REDACTED" in serialized


def test_reporting_writes_operator_manifest_with_counts_and_paths() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        report = find_script(scripts, "Reporting_-_create_good_findings")

        out = work / "scan-output"
        raw = out / "raw"
        raw.mkdir(parents=True, exist_ok=True)
        (out / "domains.txt").write_text("example.com\napi.example.com\n", encoding="utf-8")
        (out / "all_hosts.txt").write_text("example.com\napi.example.com\nwww.example.com\n", encoding="utf-8")
        (out / "live_urls.txt").write_text("https://example.com\n", encoding="utf-8")
        (raw / "nuclei-secrets-exposures.jsonl").write_text("", encoding="utf-8")

        env = os.environ.copy()
        env.update(
            {
                "OUT_DIR": "scan-output",
                "TARGET_SOURCE": "targets.txt",
                "GITHUB_REPOSITORY": "local/test",
                "GITHUB_RUN_ID": "123",
                "GITHUB_SHA": "abc123",
                "HTTPX_RATE_LIMIT": "75",
                "NUCLEI_RATE_LIMIT": "25",
                "FFUF_RATE_LIMIT": "20",
                "FFUF_THREADS": "10",
            }
        )
        subprocess.run(["bash", str(report)], cwd=work, env=env, check=True)
        manifest_path = out / "reports" / "run_manifest.json"
        assert manifest_path.exists()
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert manifest["target_source"] == "targets.txt"
        assert manifest["counts"]["domains"] == 2
        assert manifest["counts"]["all_hosts"] == 3
        assert manifest["counts"]["live_urls"] == 1
        assert manifest["outputs"]["good_findings_json"] == "scan-output/good_findings.json"
        assert manifest["rate_limits"]["httpx"] == "75"


def test_uploaded_artifact_sanitizer_redacts_raw_url_query_values() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        sanitizer = find_script(scripts, "Sanitize_uploaded_artifacts")

        raw = work / "scan-output" / "raw"
        logs = work / "scan-output" / "logs"
        reports = work / "scan-output" / "reports"
        (raw / "ffuf").mkdir(parents=True)
        logs.mkdir(parents=True)
        reports.mkdir(parents=True)

        raw_url = "https://app.example.test/.env?token=rawsecret&debug=true"
        (raw / "nuclei-secrets-exposures.jsonl").write_text(
            json.dumps({"matched-at": raw_url, "info": {"name": "env", "severity": "high"}}) + "\n",
            encoding="utf-8",
        )
        (raw / "ffuf" / "app.json").write_text(
            json.dumps({"results": [{"url": raw_url, "status": 200}]}),
            encoding="utf-8",
        )
        (logs / "scanner.log").write_text(f"matched {raw_url}\n", encoding="utf-8")

        env = os.environ.copy()
        env["OUT_DIR"] = "scan-output"
        subprocess.run(["bash", str(sanitizer)], cwd=work, env=env, check=True)

        combined = "\n".join(path.read_text(encoding="utf-8") for path in (work / "scan-output").rglob("*") if path.is_file())
        assert "rawsecret" not in combined
        assert "debug=true" not in combined
        assert "token=REDACTED" in combined
        summary = json.loads((reports / "artifact_sanitization.json").read_text(encoding="utf-8"))
        assert summary["redacted_files"] >= 3


def test_uploaded_artifact_sanitizer_redacts_sensitive_header_values() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        sanitizer = find_script(scripts, "Sanitize_uploaded_artifacts")

        raw = work / "scan-output" / "raw"
        reports = work / "scan-output" / "reports"
        raw.mkdir(parents=True)
        reports.mkdir(parents=True)
        (raw / "response_fingerprints.json").write_text(
            json.dumps(
                [
                    {
                        "url": "https://app.example.test/config",
                        "headers": {
                            "set-cookie": "sessionid=supersecretcookie; Path=/; HttpOnly",
                            "authorization": "Bearer rawBearerToken123456",
                            ("x-" + "api" + "-key"): "redactme",
                        },
                    }
                ]
            ),
            encoding="utf-8",
        )

        env = os.environ.copy()
        env["OUT_DIR"] = "scan-output"
        subprocess.run(["bash", str(sanitizer)], cwd=work, env=env, check=True)

        sanitized = (raw / "response_fingerprints.json").read_text(encoding="utf-8")
        assert "supersecretcookie" not in sanitized
        assert "rawBearerToken123456" not in sanitized
        assert "redactme" not in sanitized
        assert "REDACTED" in sanitized


def test_reporting_suppresses_uniform_ffuf_forbidden_fingerprints() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        report = find_script(scripts, "Reporting_-_create_good_findings")

        raw = work / "scan-output" / "raw"
        ffuf = raw / "ffuf"
        ffuf.mkdir(parents=True, exist_ok=True)
        noisy_results = [
            {"url": f"https://app.example.test/{path}", "status": 403, "length": 13}
            for path in [".env", ".env.local", ".git/config", "backup.sql", "config.json"]
        ]
        auth_page_results = [
            {
                "url": f"https://auth.example.test/{path}",
                "status": 401,
                "length": 580 + index,
                "words": 43,
                "lines": 32,
            }
            for index, path in enumerate([".env", ".env.production", "db.sql", "dump.sql", "wp-config.php.bak"])
        ]
        (ffuf / "app.json").write_text(json.dumps({"results": noisy_results}), encoding="utf-8")
        (ffuf / "auth.json").write_text(json.dumps({"results": auth_page_results}), encoding="utf-8")
        (raw / "nuclei-secrets-exposures.jsonl").write_text("", encoding="utf-8")

        env = os.environ.copy()
        env.update(
            {
                "OUT_DIR": "scan-output",
                "TARGET_SOURCE": "test",
                "GITHUB_REPOSITORY": "local/test",
                "GITHUB_RUN_ID": "1",
            }
        )
        subprocess.run(["bash", str(report)], cwd=work, env=env, check=True)

        good = json.loads((work / "scan-output" / "good_findings.json").read_text(encoding="utf-8"))
        assert good["summary"]["total_good_findings"] == 0
        assert "No high-quality findings" in (work / "scan-output" / "good_findings.txt").read_text(encoding="utf-8")


def test_reporting_suppresses_uniform_ffuf_ok_fallback_fingerprints() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        report = find_script(scripts, "Reporting_-_create_good_findings")

        raw = work / "scan-output" / "raw"
        ffuf = raw / "ffuf"
        ffuf.mkdir(parents=True)
        noisy_results = [
            {
                "url": f"https://wallet.example.test/{path}",
                "status": 200,
                "length": 4444,
                "words": 855,
                "lines": 105,
            }
            for path in [".env.local", ".env.production", "backup.zip", "config.json", "database.sql"]
        ]
        unique_result = {
            "url": "https://wallet.example.test/.env",
            "status": 200,
            "length": 128,
            "words": 8,
            "lines": 4,
        }
        (ffuf / "wallet.json").write_text(json.dumps({"results": noisy_results + [unique_result]}), encoding="utf-8")
        (raw / "nuclei-secrets-exposures.jsonl").write_text("", encoding="utf-8")

        env = os.environ.copy()
        env.update(
            {
                "OUT_DIR": "scan-output",
                "TARGET_SOURCE": "test",
                "GITHUB_REPOSITORY": "local/test",
                "GITHUB_RUN_ID": "1",
            }
        )
        subprocess.run(["bash", str(report)], cwd=work, env=env, check=True)

        good = json.loads((work / "scan-output" / "good_findings.json").read_text(encoding="utf-8"))
        urls = [finding["url"] for finding in good["findings"]]
        assert urls == ["https://wallet.example.test/.env"]


def test_collect_candidate_responses_has_fingerprinting_and_followup_hooks() -> None:
    text = workflow_text()
    collect_step = text[text.index("Probing - collect small candidate responses for local secret scanners") :]
    collect_step = collect_step[: collect_step.index("Secret scanning - Nuclei secrets and exposures templates")]
    assert "response_fingerprints.json" in collect_step
    assert "relationship-followups.txt" in collect_step
    assert "__authorized_secret_scan_soft404_" in collect_step
    assert "/.well-known/assetlinks.json" in collect_step
    assert "/.well-known/apple-app-site-association" in collect_step


def test_relationship_followup_rules_stay_small_and_non_destructive() -> None:
    text = workflow_text()
    collect_step = text[text.index("Probing - collect small candidate responses for local secret scanners") :]
    collect_step = collect_step[: collect_step.index("Secret scanning - Nuclei secrets and exposures templates")]
    report_step = text[text.index("Reporting - create good_findings.json and good_findings.txt") :]
    report_step = report_step[: report_step.index("Reporting - add run summary")]

    assert '"package.json": [".npmrc", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", ".env", ".env.local", "webpack.config.js", "vite.config.js", "vite.config.ts", "next.config.js", "next.config.mjs"]' in collect_step
    assert '"docker-compose.yml": [".env", "docker.env", "secrets/", "credentials/", "config/"]' in collect_step
    assert '"firebase.json": [".firebaserc", "google-services.json", "GoogleService-Info.plist", "serviceAccountKey.json"]' in collect_step
    assert 're.search(r"swagger|openapi", url, re.I)' in text
    assert 'path_value.endswith("/.git/config")' in report_step
    assert '"git_exposure"' in report_step
    assert "git clone" not in collect_step
    assert "git-dumper" not in collect_step
    assert "git checkout" not in collect_step


def test_workflow_has_bounded_katana_crawling_and_js_outputs() -> None:
    text = workflow_text()
    assert 'install_go_tool "katana" "github.com/projectdiscovery/katana/cmd/katana"' in text
    assert "KATANA_DEPTH" in text
    assert "KATANA_MAX_URLS" in text
    assert "KATANA_MAX_OUTPUT_LINES" in text
    assert "KATANA_RATE_LIMIT" in text
    assert "KATANA_SCAN_TIMEOUT_SECONDS" in text
    assert "Discovery - crawl live URLs with Katana" in text

    crawl_step = text[text.index("Discovery - crawl live URLs with Katana") :]
    crawl_step = crawl_step[: crawl_step.index("Probing - discover sensitive files with ffuf")]
    assert "timeout-minutes: 6" in crawl_step
    assert "raw/katana.jsonl" in crawl_step
    assert "raw/crawled_urls.txt" in crawl_step
    assert "raw/javascript_urls.txt" in crawl_step
    assert "raw/api_doc_urls.txt" in crawl_step
    assert "scope_exclusions.txt" in crawl_step
    assert "-jc" in crawl_step
    assert "-d \"${KATANA_DEPTH}\"" in crawl_step
    assert "-rl \"${KATANA_RATE_LIMIT}\"" in crawl_step
    assert 'timeout --kill-after=20s "${KATANA_SCAN_TIMEOUT_SECONDS}s" katana' in crawl_step
    assert 'head -n "${KATANA_MAX_OUTPUT_LINES}" "${OUT_DIR}/raw/katana.jsonl"' in crawl_step
    assert "> /dev/null" in crawl_step


def test_subfinder_step_uses_hard_timeout() -> None:
    text = workflow_text()
    assert "SUBFINDER_SCAN_TIMEOUT_SECONDS" in text

    subfinder_step = text[text.index("Discovery - enumerate subdomains with Subfinder") :]
    subfinder_step = subfinder_step[: subfinder_step.index("Discovery - probe live hosts with httpx")]
    assert 'timeout --kill-after=20s "${SUBFINDER_SCAN_TIMEOUT_SECONDS}s" subfinder' in subfinder_step


def test_katana_parser_ignores_malformed_urls_and_keeps_valid_routes() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        crawl_step = find_script(scripts, "crawl_live_URLs_with_Katana")

        out = work / "scan-output"
        raw = out / "raw"
        logs = out / "logs"
        raw.mkdir(parents=True)
        logs.mkdir()
        (out / "domains.txt").write_text("a.exodus.io\nexodus.com\n", encoding="utf-8")
        (out / "scope_exclusions.txt").write_text("", encoding="utf-8")
        (out / "live_urls.txt").write_text("https://api.a.exodus.io\n", encoding="utf-8")

        bin_dir = work / "bin"
        bin_dir.mkdir()
        fake_katana = bin_dir / "katana"
        fake_katana.write_text(
            "#!/usr/bin/env bash\n"
            "out=''\n"
            "while [[ $# -gt 0 ]]; do\n"
            "  if [[ \"$1\" == '-o' ]]; then out=\"$2\"; shift 2; else shift; fi\n"
            "done\n"
            "cat > \"$out\" <<'EOF'\n"
            "{\"request\":{\"endpoint\":\"https://api.a.exodus.io/debug/settings/config\"},\"response\":{\"body\":\"broken https://[bad\"}}\n"
            "{\"request\":{\"endpoint\":\"https://docs.exodus.com/openapi.json\"}}\n"
            "EOF\n",
            encoding="utf-8",
        )
        fake_katana.chmod(0o755)

        env = os.environ.copy()
        env.update(
            {
                "OUT_DIR": "scan-output",
                "KATANA_DEPTH": "1",
                "KATANA_RATE_LIMIT": "10",
                "KATANA_MAX_URLS": "40",
                "KATANA_MAX_OUTPUT_LINES": "5000",
                "KATANA_SCAN_TIMEOUT_SECONDS": "30",
                "PATH": f"{bin_dir}:{env['PATH']}",
            }
        )
        subprocess.run(["bash", str(crawl_step)], cwd=work, env=env, check=True)

        crawled = (raw / "crawled_urls.txt").read_text(encoding="utf-8").splitlines()
        api_docs = (raw / "api_doc_urls.txt").read_text(encoding="utf-8").splitlines()
        assert "https://api.a.exodus.io/debug/settings/config" in crawled
        assert "https://docs.exodus.com/openapi.json" in api_docs


def test_secret_intelligence_step_mines_downloaded_content_and_headers() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        intel = find_script(scripts, "Secret_leak_intelligence")

        out = work / "scan-output"
        raw = out / "raw"
        raw.mkdir(parents=True, exist_ok=True)
        content = work / "web-content"
        content.mkdir()
        html_body = content / "app.html"
        html_body.write_text(
            "<html><body data-api-key='public-demo-key'><meta name='csrf-token' content='csrf-demo'>"
            "<script>window.__CONFIG__={apiUrl:'https://api.example.com'};"
            "window.__INITIAL_STATE__={}; window.env={};</script>"
            "<script id='__NEXT_DATA__' type='application/json'>{\"runtimeConfig\":{\"firebaseConfig\":"
            "{\"apiKey\":\"AIzaSyDemoSecretValue\",\"authDomain\":\"demo.firebaseapp.com\","
            "\"projectId\":\"demo-project\",\"storageBucket\":\"demo.appspot.com\","
            "\"databaseURL\":\"https://demo.firebaseio.com\"}}}</script></body></html>",
            encoding="utf-8",
        )
        js_body = content / "app.js"
        js_body.write_text(
            "localStorage.setItem('access_token', token); "
            "fetch('/api/private', {headers:{Authorization:'Bearer demo'}}); "
            "axios.get('https://staging.example.com/v1'); document.cookie='x=y';",
            encoding="utf-8",
        )
        assetlinks = content / "assetlinks.json"
        assetlinks.write_text(
            '[{"target":{"namespace":"android_app","package_name":"exodusmovement.exodus",'
            '"sha256_cert_fingerprints":["AA:BB"]},"relation":["delegate_permission/common.handle_all_urls"]}]',
            encoding="utf-8",
        )
        aasa = content / "apple-app-site-association"
        aasa.write_text('{"applinks":{"details":[{"appIDs":["ABCDE12345.com.exodus.wallet"],"components":["/m/*"]}]}}', encoding="utf-8")
        openapi = content / "openapi.json"
        openapi.write_text('{"openapi":"3.0.0","paths":{"/v1/wallet":{"get":{}},"/v1/session":{"post":{}}}}', encoding="utf-8")

        (raw / "collected_web_content.json").write_text(
            json.dumps(
                [
                    {
                        "url": "https://app.example.com/index.html",
                        "status": 200,
                        "path": str(html_body),
                        "headers": {"content-security-policy": "default-src 'self'; connect-src https://api.example.com https://staging.example.com; report-uri https://reports.example.com/csp"},
                    },
                    {"url": "https://app.example.com/_nuxt/app.js", "status": 200, "path": str(js_body), "headers": {}},
                    {"url": "https://app.example.com/.well-known/assetlinks.json", "status": 200, "path": str(assetlinks), "headers": {}},
                    {"url": "https://app.example.com/.well-known/apple-app-site-association", "status": 200, "path": str(aasa), "headers": {}},
                    {"url": "https://api.example.com/openapi.json", "status": 200, "path": str(openapi), "headers": {"content-type": "application/json"}},
                ]
            ),
            encoding="utf-8",
        )
        (out / "domains.txt").write_text("example.com\n", encoding="utf-8")
        (out / "scope_exclusions.txt").write_text("", encoding="utf-8")
        (raw / "httpx.jsonl").write_text('{"url":"https://app.example.com","header":{"Content-Security-Policy":"connect-src https://api.example.com"}}\n', encoding="utf-8")
        (raw / "nuclei-secrets-exposures.jsonl").write_text("", encoding="utf-8")

        env = os.environ.copy()
        env.update({"OUT_DIR": "scan-output", "WEB_CONTENT_DIR": str(content)})
        subprocess.run(["bash", str(intel)], cwd=work, env=env, check=True)

        assert "window.__CONFIG__" in (out / "reports" / "html_config_hits.txt").read_text(encoding="utf-8")
        assert "exodusmovement.exodus" in (out / "mobile" / "deeplinks.txt").read_text(encoding="utf-8")
        app_links = json.loads((out / "mobile" / "app_links.json").read_text(encoding="utf-8"))
        assert app_links["android_packages"] == ["exodusmovement.exodus"]
        firebase = json.loads((out / "cloud" / "firebase_configs.json").read_text(encoding="utf-8"))
        assert firebase[0]["projectId"] == "demo-project"
        assert firebase[0]["apiKey"].endswith("REDACTED")
        assert "Authorization" in (out / "js_analysis" / "secret_sinks.txt").read_text(encoding="utf-8")
        assert "/v1/wallet" in (out / "reports" / "api_endpoints.txt").read_text(encoding="utf-8")
        assert "staging.example.com" in (out / "reports" / "cloud_hostnames.txt").read_text(encoding="utf-8")
        assert "https://api.example.com" in (out / "reports" / "csp_candidate_targets.txt").read_text(encoding="utf-8")
        csp = json.loads((out / "reports" / "csp_headers.json").read_text(encoding="utf-8"))
        assert csp[0]["connect_src"] == ["https://api.example.com", "https://staging.example.com"]


def test_secret_intelligence_builds_ranked_real_bug_leads_from_js_and_openapi() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        intel = find_script(scripts, "Secret_leak_intelligence")

        out = work / "scan-output"
        raw = out / "raw"
        raw.mkdir(parents=True, exist_ok=True)
        content = work / "web-content"
        content.mkdir()

        js_body = content / "app.js"
        js_body.write_text(
            "fetch('/api/admin/users'); fetch('/graphql'); "
            "fetch('https://staging.example.com/v1/internal'); "
            "const bucket='https://storage.googleapis.com/example-public/config.json';\n"
            "//# sourceMappingURL=app.js.map\n",
            encoding="utf-8",
        )
        openapi = content / "openapi.json"
        openapi.write_text(
            json.dumps(
                {
                    "openapi": "3.0.0",
                    "paths": {
                        "/v1/admin/users": {"get": {}},
                        "/v1/export": {"post": {}},
                        "/v1/status": {"get": {}},
                    },
                }
            ),
            encoding="utf-8",
        )

        (raw / "collected_web_content.json").write_text(
            json.dumps(
                [
                    {
                        "url": "https://app.example.com/static/app.js",
                        "status": 200,
                        "path": str(js_body),
                        "headers": {"content-type": "application/javascript"},
                    },
                    {
                        "url": "https://api.example.com/openapi.json",
                        "status": 200,
                        "path": str(openapi),
                        "headers": {"content-type": "application/json"},
                    },
                ]
            ),
            encoding="utf-8",
        )
        (raw / "crawled_urls.txt").write_text(
            "\n".join(
                [
                    "https://app.example.com/admin",
                    "https://app.example.com/static/app.js",
                    "https://api.example.com/openapi.json",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (out / "domains.txt").write_text("example.com\n", encoding="utf-8")
        (out / "scope_exclusions.txt").write_text("", encoding="utf-8")
        (raw / "httpx.jsonl").write_text("", encoding="utf-8")
        (raw / "nuclei-secrets-exposures.jsonl").write_text("", encoding="utf-8")

        env = os.environ.copy()
        env.update({"OUT_DIR": "scan-output", "WEB_CONTENT_DIR": str(content)})
        subprocess.run(["bash", str(intel)], cwd=work, env=env, check=True)

        leads = (out / "reports" / "top_real_bug_leads.tsv").read_text(encoding="utf-8")
        assert leads.splitlines()[0] == "score\tcategory\turl\tlead\twhy\tmanual_check"
        assert "openapi_sensitive_endpoint" in leads
        assert "/v1/admin/users" in leads
        assert "js_route" in leads
        assert "/graphql" in leads
        assert "sourcemap_reference" in leads
        assert "cloud_storage_reference" in leads
        assert "https://storage.googleapis.com/example-public/config.json" in leads
        assert "/api/admin/users" in (out / "reports" / "route_candidates.txt").read_text(encoding="utf-8")
        assert "app.js.map" in (out / "reports" / "sourcemap_references.txt").read_text(encoding="utf-8")


def test_secret_intelligence_demotes_repeated_fallback_config_markers() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        intel = find_script(scripts, "Secret_leak_intelligence")

        out = work / "scan-output"
        raw = out / "raw"
        raw.mkdir(parents=True, exist_ok=True)
        content = work / "web-content"
        content.mkdir()

        fallback_body = "window.__APP_CONFIG__ = {apiBase: '/api'};\n"
        fallback_urls = [
            "https://wallet.example.com/.env.local",
            "https://wallet.example.com/.env.production",
            "https://wallet.example.com/config.json",
        ]
        collected = []
        fingerprints = []
        for index, url in enumerate(fallback_urls):
            body_path = content / f"fallback-{index}.txt"
            body_path.write_text(fallback_body, encoding="utf-8")
            collected.append({"url": url, "status": 200, "path": str(body_path), "headers": {"content-type": "text/html"}})
            fingerprints.append({"url": url, "status": 200, "sha256": "same-fallback", "duplicate_count": len(fallback_urls), "soft_404": True})

        js_body = content / "app.js"
        js_body.write_text("fetch('/api/admin/users');\n", encoding="utf-8")
        collected.append(
            {
                "url": "https://wallet.example.com/static/app.js",
                "status": 200,
                "path": str(js_body),
                "headers": {"content-type": "application/javascript"},
            }
        )
        fingerprints.append({"url": "https://wallet.example.com/static/app.js", "status": 200, "sha256": "unique-js", "duplicate_count": 1, "soft_404": False})

        (raw / "collected_web_content.json").write_text(json.dumps(collected), encoding="utf-8")
        (raw / "response_fingerprints.json").write_text(json.dumps(fingerprints), encoding="utf-8")
        (out / "domains.txt").write_text("example.com\n", encoding="utf-8")
        (out / "scope_exclusions.txt").write_text("", encoding="utf-8")
        (raw / "httpx.jsonl").write_text("", encoding="utf-8")
        (raw / "nuclei-secrets-exposures.jsonl").write_text("", encoding="utf-8")

        env = os.environ.copy()
        env.update({"OUT_DIR": "scan-output", "WEB_CONTENT_DIR": str(content)})
        subprocess.run(["bash", str(intel)], cwd=work, env=env, check=True)

        leads = (out / "reports" / "top_real_bug_leads.tsv").read_text(encoding="utf-8")
        noise = (out / "reports" / "noise_or_context_leads.tsv").read_text(encoding="utf-8")
        assert "/api/admin/users" in leads
        assert "client_config_marker" not in leads
        assert "https://wallet.example.com/.env.local" in noise
        assert "https://wallet.example.com/.env.production" in noise
        assert "client_config_marker" in noise


def test_workflow_has_passive_darkweb_intelligence_inputs_without_tor_crawling() -> None:
    text = workflow_text()
    assert "darkweb_recon" in text
    assert "darkweb_source_file" in text
    assert "darkweb_terms" in text
    assert "Intelligence - passive dark web source ingestion" in text
    assert "DARKWEB_SOURCE_FILE" in text
    assert "darkweb_mentions.tsv" in text
    assert "darkweb_lead_summary.json" in text

    darkweb_step = text[text.index("Intelligence - passive dark web source ingestion") :]
    darkweb_step = darkweb_step[: darkweb_step.index("Secret scanning - Nuclei secrets and exposures templates")]
    blocked_live_crawlers = ["apt-get install tor", "torsocks", "proxychains", "torify", "socks5h://"]
    for marker in blocked_live_crawlers:
        assert marker not in darkweb_step


def test_passive_darkweb_intelligence_ingests_local_source_and_sanitizes() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        darkweb = find_script(scripts, "passive_dark_web_source_ingestion")

        out = work / "scan-output"
        reports = out / "reports"
        raw = out / "raw"
        reports.mkdir(parents=True)
        raw.mkdir(parents=True)
        (out / "domains.txt").write_text("syfe.com\napi.syfe.com\n", encoding="utf-8")
        (out / "scope_exclusions.txt").write_text("", encoding="utf-8")
        (reports / "top_real_bug_leads.tsv").write_text(
            "score\tcategory\turl\tlead\twhy\tmanual_check\n"
            "76\tjs_route\thttps://api.syfe.com/app.js\t/api/admin\tExisting lead\tReview auth\n",
            encoding="utf-8",
        )
        source = work / "darkweb-export.jsonl"
        source.write_text(
            "\n".join(
                [
                    json.dumps(
                        {
                            "source": "lawful-provider-export",
                            "text": (
                                "Syfe.com admin panel credential combo for alice@syfe.com "
                                "password=SuperSecret123 session=CookieValue123"
                            ),
                            "url": "https://provider.example/report?token=rawtoken",
                        }
                    ),
                    json.dumps({"source": "lawful-provider-export", "text": "random unrelated line"}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        env = os.environ.copy()
        env.update(
            {
                "OUT_DIR": "scan-output",
                "DARKWEB_RECON": "true",
                "DARKWEB_SOURCE_FILE": "darkweb-export.jsonl",
                "DARKWEB_TERMS": "Syfe,syfe.com",
                "TOP_LEADS_MAX": "75",
            }
        )
        subprocess.run(["bash", str(darkweb)], cwd=work, env=env, check=True)

        mentions = (reports / "darkweb_mentions.tsv").read_text(encoding="utf-8")
        assert mentions.splitlines()[0] == "score\tcategory\tsource\tterm\tindicator\tcontext_sha256_12\tredacted_context\tmanual_check"
        assert "darkweb_credential_context" in mentions
        assert "syfe.com" in mentions
        assert "alice@syfe.com" not in mentions
        assert "SuperSecret123" not in mentions
        assert "CookieValue123" not in mentions
        assert "rawtoken" not in mentions
        assert "email_sha256_12:" in mentions
        assert "password=REDACTED" in mentions
        assert "session=REDACTED" in mentions

        top_leads = (reports / "top_real_bug_leads.tsv").read_text(encoding="utf-8")
        assert "js_route" in top_leads
        assert "darkweb_credential_context" in top_leads
        assert "SuperSecret123" not in top_leads
        summary = json.loads((reports / "darkweb_lead_summary.json").read_text(encoding="utf-8"))
        assert summary["enabled"] is True
        assert summary["records_scanned"] == 2
        assert summary["mentions"] >= 1
        assert summary["source_file"] == "darkweb-export.jsonl"


def test_api_intelligence_scores_nuclei_discovered_swagger_paths() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        api_intel = find_script(scripts, "API_intelligence")

        out = work / "scan-output"
        raw = out / "raw"
        reports = out / "reports"
        raw.mkdir(parents=True, exist_ok=True)
        reports.mkdir(parents=True, exist_ok=True)
        content = work / "web-content"
        content.mkdir()

        openapi_url = "https://api.example.com/openapi.json"
        openapi_body = content / "openapi.json"
        openapi_body.write_text(
            json.dumps(
                {
                    "openapi": "3.0.0",
                    "paths": {
                        "/admin/users": {"get": {}},
                        "/internal/health": {"get": {}},
                        "/upload/avatar": {"post": {}},
                        "/export/report": {"post": {}},
                        "/session/refresh": {"post": {}},
                        "/wallet/transfer": {"post": {}},
                        "/user/profile": {"get": {}},
                        "/debug/config": {"get": {}},
                        "/graphql": {"post": {}},
                        "/status": {"get": {}},
                    },
                }
            ),
            encoding="utf-8",
        )
        (raw / "nuclei-secrets-exposures.jsonl").write_text(
            json.dumps(
                {
                    "template-id": "swagger-api",
                    "template-path": "/templates/http/exposures/apis/swagger-api.yaml",
                    "info": {"name": "Public Swagger API - Detect", "severity": "info", "tags": ["swagger", "exposure"]},
                    "host": openapi_url,
                    "matched-at": openapi_url,
                }
            )
            + "\n",
            encoding="utf-8",
        )
        (raw / "collected_web_content.json").write_text(
            json.dumps([{"url": openapi_url, "status": 200, "path": str(openapi_body), "headers": {"content-type": "application/json"}}]),
            encoding="utf-8",
        )
        (out / "domains.txt").write_text("example.com\n", encoding="utf-8")
        (out / "scope_exclusions.txt").write_text("", encoding="utf-8")
        (reports / "top_real_bug_leads.tsv").write_text("score\tcategory\turl\tlead\twhy\tmanual_check\n", encoding="utf-8")

        env = os.environ.copy()
        env.update({"OUT_DIR": "scan-output", "WEB_CONTENT_DIR": str(content)})
        subprocess.run(["bash", str(api_intel)], cwd=work, env=env, check=True)

        leads = (reports / "openapi_endpoint_leads.tsv").read_text(encoding="utf-8")
        assert leads.splitlines()[0] == "score\tcategory\turl\tlead\tmethods\twhy\tmanual_check"
        for marker in [
            "/admin/users",
            "/internal/health",
            "/upload/avatar",
            "/export/report",
            "/session/refresh",
            "/wallet/transfer",
            "/user/profile",
            "/debug/config",
            "/graphql",
        ]:
            assert marker in leads
        assert "\topenapi_sensitive_endpoint\t" in leads
        assert "\topenapi_graphql_endpoint\t" in leads
        assert "/status" in leads
        assert "openapi_endpoint_inventory" in leads

        top_leads = (reports / "top_real_bug_leads.tsv").read_text(encoding="utf-8")
        assert "/graphql" in top_leads
        assert "/debug/config" in top_leads
        summary = json.loads((reports / "openapi_lead_summary.json").read_text(encoding="utf-8"))
        assert summary["openapi_documents_parsed"] == 1
        assert summary["openapi_paths_scored"] == 10


def test_api_intelligence_resolves_swagger_ui_config_to_openapi_json() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        api_intel = find_script(scripts, "API_intelligence")

        out = work / "scan-output"
        raw = out / "raw"
        reports = out / "reports"
        raw.mkdir(parents=True, exist_ok=True)
        reports.mkdir(parents=True, exist_ok=True)
        content = work / "web-content"
        content.mkdir()

        docs_url = "https://assets.example.com/docs"
        config_url = "https://assets.example.com/swagger-config"
        spec_url = "https://assets.example.com/openapi.json"

        docs_body = content / "docs.html"
        docs_body.write_text(
            """
            <html><body>
            <script>
            window.ui = SwaggerUIBundle({ configUrl: "/swagger-config" });
            window.bad = SwaggerUIBundle({ url: "https://[bad" });
            </script>
            </body></html>
            """,
            encoding="utf-8",
        )
        config_body = content / "swagger-config.json"
        config_body.write_text(json.dumps({"urls": [{"name": "v1", "url": "/openapi.json"}]}), encoding="utf-8")
        spec_body = content / "openapi.json"
        spec_body.write_text(
            json.dumps(
                {
                    "openapi": "3.0.0",
                    "paths": {
                        "/admin/audit/export": {"post": {}},
                        "/status": {"get": {}},
                    },
                }
            ),
            encoding="utf-8",
        )

        (raw / "nuclei-secrets-exposures.jsonl").write_text(
            json.dumps(
                {
                    "template-id": "swagger-api",
                    "template-path": "/templates/http/exposures/apis/swagger-api.yaml",
                    "info": {"name": "Public Swagger API - Detect", "severity": "info", "tags": ["swagger", "exposure"]},
                    "host": docs_url,
                    "matched-at": docs_url,
                }
            )
            + "\n",
            encoding="utf-8",
        )
        (raw / "collected_web_content.json").write_text(
            json.dumps(
                [
                    {"url": docs_url, "status": 200, "path": str(docs_body), "headers": {"content-type": "text/html"}},
                    {"url": config_url, "status": 200, "path": str(config_body), "headers": {"content-type": "application/json"}},
                    {"url": spec_url, "status": 200, "path": str(spec_body), "headers": {"content-type": "application/json"}},
                ]
            ),
            encoding="utf-8",
        )
        (out / "domains.txt").write_text("example.com\n", encoding="utf-8")
        (out / "scope_exclusions.txt").write_text("", encoding="utf-8")
        (reports / "top_real_bug_leads.tsv").write_text("score\tcategory\turl\tlead\twhy\tmanual_check\n", encoding="utf-8")

        env = os.environ.copy()
        env.update({"OUT_DIR": "scan-output", "WEB_CONTENT_DIR": str(content)})
        subprocess.run(["bash", str(api_intel)], cwd=work, env=env, check=True)

        candidates = (raw / "openapi-doc-candidates.txt").read_text(encoding="utf-8")
        leads = (reports / "openapi_endpoint_leads.tsv").read_text(encoding="utf-8")
        summary = json.loads((reports / "openapi_lead_summary.json").read_text(encoding="utf-8"))
        assert config_url in candidates
        assert spec_url in candidates
        assert "/admin/audit/export" in leads
        assert summary["openapi_documents_parsed"] == 1
        assert summary["openapi_paths_scored"] == 2


def test_reporting_suppresses_fingerprinted_soft404_and_builds_proof_packages() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        report = find_script(scripts, "Reporting_-_create_good_findings")

        raw = work / "scan-output" / "raw"
        ffuf = raw / "ffuf"
        ffuf.mkdir(parents=True, exist_ok=True)
        (ffuf / "status.json").write_text(
            json.dumps(
                {
                    "results": [
                        {"url": "https://status.exchange.exodus.io/.env", "status": 200, "length": 991, "words": 22, "lines": 6},
                        {"url": "https://status.exchange.exodus.io/.git/config", "status": 200, "length": 991, "words": 22, "lines": 6},
                    ]
                }
            ),
            encoding="utf-8",
        )
        (raw / "response_fingerprints.json").write_text(
            json.dumps(
                [
                    {"url": "https://status.exchange.exodus.io/.env", "sha256": "same", "soft_404": True, "duplicate_count": 2},
                    {"url": "https://status.exchange.exodus.io/.git/config", "sha256": "same", "soft_404": True, "duplicate_count": 2},
                ]
            ),
            encoding="utf-8",
        )
        (raw / "nuclei-secrets-exposures.jsonl").write_text(
            '{"template-id":"exposed-openapi","template-path":"/templates/http/exposures/swagger.yaml",'
            '"info":{"name":"Public Swagger API - Detect","severity":"medium","tags":["exposure","swagger"]},'
            '"host":"https://api.example.com/openapi.json","matched-at":"https://api.example.com/openapi.json",'
            '"matcher-name":"swagger"}\n',
            encoding="utf-8",
        )

        env = os.environ.copy()
        env.update(
            {
                "OUT_DIR": "scan-output",
                "TARGET_SOURCE": "test",
                "GITHUB_REPOSITORY": "local/test",
                "GITHUB_RUN_ID": "1",
            }
        )
        subprocess.run(["bash", str(report)], cwd=work, env=env, check=True)

        good = json.loads((work / "scan-output" / "good_findings.json").read_text(encoding="utf-8"))
        assert good["summary"]["by_tool"] == {"nuclei": 1}
        proof_dirs = list((work / "scan-output" / "reports" / "proof_packages").glob("*"))
        assert len(proof_dirs) == 1
        proof = proof_dirs[0]
        assert (proof / "evidence.md").exists()
        assert (proof / "redacted_context.txt").exists()
        assert (proof / "headers.txt").exists()
        assert (proof / "source_url.txt").read_text(encoding="utf-8").strip() == "https://api.example.com/openapi.json"


def test_reporting_applies_quoted_suppression_regex_rules() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        report = find_script(scripts, "Reporting_-_create_good_findings")

        config_dir = work / "config"
        config_dir.mkdir()
        (config_dir / "suppressions.yml").write_text(
            "\n".join(
                [
                    "suppressions:",
                    "  - host: status.exchange.exodus.io",
                    '    path_regex: "^/(\\\\.env|\\\\.git/|config|wp-config)"',
                    "    detector: ffuf",
                    "    action: suppress",
                    "    reason: quoted regex should behave like YAML",
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        raw = work / "scan-output" / "raw"
        ffuf = raw / "ffuf"
        ffuf.mkdir(parents=True, exist_ok=True)
        (ffuf / "suppressions.json").write_text(
            json.dumps(
                {
                    "results": [
                        {"url": "https://status.exchange.exodus.io/.env", "status": 200, "length": 991, "words": 22, "lines": 6},
                        {"url": "https://status.exchange.exodus.io/.git/config", "status": 200, "length": 991, "words": 22, "lines": 6},
                        {"url": "https://api.example.com/.env", "status": 200, "length": 128, "words": 8, "lines": 4},
                    ]
                }
            ),
            encoding="utf-8",
        )

        env = os.environ.copy()
        env.update(
            {
                "OUT_DIR": "scan-output",
                "TARGET_SOURCE": "test",
                "GITHUB_REPOSITORY": "local/test",
                "GITHUB_RUN_ID": "1",
            }
        )
        subprocess.run(["bash", str(report)], cwd=work, env=env, check=True)

        good = json.loads((work / "scan-output" / "good_findings.json").read_text(encoding="utf-8"))
        urls = [finding["url"] for finding in good["findings"]]
        assert urls == ["https://api.example.com/.env"]


def test_reporting_skips_gitleaks_hits_from_generated_scan_output() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        report = find_script(scripts, "Reporting_-_create_good_findings")

        raw = work / "scan-output" / "raw"
        raw.mkdir(parents=True, exist_ok=True)
        (raw / "gitleaks-dir.json").write_text(
            json.dumps(
                [
                    {
                        "RuleID": "generic-api-key",
                        "Description": "Generated artifact self-hit",
                        "File": "/home/runner/work/repo/repo/scan-output/reports/csp_headers.json",
                        "StartLine": 15,
                    },
                    {
                        "RuleID": "generic-api-key",
                        "Description": "Source file lead",
                        "File": "src/app.js",
                        "StartLine": 7,
                    },
                ]
            ),
            encoding="utf-8",
        )

        env = os.environ.copy()
        env.update(
            {
                "OUT_DIR": "scan-output",
                "TARGET_SOURCE": "test",
                "GITHUB_REPOSITORY": "local/test",
                "GITHUB_RUN_ID": "1",
            }
        )
        subprocess.run(["bash", str(report)], cwd=work, env=env, check=True)

        good = json.loads((work / "scan-output" / "good_findings.json").read_text(encoding="utf-8"))
        assert good["summary"]["by_tool"] == {"gitleaks": 1}
        assert good["findings"][0]["file"] == "src/app.js:7"
        assert good["findings"][0]["target"] == "src/app.js"
        assert "csp_headers.json" not in json.dumps(good)


def test_target_normalization_and_reporting_smoke() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        prepare = find_script(scripts, "Prepare_authorized_target_list")
        report = find_script(scripts, "Reporting_-_create_good_findings")

        (work / "targets.txt").write_text(
            "# authorized targets\n*.Example.com\nhttps://api.example.org:8443/login\nnot a target\n",
            encoding="utf-8",
        )
        env = os.environ.copy()
        env.update(
            {
                "OUT_DIR": "scan-output",
                "MANUAL_TARGET": "",
                "TARGET_ORDER_INPUT": "file",
                "GITHUB_OUTPUT": str(work / "github-output"),
            }
        )
        subprocess.run(["bash", str(prepare)], cwd=work, env=env, check=True)
        assert (work / "scan-output" / "domains.txt").read_text(encoding="utf-8").splitlines() == [
            "example.com",
            "api.example.org",
        ]

        raw = work / "scan-output" / "raw"
        ffuf = raw / "ffuf"
        ffuf.mkdir(parents=True, exist_ok=True)
        (raw / "trufflehog-filesystem.jsonl").write_text(
            '{"Verified":true,"DetectorName":"GitHub","SourceName":"filesystem",'
            '"Redacted":"ghp_********","SourceMetadata":{"Data":{"Filesystem":{"file":"demo.env"}}}}\n',
            encoding="utf-8",
        )
        (raw / "gitleaks-dir.json").write_text(
            '[{"RuleID":"generic-api-key","Description":"Generic API Key","File":"demo.env","StartLine":3}]',
            encoding="utf-8",
        )
        (raw / "nuclei-secrets-exposures.jsonl").write_text(
            '{"template-id":"exposed-env","template-path":"/templates/http/exposures/files/env.yaml",'
            '"info":{"name":"Exposed env file","severity":"high","tags":["exposure","env"]},'
            '"host":"https://app.example.test","matched-at":"https://app.example.test/.env",'
            '"matcher-name":"env"}\n',
            encoding="utf-8",
        )
        (ffuf / "app.json").write_text(
            '{"results":[{"url":"https://app.example.test/.env","status":200,"length":1234},'
            '{"url":"https://app.example.test/favicon.ico","status":200,"length":123}]}',
            encoding="utf-8",
        )
        env.update(
            {
                "TARGET_SOURCE": "test",
                "GITHUB_REPOSITORY": "local/test",
                "GITHUB_RUN_ID": "1",
            }
        )
        subprocess.run(["bash", str(report)], cwd=work, env=env, check=True)
        good = json.loads((work / "scan-output" / "good_findings.json").read_text(encoding="utf-8"))
        assert good["summary"]["total_good_findings"] == 4
        assert good["summary"]["by_tool"] == {
            "ffuf": 1,
            "gitleaks": 1,
            "nuclei": 1,
            "trufflehog": 1,
        }


def test_prepare_targets_honors_custom_out_dir() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        prepare = find_script(scripts, "Prepare_authorized_target_list")

        (work / "targets.txt").write_text("https://Example.com/login\n", encoding="utf-8")
        env = os.environ.copy()
        env.update(
            {
                "OUT_DIR": "custom-output",
                "MANUAL_TARGET": "",
                "GITHUB_OUTPUT": str(work / "github-output"),
            }
        )
        subprocess.run(["bash", str(prepare)], cwd=work, env=env, check=True)

        assert (work / "custom-output" / "domains.txt").read_text(encoding="utf-8") == "example.com\n"
        assert not (work / "scan-output" / "domains.txt").exists()


def test_prepare_targets_reads_custom_target_file_and_slices_batches() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        prepare = find_script(scripts, "Prepare_authorized_target_list")

        (work / "ranked-targets.txt").write_text(
            "\n".join(f"target-{index:02d}.example.com" for index in range(1, 31)) + "\n",
            encoding="utf-8",
        )
        env = os.environ.copy()
        env.update(
            {
                "OUT_DIR": "scan-output",
                "MANUAL_TARGET": "",
                "TARGET_FILE_INPUT": "ranked-targets.txt",
                "BATCH_SIZE_INPUT": "25",
                "BATCH_NUMBER_INPUT": "2",
                "GITHUB_OUTPUT": str(work / "github-output"),
            }
        )
        subprocess.run(["bash", str(prepare)], cwd=work, env=env, check=True)

        assert (work / "scan-output" / "domains.txt").read_text(encoding="utf-8").splitlines() == [
            "target-26.example.com",
            "target-27.example.com",
            "target-28.example.com",
            "target-29.example.com",
            "target-30.example.com",
        ]
        batch = json.loads((work / "scan-output" / "raw" / "target_batch.json").read_text(encoding="utf-8"))
        assert batch["target_file"] == "ranked-targets.txt"
        assert batch["batch_size"] == 25
        assert batch["batch_number"] == 2
        assert batch["valid_targets_total"] == 30
        assert batch["selected_targets"] == 5


def test_prepare_targets_ranks_high_value_targets_before_batching() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        prepare = find_script(scripts, "Prepare_authorized_target_list")

        (work / "targets.txt").write_text(
            "\n".join(
                [
                    "static.example.com",
                    "cdn.example.com",
                    "payments.example.com",
                    "admin.example.com",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        env = os.environ.copy()
        env.update(
            {
                "OUT_DIR": "scan-output",
                "MANUAL_TARGET": "",
                "TARGET_FILE_INPUT": "targets.txt",
                "TARGET_ORDER_INPUT": "ranked",
                "BATCH_SIZE_INPUT": "2",
                "BATCH_NUMBER_INPUT": "1",
                "GITHUB_OUTPUT": str(work / "github-output"),
            }
        )
        subprocess.run(["bash", str(prepare)], cwd=work, env=env, check=True)

        assert (work / "scan-output" / "domains.txt").read_text(encoding="utf-8").splitlines() == [
            "payments.example.com",
            "admin.example.com",
        ]
        batch = json.loads((work / "scan-output" / "raw" / "target_batch.json").read_text(encoding="utf-8"))
        assert batch["target_order"] == "ranked"


def test_discovery_and_httpx_inputs_honor_scope_exclusions() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        prepare = find_script(scripts, "Prepare_authorized_target_list")
        subfinder_step = find_script(scripts, "enumerate_subdomains")
        httpx_step = find_script(scripts, "probe_live_hosts")

        (work / "targets.txt").write_text("*.exodus.com\n", encoding="utf-8")
        (work / "targets_excluded.txt").write_text(
            "support.exodus.com\nget.exodus.*\n*.blocked.example\n",
            encoding="utf-8",
        )
        env = os.environ.copy()
        env.update(
            {
                "OUT_DIR": "scan-output",
                "MANUAL_TARGET": "",
                "TARGET_FILE_INPUT": "targets.txt",
                "TARGET_ORDER_INPUT": "file",
                "GITHUB_OUTPUT": str(work / "github-output"),
            }
        )
        subprocess.run(["bash", str(prepare)], cwd=work, env=env, check=True)

        bin_dir = work / "bin"
        bin_dir.mkdir()
        fake_subfinder = bin_dir / "subfinder"
        fake_subfinder.write_text(
            "#!/usr/bin/env bash\n"
            "out=''\n"
            "while [[ $# -gt 0 ]]; do\n"
            "  if [[ \"$1\" == '-o' ]]; then out=\"$2\"; shift 2; else shift; fi\n"
            "done\n"
            "cat > \"$out\" <<'EOF'\n"
            "{\"host\":\"app.exodus.com\"}\n"
            "{\"host\":\"support.exodus.com\"}\n"
            "{\"host\":\"get.exodus.com\"}\n"
            "{\"host\":\"api.blocked.example\"}\n"
            "EOF\n",
            encoding="utf-8",
        )
        fake_subfinder.chmod(0o755)
        env.update({"PATH": f"{bin_dir}:{env['PATH']}"})
        subprocess.run(["bash", str(subfinder_step)], cwd=work, env=env, check=True)

        all_hosts = (work / "scan-output" / "all_hosts.txt").read_text(encoding="utf-8").splitlines()
        assert all_hosts == ["app.exodus.com", "exodus.com"]
        excluded = json.loads((work / "scan-output" / "raw" / "excluded_hosts.json").read_text(encoding="utf-8"))
        assert {item["host"] for item in excluded} == {
            "api.blocked.example",
            "get.exodus.com",
            "support.exodus.com",
        }

        fake_httpx = bin_dir / "httpx"
        fake_httpx.write_text(
            "#!/usr/bin/env bash\n"
            "if [[ \"$*\" == *\"-version\"* ]]; then echo 'httpx 0.28.0'; exit 0; fi\n"
            "exit 1\n",
            encoding="utf-8",
        )
        fake_httpx.chmod(0o755)
        (work / "scan-output" / "seed_urls.txt").write_text(
            "https://support.exodus.com\nhttps://app.exodus.com\n",
            encoding="utf-8",
        )
        subprocess.run(["bash", str(httpx_step)], cwd=work, env=env, check=True)

        httpx_input = (work / "scan-output" / "httpx-input.txt").read_text(encoding="utf-8").splitlines()
        assert httpx_input == ["app.exodus.com", "exodus.com", "https://app.exodus.com"]


def test_httpx_outputs_do_not_reintroduce_scope_exclusions() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        prepare = find_script(scripts, "Prepare_authorized_target_list")
        httpx_step = find_script(scripts, "probe_live_hosts")

        (work / "targets.txt").write_text("exodus.com\n", encoding="utf-8")
        (work / "targets_excluded.txt").write_text("support.exodus.com\n", encoding="utf-8")
        env = os.environ.copy()
        env.update(
            {
                "OUT_DIR": "scan-output",
                "MANUAL_TARGET": "",
                "TARGET_FILE_INPUT": "targets.txt",
                "TARGET_ORDER_INPUT": "file",
                "GITHUB_OUTPUT": str(work / "github-output"),
                "HTTPX_RATE_LIMIT": "75",
                "HOME": str(work / "home"),
            }
        )
        subprocess.run(["bash", str(prepare)], cwd=work, env=env, check=True)
        out = work / "scan-output"
        (out / "all_hosts.txt").write_text("exodus.com\n", encoding="utf-8")

        bin_dir = work / "bin"
        bin_dir.mkdir()
        fake_httpx = bin_dir / "httpx"
        fake_httpx.write_text(
            "#!/usr/bin/env bash\n"
            "if [[ \"$*\" == *\"-version\"* ]]; then echo 'projectdiscovery httpx'; exit 0; fi\n"
            "out=''\n"
            "while [[ $# -gt 0 ]]; do\n"
            "  if [[ \"$1\" == '-o' ]]; then out=\"$2\"; shift 2; else shift; fi\n"
            "done\n"
            "cat > \"$out\" <<'EOF'\n"
            "{\"url\":\"https://support.exodus.com\"}\n"
            "{\"url\":\"https://app.exodus.com\"}\n"
            "EOF\n",
            encoding="utf-8",
        )
        fake_httpx.chmod(0o755)
        env.update({"PATH": f"{bin_dir}:{env['PATH']}"})

        subprocess.run(["bash", str(httpx_step)], cwd=work, env=env, check=True)

        assert (out / "live_urls.txt").read_text(encoding="utf-8").splitlines() == ["https://app.exodus.com"]
        excluded = json.loads((out / "raw" / "excluded_live_urls.json").read_text(encoding="utf-8"))
        assert excluded == [
            {
                "url": "https://support.exodus.com",
                "host": "support.exodus.com",
                "matched_exclusion": "support.exodus.com",
            }
        ]


def test_workflow_runtime_is_capped_under_one_hour() -> None:
    text = workflow_text()
    assert "    timeout-minutes: 60\n" in text
    assert 'NUCLEI_SCAN_TIMEOUT_SECONDS: "900"' in text
    assert 'FFUF_MAX_LIVE_URLS: "100"' in text
    assert 'MAX_RESPONSE_CANDIDATES: "120"' in text
    assert 'RESPONSE_FETCH_TIMEOUT_SECONDS: "4"' in text

    nuclei_step = text[text.index("Secret scanning - Nuclei secrets and exposures templates") :]
    nuclei_step = nuclei_step[: nuclei_step.index("Secret scanning - TruffleHog verified secrets")]
    assert "timeout-minutes: 18" in nuclei_step
    assert "timeout \"${NUCLEI_SCAN_TIMEOUT_SECONDS}s\" nuclei" in nuclei_step

    ffuf_step = text[text.index("Probing - discover sensitive files with ffuf") :]
    ffuf_step = ffuf_step[: ffuf_step.index("Probing - collect small candidate responses")]
    assert "timeout-minutes: 12" in ffuf_step
    assert "FFUF_MAX_LIVE_URLS" in ffuf_step
    assert "raw/ffuf-input.txt" in ffuf_step

    collect_step = text[text.index("Probing - collect small candidate responses for local secret scanners") :]
    collect_step = collect_step[: collect_step.index("Secret scanning - Nuclei secrets and exposures templates")]
    assert "timeout-minutes: 12" in collect_step
    assert "max_mobile_origins" in collect_step
    assert "max_response_candidates" in collect_step
    assert "fetch_timeout" in collect_step
    assert "response-collection-meta.json" in collect_step
    assert "FFUF_MAX_LIVE_URLS" in collect_step

    intelligence_step = text[text.index("Secret leak intelligence - mine downloaded content") :]
    intelligence_step = intelligence_step[: intelligence_step.index("Secret scanning - Nuclei secrets and exposures templates")]
    assert "timeout-minutes: 5" in intelligence_step


def test_nuclei_step_uses_bounded_input_and_timeout() -> None:
    text = workflow_text()
    nuclei_step = text[text.index("Secret scanning - Nuclei secrets and exposures templates") :]
    nuclei_step = nuclei_step[: nuclei_step.index("Secret scanning - TruffleHog verified secrets")]
    assert "timeout-minutes:" in nuclei_step
    assert "NUCLEI_MAX_TARGETS" in nuclei_step
    assert "timeout \"${NUCLEI_SCAN_TIMEOUT_SECONDS}s\" nuclei" in nuclei_step


def test_nuclei_step_limits_live_url_input() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        nuclei_step = find_script(scripts, "Nuclei_secrets")

        out = work / "scan-output"
        raw = out / "raw"
        logs = out / "logs"
        raw.mkdir(parents=True)
        logs.mkdir(parents=True)
        (out / "live_urls.txt").write_text(
            "\n".join(f"https://app{index}.example.com" for index in range(1, 6)) + "\n",
            encoding="utf-8",
        )

        home = work / "home"
        (home / "nuclei-templates" / "http" / "exposures").mkdir(parents=True)
        bin_dir = work / "bin"
        bin_dir.mkdir()
        fake_nuclei = bin_dir / "nuclei"
        fake_nuclei.write_text(
            "#!/usr/bin/env bash\n"
            "if [[ \"$*\" == *\"-update-templates\"* ]]; then exit 0; fi\n"
            "input=''\n"
            "output=''\n"
            "while [[ $# -gt 0 ]]; do\n"
            "  case \"$1\" in\n"
            "    -l) input=\"$2\"; shift 2 ;;\n"
            "    -o) output=\"$2\"; shift 2 ;;\n"
            "    *) shift ;;\n"
            "  esac\n"
            "done\n"
            "printf '%s\\n' \"$input\" > scan-output/raw/nuclei-command-input.txt\n"
            ": > \"$output\"\n",
            encoding="utf-8",
        )
        fake_nuclei.chmod(0o755)

        env = os.environ.copy()
        env.update(
            {
                "OUT_DIR": "scan-output",
                "HOME": str(home),
                "PATH": f"{bin_dir}:{env['PATH']}",
                "NUCLEI_RATE_LIMIT": "25",
                "NUCLEI_MAX_TARGETS": "3",
                "NUCLEI_SCAN_TIMEOUT_SECONDS": "60",
            }
        )
        subprocess.run(["bash", str(nuclei_step)], cwd=work, env=env, check=True)

        assert (raw / "nuclei-input.txt").read_text(encoding="utf-8").splitlines() == [
            "https://app1.example.com",
            "https://app2.example.com",
            "https://app3.example.com",
        ]
        assert (raw / "nuclei-command-input.txt").read_text(encoding="utf-8").strip() == "scan-output/raw/nuclei-input.txt"


def test_android_deeplink_recon_module_runs_with_fake_adb_and_serial() -> None:
    text = workflow_text()
    assert "android_deeplinks:" in text
    assert "run_android_deeplink_recon()" in text

    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        android_step = find_script(scripts, "Android_deep-link_recon")

        deeplink_file = work / "deeplinks-custom.txt"
        deeplink_file.write_text("exodus://test?label=a&message=b\n", encoding="utf-8")

        bin_dir = work / "bin"
        bin_dir.mkdir()
        calls = work / "adb-calls.txt"
        fake_adb = bin_dir / "adb"
        fake_adb.write_text(
            "#!/usr/bin/env bash\n"
            f"printf '%s\\n' \"$*\" >> {calls}\n"
            "if [[ \"${1:-}\" == '-s' ]]; then shift 2; fi\n"
            "case \"${1:-} ${2:-}\" in\n"
            "  'devices '*) printf 'List of devices attached\\nFAKE123\\tdevice\\n' ;;\n"
            "  'shell dumpsys') cat <<'EOF'\n"
            "Scheme: exodus\n"
            "Authority: www.exodus.com\n"
            "Path: /m/test\n"
            "AutoVerify=true\n"
            "android.intent.action.VIEW\n"
            "BROWSABLE\n"
            "DEFAULT\n"
            "EOF\n"
            "    ;;\n"
            "  'logcat -c') exit 0 ;;\n"
            "  'logcat -d') printf 'AndroidRuntime crash\\nbearer test-token\\nwalletconnect wc: symKey\\n' ;;\n"
            "  'exec-out screencap') printf 'PNGDATA' ;;\n"
            "  *) exit 0 ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        fake_adb.chmod(0o755)

        env = os.environ.copy()
        env.update(
            {
                "OUT_DIR": "scan-output",
                "ANDROID_DEEPLINKS": "true",
                "ANDROID_PACKAGE": "exodusmovement.exodus",
                "ANDROID_DEEPLINK_FILE": str(deeplink_file),
                "ADB_SERIAL": "FAKE123",
                "ANDROID_DEEPLINK_SLEEP": "0",
                "PATH": f"{bin_dir}:{env['PATH']}",
            }
        )
        subprocess.run(["bash", str(android_step)], cwd=work, env=env, check=True)

        out = work / "scan-output" / "android-deeplink-recon"
        assert (out / "adb_devices.txt").exists()
        assert "Scheme: exodus" in (out / "deeplink_indicators.txt").read_text(encoding="utf-8")
        assert (out / "screenshots" / "001.png").exists()
        assert "bearer test-token" in (out / "logs" / "001-logcat-filtered.txt").read_text(encoding="utf-8")
        assert "links tested: 1" in (out / "summary.txt").read_text(encoding="utf-8")

        raw_finding = work / "scan-output" / "raw" / "android-deeplink-findings.jsonl"
        records = [json.loads(line) for line in raw_finding.read_text(encoding="utf-8").splitlines()]
        assert records[0]["package"] == "exodusmovement.exodus"
        assert records[0]["deeplink"] == "exodus://test?label=REDACTED&message=REDACTED"
        assert records[0]["possible_secret_hit_count"] == 2
        assert "-s FAKE123 shell am start -a android.intent.action.VIEW -d exodus://test?label=a&message=b exodusmovement.exodus" in calls.read_text(
            encoding="utf-8"
        )


def test_reporting_promotes_android_deeplink_indicators_without_raw_log_values() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        report = find_script(scripts, "Reporting_-_create_good_findings")

        raw = work / "scan-output" / "raw"
        raw.mkdir(parents=True, exist_ok=True)
        (raw / "android-deeplink-findings.jsonl").write_text(
            json.dumps(
                {
                    "package": "exodusmovement.exodus",
                    "deeplink": "exodus://test?token=REDACTED",
                    "deeplink_index": 1,
                    "hit_count": 3,
                    "crash_hit_count": 1,
                    "possible_secret_hit_count": 2,
                    "filtered_log": "scan-output/android-deeplink-recon/logs/001-logcat-filtered.txt",
                    "screenshot": "scan-output/android-deeplink-recon/screenshots/001.png",
                }
            )
            + "\n",
            encoding="utf-8",
        )

        env = os.environ.copy()
        env.update(
            {
                "OUT_DIR": "scan-output",
                "TARGET_SOURCE": "test",
                "GITHUB_REPOSITORY": "local/test",
                "GITHUB_RUN_ID": "1",
            }
        )
        subprocess.run(["bash", str(report)], cwd=work, env=env, check=True)

        good = json.loads((work / "scan-output" / "good_findings.json").read_text(encoding="utf-8"))
        assert good["summary"]["by_tool"]["android-deeplink-recon"] == 1
        finding = good["findings"][0]
        assert finding["type"] == "mobile_deeplink_log_indicator"
        assert finding["severity"] == "high"
        assert "hits=3" in finding["evidence"]
        assert "test-token" not in json.dumps(good)


def test_collect_candidate_responses_honors_custom_out_dir() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = pathlib.Path(td)
        scripts_dir = work / "scripts"
        scripts_dir.mkdir()
        scripts = extract_run_scripts(scripts_dir)
        collect = find_script(scripts, "collect_small_candidate_responses")

        out = work / "custom-output"
        ffuf = out / "raw" / "ffuf"
        ffuf.mkdir(parents=True)
        (ffuf / "empty.json").write_text('{"results":[]}', encoding="utf-8")
        web_content = work / "web-content"

        env = os.environ.copy()
        env.update({"OUT_DIR": "custom-output", "WEB_CONTENT_DIR": str(web_content)})
        subprocess.run(["bash", str(collect)], cwd=work, env=env, check=True)

        assert (out / "raw" / "collected_web_content.json").exists()
        meta = json.loads((out / "raw" / "response-collection-meta.json").read_text(encoding="utf-8"))
        assert meta["max_response_candidates"] == 120
        assert meta["fetch_timeout_seconds"] == 4.0
        assert not (work / "scan-output" / "raw" / "collected_web_content.json").exists()
