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
        assert not (work / "scan-output" / "raw" / "collected_web_content.json").exists()
